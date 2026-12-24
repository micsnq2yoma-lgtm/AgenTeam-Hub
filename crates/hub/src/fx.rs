//! Live USD→CNY exchange rates.
//!
//! Daily rates live in `llm_daily_fx` (refreshed from a public JSON source and
//! persisted). Gateway admission reads today's row first, then a recent row,
//! and only then falls back to the sealed monthly `llm_pricing_fx` table. Each
//! intent snapshots its own `fx` at reservation time, so historical bills are
//! never recalculated.

use std::sync::{Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{bail, Context as _};
use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{PgPool, Row};

use crate::llm::service::{month_start, shanghai_day};

pub const CURRENCY_USD: &str = "USD";
/// 1 CNY = 1_000_000 micro-CNY, 1 USD = 1_000_000 micro-USD.
pub const MICRO: i64 = 1_000_000;
/// Sanity range for 1 USD in micro-CNY (4.00 – 12.00 CNY).
pub const MIN_USD_CNY_MICRO: i64 = 4_000_000;
pub const MAX_USD_CNY_MICRO: i64 = 12_000_000;
/// Longest stale window accepted when today's row is unavailable.
pub const MAX_LOOKBACK_DAYS: i64 = 7;
/// Largest rate value allowed by the `llm_rates` domain (micro-units / 1M tokens).
pub const MAX_RATE: i64 = 1_000_000_000_000;

pub const DEFAULT_PRIMARY_URL: &str = "https://open.er-api.com/v6/latest/USD";
pub const DEFAULT_FALLBACK_URL: &str = "https://api.frankfurter.app/latest?from=USD&to=CNY";

const ADMISSION_TIMEOUT: Duration = Duration::from_millis(2_500);
const ADMIN_TIMEOUT: Duration = Duration::from_secs(10);
const BREAKER_COOLDOWN: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Serialize)]
pub struct DailyFx {
    pub fx_date: NaiveDate,
    pub currency: String,
    pub cny_micro_per_unit: i64,
    pub source: String,
    pub fetched_at: DateTime<Utc>,
}

pub fn shanghai_today() -> NaiveDate {
    shanghai_day(Utc::now())
}

/// Shared outbound HTTP client. Always redirect-free; per-request timeouts are
/// applied by callers.
pub(crate) fn shared_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(3))
            .timeout(ADMIN_TIMEOUT)
            .pool_idle_timeout(Duration::from_secs(90))
            .build()
            .expect("valid HTTP client")
    })
}

/// Accepts HTTPS endpoints only, plus plain HTTP for loopback test servers.
pub fn validate_fetch_url(raw: &str) -> anyhow::Result<url::Url> {
    let url = url::Url::parse(raw).context("invalid URL")?;
    let host = url.host_str().context("URL host missing")?;
    let loopback = matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]");
    if !(url.scheme() == "https" || (url.scheme() == "http" && loopback)) {
        bail!("only HTTPS URLs are allowed");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("URL must not embed credentials");
    }
    Ok(url)
}

fn env_flag(name: &str) -> bool {
    matches!(
        std::env::var(name).ok().as_deref(),
        Some("1" | "true" | "TRUE" | "yes")
    )
}

fn remote_disabled() -> bool {
    env_flag("HUB_FX_DISABLED") || env_flag("HUB_FX_OFFLINE")
}

/// Configured rate sources. Setting `HUB_FX_URL` replaces the primary source;
/// the public fallback is only kept unless `HUB_FX_FALLBACK_URL` is explicitly
/// overridden (an empty value disables the fallback).
fn endpoints() -> Vec<String> {
    let custom = std::env::var("HUB_FX_URL").ok();
    let primary = custom
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_PRIMARY_URL)
        .to_string();
    let fallback = match std::env::var("HUB_FX_FALLBACK_URL") {
        Ok(v) => {
            let v = v.trim().to_string();
            (!v.is_empty()).then_some(v)
        }
        Err(_) if custom.is_some() => None,
        Err(_) => Some(DEFAULT_FALLBACK_URL.to_string()),
    };
    std::iter::once(primary).chain(fallback).collect()
}

/// Extracts `rates.CNY` from an open.er-api or Frankfurter style payload and
/// converts to micro-CNY per USD, enforcing the sanity range.
pub fn parse_rate(body: &Value) -> anyhow::Result<i64> {
    if let Some(result) = body.get("result").and_then(Value::as_str) {
        if result != "success" {
            bail!("rate source reported {result}");
        }
    }
    let rates = body
        .get("rates")
        .or_else(|| body.get("conversion_rates"))
        .and_then(Value::as_object)
        .context("rates object missing")?;
    let rate = rates
        .get("CNY")
        .and_then(Value::as_f64)
        .context("CNY rate missing")?;
    normalize_rate(rate)
}

pub fn normalize_rate(rate: f64) -> anyhow::Result<i64> {
    if !rate.is_finite() || rate <= 0.0 {
        bail!("invalid exchange rate");
    }
    let micro = (rate * MICRO as f64).round();
    if !micro.is_finite() {
        bail!("invalid exchange rate");
    }
    let micro = micro as i64;
    ensure_range(micro)?;
    Ok(micro)
}

pub fn ensure_range(micro: i64) -> anyhow::Result<i64> {
    if !(MIN_USD_CNY_MICRO..=MAX_USD_CNY_MICRO).contains(&micro) {
        bail!("exchange rate {micro} micro-CNY per USD is outside the accepted range");
    }
    Ok(micro)
}

async fn fetch_one(url: &str, timeout: Duration) -> anyhow::Result<(i64, String)> {
    let parsed = validate_fetch_url(url)?;
    let response = shared_client()
        .get(parsed.clone())
        .header("accept", "application/json")
        .header("user-agent", "AgenTeam-Hub")
        .timeout(timeout)
        .send()
        .await
        .context("rate request failed")?;
    if !response.status().is_success() {
        bail!("rate source returned {}", response.status());
    }
    if response.content_length().is_some_and(|len| len > 1_048_576) {
        bail!("rate response too large");
    }
    let bytes = response.bytes().await.context("rate body unavailable")?;
    if bytes.len() > 1_048_576 {
        bail!("rate response too large");
    }
    let json: Value = serde_json::from_slice(&bytes).context("rate response is not JSON")?;
    let micro = parse_rate(&json)?;
    let source = parsed
        .host_str()
        .unwrap_or("live-fx")
        .trim_start_matches("www.")
        .to_string();
    Ok((micro, source))
}

/// Fetches the live USD→CNY rate, trying the primary source then the fallback.
pub async fn fetch_live(timeout: Duration) -> anyhow::Result<(i64, String)> {
    if remote_disabled() {
        bail!("remote exchange rates are disabled");
    }
    let mut errors = Vec::new();
    for url in endpoints() {
        match fetch_one(&url, timeout).await {
            Ok(rate) => return Ok(rate),
            Err(err) => errors.push(format!("{url}: {err:#}")),
        }
    }
    bail!("all exchange rate sources failed: {}", errors.join("; "))
}

/// Persists a validated daily rate (idempotent within the same day).
pub async fn store_daily(
    pool: &PgPool,
    currency: &str,
    fx_date: NaiveDate,
    micro: i64,
    source: &str,
    fetched_at: DateTime<Utc>,
) -> anyhow::Result<()> {
    ensure_range(micro)?;
    sqlx::query(
        "INSERT INTO llm_daily_fx(fx_date,currency,cny_micro_per_unit,source,fetched_at)
 VALUES($1,$2,$3,$4,$5)
 ON CONFLICT(fx_date,currency) DO UPDATE SET
 cny_micro_per_unit=excluded.cny_micro_per_unit,source=excluded.source,fetched_at=excluded.fetched_at",
    )
    .bind(fx_date)
    .bind(currency)
    .bind(micro)
    .bind(source)
    .bind(fetched_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// Fetches the live rate online and stores it as today's daily row.
pub async fn refresh_and_store(
    pool: &PgPool,
    currency: &str,
    timeout: Duration,
) -> anyhow::Result<DailyFx> {
    if currency != CURRENCY_USD {
        bail!("unsupported currency {currency}");
    }
    let (micro, source) = fetch_live(timeout).await?;
    let fetched_at = Utc::now();
    let fx_date = shanghai_today();
    store_daily(pool, currency, fx_date, micro, &source, fetched_at).await?;
    Ok(DailyFx {
        fx_date,
        currency: currency.to_string(),
        cny_micro_per_unit: micro,
        source,
        fetched_at,
    })
}

fn row_to_fx(row: &sqlx::postgres::PgRow) -> sqlx::Result<DailyFx> {
    Ok(DailyFx {
        fx_date: row.try_get("fx_date")?,
        currency: row.try_get("currency")?,
        cny_micro_per_unit: row.try_get("cny_micro_per_unit")?,
        source: row.try_get("source")?,
        fetched_at: row.try_get("fetched_at")?,
    })
}

pub async fn daily_exact(
    pool: &PgPool,
    day: NaiveDate,
    currency: &str,
) -> sqlx::Result<Option<DailyFx>> {
    let row = sqlx::query(
        "SELECT fx_date,currency,cny_micro_per_unit,source,fetched_at
 FROM llm_daily_fx WHERE fx_date=$1 AND currency=$2",
    )
    .bind(day)
    .bind(currency)
    .fetch_optional(pool)
    .await?;
    row.as_ref().map(row_to_fx).transpose()
}

pub async fn latest_daily(
    pool: &PgPool,
    day: NaiveDate,
    currency: &str,
) -> sqlx::Result<Option<DailyFx>> {
    let row = sqlx::query(
        "SELECT fx_date,currency,cny_micro_per_unit,source,fetched_at
 FROM llm_daily_fx WHERE currency=$1 AND fx_date<=$2 ORDER BY fx_date DESC LIMIT 1",
    )
    .bind(currency)
    .bind(day)
    .fetch_optional(pool)
    .await?;
    row.as_ref().map(row_to_fx).transpose()
}

pub async fn latest_within(
    pool: &PgPool,
    day: NaiveDate,
    currency: &str,
    days: i64,
) -> sqlx::Result<Option<DailyFx>> {
    let row = sqlx::query(
        "SELECT fx_date,currency,cny_micro_per_unit,source,fetched_at
 FROM llm_daily_fx WHERE currency=$1 AND fx_date BETWEEN $2::date - $3::int AND $2::date
 ORDER BY fx_date DESC LIMIT 1",
    )
    .bind(currency)
    .bind(day)
    .bind(days.max(0) as i32)
    .fetch_optional(pool)
    .await?;
    row.as_ref().map(row_to_fx).transpose()
}

/// Latest sealed monthly rate for a currency (read-only compatibility path).
pub async fn latest_monthly(
    pool: &PgPool,
    day: NaiveDate,
    currency: &str,
) -> sqlx::Result<Option<(NaiveDate, i64)>> {
    let row = sqlx::query(
        "SELECT month_start,cny_micro_per_unit FROM llm_pricing_fx
 WHERE currency=$1 AND month_start<=$2 ORDER BY month_start DESC LIMIT 1",
    )
    .bind(currency)
    .bind(month_start(day))
    .fetch_optional(pool)
    .await?;
    match row {
        Some(row) => Ok(Some((
            row.try_get("month_start")?,
            row.try_get("cny_micro_per_unit")?,
        ))),
        None => Ok(None),
    }
}

async fn monthly_for_month(
    pool: &PgPool,
    month: NaiveDate,
    currency: &str,
) -> sqlx::Result<Option<i64>> {
    sqlx::query_scalar(
        "SELECT cny_micro_per_unit FROM llm_pricing_fx WHERE month_start=$1 AND currency=$2",
    )
    .bind(month)
    .bind(currency)
    .fetch_optional(pool)
    .await
}

static ADMISSION_REFRESH_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static BREAKER_UNTIL: StdMutex<Option<Instant>> = StdMutex::new(None);

fn breaker_open() -> bool {
    BREAKER_UNTIL
        .lock()
        .ok()
        .and_then(|until| *until)
        .is_some_and(|until| Instant::now() < until)
}

fn set_breaker(until: Option<Instant>) {
    if let Ok(mut guard) = BREAKER_UNTIL.lock() {
        *guard = until;
    }
}

/// One bounded, circuit-broken online refresh attempt during admission. Uses a
/// non-blocking lock so concurrent admissions never pile up behind the network.
async fn refresh_for_admission(pool: &PgPool, currency: &str) -> bool {
    if currency != CURRENCY_USD || remote_disabled() || breaker_open() {
        return false;
    }
    let Ok(_guard) = ADMISSION_REFRESH_LOCK.try_lock() else {
        return false;
    };
    if breaker_open() {
        return false;
    }
    let today = shanghai_today();
    if matches!(daily_exact(pool, today, currency).await, Ok(Some(_))) {
        return true;
    }
    match refresh_and_store(pool, currency, ADMISSION_TIMEOUT).await {
        Ok(_) => {
            set_breaker(None);
            true
        }
        Err(err) => {
            tracing::warn!(error = %err, "live fx refresh failed; using cached or monthly rate");
            set_breaker(Some(Instant::now() + BREAKER_COOLDOWN));
            false
        }
    }
}

/// Resolves the USD→CNY rate for one admission and snapshots it into the intent.
///
/// Order: exact daily row → (today only) one online refresh → recent daily row
/// within [`MAX_LOOKBACK_DAYS`] → sealed monthly `llm_pricing_fx` row.
pub async fn resolve_admission_fx(
    pool: &PgPool,
    day: NaiveDate,
    currency: &str,
) -> anyhow::Result<i64> {
    if currency == "CNY" {
        return Ok(MICRO);
    }
    if let Some(row) = daily_exact(pool, day, currency).await? {
        return Ok(row.cny_micro_per_unit);
    }
    let today = shanghai_today();
    if day == today && refresh_for_admission(pool, currency).await {
        if let Some(row) = daily_exact(pool, day, currency).await? {
            return Ok(row.cny_micro_per_unit);
        }
    }
    if let Some(row) = latest_within(pool, day, currency, MAX_LOOKBACK_DAYS).await? {
        return Ok(row.cny_micro_per_unit);
    }
    if let Some(rate) = monthly_for_month(pool, month_start(day), currency).await? {
        return Ok(rate);
    }
    bail!("missing exchange rate for {currency} on {day}")
}

/// Converts one micro-USD rate per 1M tokens into micro-CNY, rounding up like
/// [`crate::store::gateway::settle`] does for token costs.
pub fn convert_rate(usd_micro_per_1m: i64, fx_micro_per_unit: i64) -> anyhow::Result<i64> {
    if usd_micro_per_1m < 0 || fx_micro_per_unit <= 0 {
        bail!("invalid rate input");
    }
    let converted =
        (i128::from(usd_micro_per_1m) * i128::from(fx_micro_per_unit) + 999_999) / 1_000_000;
    let converted = i64::try_from(converted).context("converted rate overflow")?;
    if converted > MAX_RATE {
        bail!("converted rate exceeds the accepted maximum");
    }
    Ok(converted)
}

pub fn convert_rates(cost_rates: &[i64], fx_micro_per_unit: i64) -> anyhow::Result<Vec<i64>> {
    if cost_rates.len() != 4 {
        bail!("invalid rate card");
    }
    cost_rates
        .iter()
        .map(|rate| convert_rate(*rate, fx_micro_per_unit))
        .collect()
}

/// Console display helper: micro-CNY per USD as a plain number.
pub fn rate_number(micro: i64) -> f64 {
    micro as f64 / MICRO as f64
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_open_er_api_payload() {
        let payload =
            json!({"result":"success","base_code":"USD","rates":{"CNY":6.711443,"EUR":0.9}});
        assert_eq!(parse_rate(&payload).unwrap(), 6_711_443);
    }

    #[test]
    fn parses_frankfurter_payload_and_legacy_key() {
        let frank = json!({"amount":1.0,"base":"USD","date":"2026-12-24","rates":{"CNY":7.123456}});
        assert_eq!(parse_rate(&frank).unwrap(), 7_123_456);
        let legacy = json!({"conversion_rates":{"CNY":7.25}});
        assert_eq!(parse_rate(&legacy).unwrap(), 7_250_000);
    }

    #[test]
    fn rejects_missing_or_failed_payloads() {
        assert!(parse_rate(&json!({"result":"error","rates":{"CNY":7.0}})).is_err());
        assert!(parse_rate(&json!({"result":"success","rates":{}})).is_err());
        assert!(parse_rate(&json!({"rates":{"CNY":"7.0"}})).is_err());
        assert!(parse_rate(&json!([])).is_err());
    }

    #[test]
    fn enforces_sanity_range() {
        assert_eq!(normalize_rate(4.0).unwrap(), 4_000_000);
        assert_eq!(normalize_rate(12.0).unwrap(), 12_000_000);
        assert!(normalize_rate(3.999).is_err());
        assert!(normalize_rate(12.001).is_err());
        assert!(normalize_rate(-1.0).is_err());
        assert!(normalize_rate(f64::NAN).is_err());
        assert!(normalize_rate(f64::INFINITY).is_err());
        assert!(ensure_range(MIN_USD_CNY_MICRO - 1).is_err());
        assert!(ensure_range(MAX_USD_CNY_MICRO + 1).is_err());
    }

    #[test]
    fn validates_endpoint_scheme() {
        assert!(validate_fetch_url(DEFAULT_PRIMARY_URL).is_ok());
        assert!(validate_fetch_url("https://api.frankfurter.app/latest?from=USD&to=CNY").is_ok());
        assert!(validate_fetch_url("http://127.0.0.1:8080/rates").is_ok());
        assert!(validate_fetch_url("http://example.com/rates").is_err());
        assert!(validate_fetch_url("file:///etc/passwd").is_err());
        assert!(validate_fetch_url("https://user:pw@example.com/rates").is_err());
    }

    #[test]
    fn converts_rates_with_ceiling_like_settlement() {
        assert_eq!(convert_rate(3_000_000, 7_000_000).unwrap(), 21_000_000);
        assert_eq!(convert_rate(450_000, 6_711_443).unwrap(), 3_020_150);
        assert_eq!(convert_rate(0, 7_000_000).unwrap(), 0);
        assert!(convert_rate(-1, 7_000_000).is_err());
        assert!(convert_rate(1, 0).is_err());
        assert!(convert_rate(MAX_RATE, MAX_USD_CNY_MICRO).is_err());
        let card = convert_rates(&[3_000_000, 300_000, 3_750_000, 15_000_000], 7_000_000).unwrap();
        assert_eq!(card, vec![21_000_000, 2_100_000, 26_250_000, 105_000_000]);
        assert!(convert_rates(&[1, 2, 3], 7_000_000).is_err());
    }

    #[test]
    fn rate_number_formats_micro_micro() {
        assert!((rate_number(6_711_443) - 6.711443).abs() < 1e-9);
        assert_eq!(
            month_start(NaiveDate::from_ymd_opt(2026, 12, 24).unwrap()),
            NaiveDate::from_ymd_opt(2026, 12, 1).unwrap()
        );
    }
}
