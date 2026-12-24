//! Admin catalog proxy: ZenMux model list from the official
//! `https://zenmux.ai/api/v1/models` endpoint, falling back to models.dev on
//! failure, with an in-memory cache, single-flight refresh and stale-on-error
//! degradation.

use super::*;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::Serialize;
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;

const DEFAULT_PRIMARY_URL: &str = "https://zenmux.ai/api/v1/models";
const DEFAULT_FALLBACK_URL: &str = "https://models.dev/api.json";
const TTL: ChronoDuration = ChronoDuration::hours(1);
const FETCH_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_BODY: usize = 16 * 1024 * 1024;
const MAX_RATE: i64 = 1_000_000_000_000;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CatalogModel {
    pub id: String,
    pub name: String,
    pub vendor: String,
    pub supports_thinking: bool,
    pub context_window: i64,
    pub max_output_tokens: i64,
    /// Micro-USD per 1M tokens: `[input, cache_read, cache_write, output]`.
    pub cost_usd_per_1m: [i64; 4],
}

#[derive(Default)]
pub struct CatalogCache {
    state: AsyncMutex<Option<Entry>>,
    fetch: AsyncMutex<()>,
}

#[derive(Clone)]
struct Entry {
    fetched_at: DateTime<Utc>,
    models: Vec<CatalogModel>,
}

impl CatalogCache {
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(serde::Deserialize)]
pub(super) struct ZenmuxQuery {
    refresh: Option<String>,
}

fn env_url(name: &str, default: &str) -> String {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn clamp_micro_usd(v: f64) -> i64 {
    if !v.is_finite() || v < 0.0 {
        return 0;
    }
    ((v * 1_000_000.0).round() as i64).clamp(0, MAX_RATE)
}

fn micro_usd(cost: Option<&Value>, key: &str) -> i64 {
    cost.and_then(|c| c.get(key))
        .and_then(Value::as_f64)
        .map(clamp_micro_usd)
        .unwrap_or(0)
}

fn non_negative_i64(v: Option<&Value>) -> i64 {
    v.and_then(Value::as_i64).unwrap_or(0).max(0)
}

fn vendor_from_id(id: &str) -> String {
    id.split_once('/')
        .map(|(v, _)| v)
        .filter(|v| !v.is_empty())
        .unwrap_or("other")
        .to_lowercase()
}

fn sort_models(models: &mut [CatalogModel]) {
    models.sort_by(|a, b| {
        a.vendor
            .cmp(&b.vendor)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// A pricing entry is the base tier when it is unconditional or when every
/// range starts at zero (`gte: "0"` / `gte: 0`) without a strict lower bound.
fn is_base_tier(entry: &Value) -> bool {
    let Some(conditions) = entry.get("conditions") else {
        return true;
    };
    if conditions.is_null() {
        return true;
    }
    let Some(rules) = conditions.as_object() else {
        return false;
    };
    if rules.is_empty() {
        return true;
    }
    rules.values().all(|rule| {
        let Some(rule) = rule.as_object() else {
            return false;
        };
        if rule.contains_key("gt") {
            return false;
        }
        match rule.get("gte") {
            Some(Value::String(s)) => s.trim() == "0",
            Some(Value::Number(n)) => n.as_f64() == Some(0.0),
            _ => false,
        }
    })
}

/// USD per 1M tokens for one official pricing key, picking the base tier.
fn official_price_usd(pricings: Option<&Value>, key: &str) -> Option<f64> {
    let entries = pricings?.get(key)?.as_array()?;
    let entry = entries
        .iter()
        .find(|entry| is_base_tier(entry))
        .or_else(|| entries.first())?;
    entry
        .get("value")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && *v >= 0.0)
}

fn official_micro_usd(pricings: Option<&Value>, key: &str) -> i64 {
    official_price_usd(pricings, key)
        .map(clamp_micro_usd)
        .unwrap_or(0)
}

fn official_cache_write_micro_usd(pricings: Option<&Value>) -> i64 {
    official_price_usd(pricings, "input_cache_write")
        .or_else(|| official_price_usd(pricings, "input_cache_write_5_min"))
        .map(clamp_micro_usd)
        .unwrap_or(0)
}

/// Normalizes the official ZenMux `/api/v1/models` payload (`{data: [...]}`).
pub(crate) fn parse_official(body: &[u8]) -> anyhow::Result<Vec<CatalogModel>> {
    let root: Value = serde_json::from_slice(body)?;
    let data = root
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("data[] missing"))?;
    let mut out = Vec::new();
    for model in data {
        let Some(obj) = model.as_object() else {
            continue;
        };
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if id.is_empty() {
            continue;
        }
        let name = obj
            .get("display_name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| id.clone());
        let vendor = obj
            .get("owned_by")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_lowercase)
            .unwrap_or_else(|| vendor_from_id(&id));
        let supports_thinking = obj
            .get("capabilities")
            .and_then(|c| c.get("reasoning"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let pricings = obj.get("pricings");
        out.push(CatalogModel {
            id,
            name,
            vendor,
            supports_thinking,
            context_window: non_negative_i64(obj.get("context_length")),
            max_output_tokens: non_negative_i64(obj.get("max_tokens")),
            cost_usd_per_1m: [
                official_micro_usd(pricings, "prompt"),
                official_micro_usd(pricings, "input_cache_read"),
                official_cache_write_micro_usd(pricings),
                official_micro_usd(pricings, "completion"),
            ],
        });
    }
    sort_models(&mut out);
    Ok(out)
}

/// Normalizes the `zenmux.models` map from models.dev (fallback source).
pub(crate) fn parse_models_dev(body: &[u8]) -> anyhow::Result<Vec<CatalogModel>> {
    let root: Value = serde_json::from_slice(body)?;
    let map = root
        .get("zenmux")
        .and_then(|z| z.get("models"))
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow::anyhow!("zenmux.models missing"))?;
    let mut out = Vec::new();
    for (key, model) in map {
        let Some(obj) = model.as_object() else {
            continue;
        };
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(key.as_str())
            .trim()
            .to_string();
        if id.is_empty() {
            continue;
        }
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| id.clone());
        let vendor = vendor_from_id(&id);
        let supports_thinking = obj
            .get("reasoning")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let limit = obj.get("limit");
        let cost = obj.get("cost");
        out.push(CatalogModel {
            id,
            name,
            vendor,
            supports_thinking,
            context_window: non_negative_i64(limit.and_then(|l| l.get("context"))),
            max_output_tokens: non_negative_i64(limit.and_then(|l| l.get("output"))),
            cost_usd_per_1m: [
                micro_usd(cost, "input"),
                micro_usd(cost, "cache_read"),
                micro_usd(cost, "cache_write"),
                micro_usd(cost, "output"),
            ],
        });
    }
    sort_models(&mut out);
    Ok(out)
}

async fn fetch_body(url: &str) -> anyhow::Result<Vec<u8>> {
    let parsed = crate::fx::validate_fetch_url(url)?;
    let response = crate::fx::shared_client()
        .get(parsed)
        .header("accept", "application/json")
        .header("user-agent", "AgenTeam-Hub")
        .timeout(FETCH_TIMEOUT)
        .send()
        .await?;
    if !response.status().is_success() {
        anyhow::bail!("catalog upstream returned {}", response.status());
    }
    if response
        .content_length()
        .is_some_and(|n| n as usize > MAX_BODY)
    {
        anyhow::bail!("catalog response too large");
    }
    let bytes = response.bytes().await?;
    if bytes.len() > MAX_BODY {
        anyhow::bail!("catalog response too large");
    }
    Ok(bytes.to_vec())
}

async fn fetch_with_urls(
    primary_url: &str,
    fallback_url: &str,
) -> anyhow::Result<(DateTime<Utc>, Vec<CatalogModel>)> {
    let primary = match fetch_body(primary_url).await {
        Ok(bytes) => parse_official(&bytes).and_then(|models| {
            if models.is_empty() {
                anyhow::bail!("zenmux official catalog is empty");
            }
            Ok(models)
        }),
        Err(err) => Err(err),
    };
    let primary_err = match primary {
        Ok(models) => return Ok((Utc::now(), models)),
        Err(err) => err,
    };
    tracing::warn!(
        error = %primary_err,
        "zenmux official catalog failed; falling back to models.dev"
    );
    let bytes = fetch_body(fallback_url).await?;
    let models = parse_models_dev(&bytes)?;
    if models.is_empty() {
        anyhow::bail!("models.dev zenmux catalog is empty");
    }
    Ok((Utc::now(), models))
}

async fn fetch_models() -> anyhow::Result<(DateTime<Utc>, Vec<CatalogModel>)> {
    let primary = env_url("HUB_ZENMUX_CATALOG_URL", DEFAULT_PRIMARY_URL);
    let fallback = env_url("HUB_ZENMUX_CATALOG_FALLBACK_URL", DEFAULT_FALLBACK_URL);
    fetch_with_urls(&primary, &fallback).await
}

fn payload(fetched_at: DateTime<Utc>, stale: bool, models: &[CatalogModel]) -> Json<Value> {
    Json(json!({"fetched_at": fetched_at, "stale": stale, "models": models}))
}

/// `GET /api/admin/catalog/zenmux[?refresh=1]`.
pub(super) async fn zenmux(
    State(c): State<C>,
    Query(q): Query<ZenmuxQuery>,
) -> Result<Json<Value>> {
    let force = matches!(q.refresh.as_deref(), Some("1" | "true"));
    let started = Utc::now();
    if !force {
        let state = c.catalog.state.lock().await;
        if let Some(entry) = state.as_ref() {
            if Utc::now().signed_duration_since(entry.fetched_at) < TTL {
                return Ok(payload(entry.fetched_at, false, &entry.models));
            }
        }
    }
    // Single-flight: only one upstream fetch at a time; waiters reuse its result.
    let _guard = c.catalog.fetch.lock().await;
    {
        let state = c.catalog.state.lock().await;
        if let Some(entry) = state.as_ref() {
            let fresh = Utc::now().signed_duration_since(entry.fetched_at) < TTL;
            if fresh && (!force || entry.fetched_at >= started) {
                return Ok(payload(entry.fetched_at, false, &entry.models));
            }
        }
    }
    match fetch_models().await {
        Ok((fetched_at, models)) => {
            let mut state = c.catalog.state.lock().await;
            *state = Some(Entry {
                fetched_at,
                models: models.clone(),
            });
            Ok(payload(fetched_at, false, &models))
        }
        Err(err) => {
            tracing::warn!(error = %err, "zenmux catalog refresh failed");
            let state = c.catalog.state.lock().await;
            match state.as_ref() {
                Some(entry) => Ok(payload(entry.fetched_at, true, &entry.models)),
                None => Err(S::BAD_GATEWAY),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    #[test]
    fn normalizes_official_zenmux_payload() {
        let body = json!({
            "object": "list",
            "data": [
                {
                    "id": "anthropic/claude-sonnet-5.6",
                    "display_name": "Anthropic: Claude Sonnet 5.6",
                    "owned_by": "anthropic",
                    "capabilities": {"reasoning": true},
                    "context_length": 1000000,
                    "max_tokens": 128000,
                    "pricings": {
                        "prompt": [{"value": 2, "unit": "perMTokens", "currency": "USD"}],
                        "completion": [{"value": 10, "unit": "perMTokens", "currency": "USD"}],
                        "input_cache_read": [{"value": 0.1, "unit": "perMTokens", "currency": "USD"}],
                        "input_cache_write_5_min": [{"value": 2.5, "unit": "perMTokens", "currency": "USD"}],
                        "input_cache_write_1_h": [{"value": 4, "unit": "perMTokens", "currency": "USD"}],
                        "web_search": [{"value": 0.01, "unit": "perCount", "currency": "USD"}]
                    }
                },
                {
                    "id": "openai/gpt-6.3-astra",
                    "display_name": "OpenAI: GPT-6.3 Astra",
                    "owned_by": "openai",
                    "capabilities": {"reasoning": true},
                    "context_length": 400000,
                    "max_tokens": 128000,
                    "pricings": {
                        "prompt": [
                            {"value": 8, "conditions": {"prompt_tokens": {"gte": "0", "unit": "kTokens"}}},
                            {"value": 16, "conditions": {"prompt_tokens": {"gt": "272", "unit": "kTokens"}}}
                        ],
                        "completion": [
                            {"value": 40, "conditions": {"prompt_tokens": {"gte": "0", "unit": "kTokens"}}},
                            {"value": 60, "conditions": {"prompt_tokens": {"gt": "272", "unit": "kTokens"}}}
                        ],
                        "input_cache_read": [
                            {"value": 0.4, "conditions": {"prompt_tokens": {"gte": "0", "unit": "kTokens"}}},
                            {"value": 0.8, "conditions": {"prompt_tokens": {"gt": "272", "unit": "kTokens"}}}
                        ],
                        "input_cache_write": [
                            {"value": 10, "conditions": {"prompt_tokens": {"gte": "0", "unit": "kTokens"}}},
                            {"value": 20, "conditions": {"prompt_tokens": {"gt": "272", "unit": "kTokens"}}}
                        ]
                    }
                },
                {
                    "id": "google/gemini-helium",
                    "display_name": "Google: Gemini Helium",
                    "owned_by": "google",
                    "capabilities": {"reasoning": true},
                    "context_length": 1048576,
                    "max_tokens": 1048576,
                    "pricings": {
                        "prompt": [{"value": 1.5, "unit": "perMTokens", "currency": "USD"}],
                        "completion": [{"value": 7.5, "unit": "perMTokens", "currency": "USD"}],
                        "input_cache_read": [{"value": 0.075, "unit": "perMTokens", "currency": "USD"}],
                        "input_cache_write": [{"value": 1.875, "unit": "perMTokens", "currency": "USD"}],
                        "input_cache_write_5_min": [{"value": 9, "unit": "perMTokens", "currency": "USD"}]
                    }
                },
                {
                    "id": "acme/rocket-1",
                    "context_length": 32000,
                    "pricings": {
                        "prompt": [
                            {"value": 1, "conditions": {"prompt_tokens": {"gte": 0, "lt": 32, "unit": "kTokens"}}},
                            {"value": 2, "conditions": {"prompt_tokens": {"gte": 32, "unit": "kTokens"}}}
                        ]
                    }
                }
            ]
        });
        let models = parse_official(body.to_string().as_bytes()).unwrap();
        assert_eq!(models.len(), 4);
        // Sorted by vendor then name: acme, anthropic, google, openai.
        assert_eq!(models[0].id, "acme/rocket-1");
        assert_eq!(models[0].vendor, "acme");
        assert_eq!(models[0].name, "acme/rocket-1");
        assert!(!models[0].supports_thinking);
        assert_eq!(models[0].context_window, 32_000);
        assert_eq!(models[0].max_output_tokens, 0);
        assert_eq!(models[0].cost_usd_per_1m, [1_000_000, 0, 0, 0]);

        let claude = models
            .iter()
            .find(|m| m.id == "anthropic/claude-sonnet-5.6")
            .unwrap();
        assert_eq!(claude.name, "Anthropic: Claude Sonnet 5.6");
        assert_eq!(claude.vendor, "anthropic");
        assert!(claude.supports_thinking);
        assert_eq!(claude.context_window, 1_000_000);
        assert_eq!(claude.max_output_tokens, 128_000);
        // Uses input_cache_write_5_min when input_cache_write is absent.
        assert_eq!(
            claude.cost_usd_per_1m,
            [2_000_000, 100_000, 2_500_000, 10_000_000]
        );

        let helium = models
            .iter()
            .find(|m| m.id == "google/gemini-helium")
            .unwrap();
        assert_eq!(helium.vendor, "google");
        // Prefers input_cache_write over input_cache_write_5_min.
        assert_eq!(
            helium.cost_usd_per_1m,
            [1_500_000, 75_000, 1_875_000, 7_500_000]
        );

        let astra = models
            .iter()
            .find(|m| m.id == "openai/gpt-6.3-astra")
            .unwrap();
        assert_eq!(astra.vendor, "openai");
        assert_eq!(astra.context_window, 400_000);
        assert_eq!(astra.max_output_tokens, 128_000);
        // Segmented pricing picks the base tier (`gte: "0"`), not the `gt` tier.
        assert_eq!(
            astra.cost_usd_per_1m,
            [8_000_000, 400_000, 10_000_000, 40_000_000]
        );
    }

    #[test]
    fn official_parser_rejects_models_dev_shape() {
        assert!(parse_official(b"{}").is_err());
        assert!(parse_official(b"{\"zenmux\":{\"models\":{}}}").is_err());
        assert!(parse_official(b"{\"data\":{}}").is_err());
        assert!(parse_official(b"not json").is_err());
    }

    #[test]
    fn normalizes_models_dev_payload() {
        let body = json!({
            "zenmux": {
                "models": {
                    "anthropic/claude-sonnet-4.5": {
                        "id": "anthropic/claude-sonnet-4.5",
                        "name": "Claude Sonnet 4.5",
                        "reasoning": true,
                        "limit": {"context": 200000, "output": 64000},
                        "cost": {"input": 3, "output": 15, "cache_read": 0.3, "cache_write": 3.75}
                    },
                    "z-ai/glm-4.6": {
                        "name": "GLM 4.6",
                        "limit": {"context": 204800},
                        "cost": {"input": 0.45, "output": 2.24}
                    },
                    "no-slash": {
                        "id": "no-slash",
                        "reasoning": false,
                        "cost": {"input": -1, "output": 0}
                    }
                }
            },
            "other": {"models": {}}
        });
        let models = parse_models_dev(body.to_string().as_bytes()).unwrap();
        assert_eq!(models.len(), 3);
        // Sorted by vendor then name: anthropic, no-slash(other), z-ai.
        assert_eq!(models[0].id, "anthropic/claude-sonnet-4.5");
        assert_eq!(models[0].vendor, "anthropic");
        assert!(models[0].supports_thinking);
        assert_eq!(models[0].context_window, 200_000);
        assert_eq!(models[0].max_output_tokens, 64_000);
        assert_eq!(
            models[0].cost_usd_per_1m,
            [3_000_000, 300_000, 3_750_000, 15_000_000]
        );
        let other = models.iter().find(|m| m.id == "no-slash").unwrap();
        assert_eq!(other.vendor, "other");
        assert_eq!(other.name, "no-slash");
        assert_eq!(other.max_output_tokens, 0);
        assert_eq!(other.cost_usd_per_1m, [0, 0, 0, 0]);
        let zai = models.iter().find(|m| m.id == "z-ai/glm-4.6").unwrap();
        assert_eq!(zai.vendor, "z-ai");
        assert_eq!(zai.name, "GLM 4.6");
        assert_eq!(zai.cost_usd_per_1m, [450_000, 0, 0, 2_240_000]);
    }

    #[test]
    fn models_dev_parser_rejects_payloads_without_zenmux_models() {
        assert!(parse_models_dev(b"{}").is_err());
        assert!(parse_models_dev(b"{\"zenmux\":{}}").is_err());
        assert!(parse_models_dev(b"not json").is_err());
    }

    async fn serve(body: Option<Value>) -> (String, Arc<AtomicUsize>) {
        use axum::{
            extract::State, http::StatusCode, response::IntoResponse, routing::get, Router,
        };
        #[derive(Clone)]
        struct St {
            hits: Arc<AtomicUsize>,
            body: Arc<Option<Value>>,
        }
        let hits = Arc::new(AtomicUsize::new(0));
        let st = St {
            hits: hits.clone(),
            body: Arc::new(body),
        };
        let app = Router::new()
            .route(
                "/models",
                get(|State(s): State<St>| async move {
                    s.hits.fetch_add(1, Ordering::SeqCst);
                    match s.body.as_ref() {
                        Some(body) => (
                            StatusCode::OK,
                            [("content-type", "application/json")],
                            body.to_string(),
                        )
                            .into_response(),
                        None => StatusCode::BAD_GATEWAY.into_response(),
                    }
                }),
            )
            .with_state(st);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}/models"), hits)
    }

    #[tokio::test]
    async fn falls_back_to_models_dev_only_when_primary_fails() {
        let official = json!({
            "data": [{
                "id": "google/gemini-helium",
                "display_name": "Google: Gemini Helium",
                "owned_by": "google",
                "capabilities": {"reasoning": true},
                "context_length": 1048576,
                "max_tokens": 1048576,
                "pricings": {
                    "prompt": [{"value": 1.5}],
                    "completion": [{"value": 7.5}]
                }
            }]
        });
        let dev = json!({
            "zenmux": {"models": {
                "anthropic/claude-sonnet-4.5": {
                    "id": "anthropic/claude-sonnet-4.5",
                    "name": "Claude Sonnet 4.5",
                    "reasoning": true,
                    "limit": {"context": 200000, "output": 64000},
                    "cost": {"input": 3, "output": 15, "cache_read": 0.3, "cache_write": 3.75}
                }
            }}
        });
        let (fallback_url, fallback_hits) = serve(Some(dev.clone())).await;

        // Primary succeeds: fallback is never contacted.
        let (primary_ok, primary_hits) = serve(Some(official.clone())).await;
        let (_, models) = fetch_with_urls(&primary_ok, &fallback_url).await.unwrap();
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].id, "google/gemini-helium");
        assert_eq!(primary_hits.load(Ordering::SeqCst), 1);
        assert_eq!(fallback_hits.load(Ordering::SeqCst), 0);

        // Primary HTTP 502: falls back to models.dev.
        let (primary_down, down_hits) = serve(None).await;
        let (_, models) = fetch_with_urls(&primary_down, &fallback_url).await.unwrap();
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].id, "anthropic/claude-sonnet-4.5");
        assert_eq!(models[0].vendor, "anthropic");
        assert_eq!(
            models[0].cost_usd_per_1m,
            [3_000_000, 300_000, 3_750_000, 15_000_000]
        );
        assert_eq!(down_hits.load(Ordering::SeqCst), 1);
        assert_eq!(fallback_hits.load(Ordering::SeqCst), 1);

        // Primary returns the wrong shape: still falls back.
        let (wrong_shape, _) = serve(Some(dev)).await;
        let (_, models) = fetch_with_urls(&wrong_shape, &fallback_url).await.unwrap();
        assert_eq!(models[0].id, "anthropic/claude-sonnet-4.5");
        assert_eq!(fallback_hits.load(Ordering::SeqCst), 2);

        // Both sources failing surfaces an error instead of an empty catalog.
        let (fallback_down, _) = serve(None).await;
        assert!(fetch_with_urls(&primary_down, &fallback_down)
            .await
            .is_err());
    }
}
