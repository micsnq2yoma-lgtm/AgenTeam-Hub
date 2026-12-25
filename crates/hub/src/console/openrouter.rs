//! Admin catalog proxy: OpenRouter public model catalog from the official
//! `https://openrouter.ai/api/v1/models` endpoint (no auth required), with an
//! in-memory cache, single-flight refresh, stale-on-error degradation, live
//! USD→CNY conversion for display, vendor grouping and non-text filtering.

use super::*;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::Serialize;
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;

const DEFAULT_URL: &str = "https://openrouter.ai/api/v1/models";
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
    pub supports_vision: bool,
    pub context_window: i64,
    pub max_output_tokens: i64,
    /// Micro-USD per 1M tokens: `[input, cache_read, cache_write, output]`.
    pub cost_usd_per_1m: [i64; 4],
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct CatalogModelView {
    id: String,
    name: String,
    vendor: String,
    supports_thinking: bool,
    supports_vision: bool,
    context_window: i64,
    max_output_tokens: i64,
    cost_usd_per_1m: [i64; 4],
    /// Micro-CNY per 1M tokens derived from the live USD→CNY rate.
    cost_cny_per_1m: Option<[i64; 4]>,
}

#[derive(Default)]
pub struct OpenRouterCache {
    state: AsyncMutex<Option<Entry>>,
    fetch: AsyncMutex<()>,
}

#[derive(Clone)]
struct Entry {
    fetched_at: DateTime<Utc>,
    models: Vec<CatalogModel>,
}

impl OpenRouterCache {
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(serde::Deserialize)]
pub(super) struct OpenRouterQuery {
    refresh: Option<String>,
}

fn env_url() -> String {
    std::env::var("HUB_OPENROUTER_CATALOG_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_URL.to_string())
}

fn parse_price(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::String(s) => s.trim().parse::<f64>().ok(),
        Value::Number(n) => n.as_f64(),
        _ => None,
    }
}

/// OpenRouter publishes USD per single token as decimal strings. Convert to
/// micro-USD per 1M tokens (`price * 1e6 * 1e6`) with missing, malformed or
/// negative values (e.g. `"-1"`) clamped safely to zero.
fn price_micro_usd(pricing: Option<&Value>, key: &str) -> i64 {
    let Some(per_token) = parse_price(pricing.and_then(|p| p.get(key))) else {
        return 0;
    };
    if !per_token.is_finite() || per_token < 0.0 {
        return 0;
    }
    let micro = (per_token * 1_000_000_000_000.0).round();
    if !micro.is_finite() {
        return 0;
    }
    micro.clamp(0.0, MAX_RATE as f64) as i64
}

fn non_negative_i64(v: Option<&Value>) -> i64 {
    let n = match v {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_u64().and_then(|u| i64::try_from(u).ok()))
            .or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f as i64)),
        Some(Value::String(s)) => s.trim().parse::<i64>().ok(),
        _ => None,
    };
    n.unwrap_or(0).max(0)
}

fn lowercase_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn modality_sides(modality: Option<&Value>) -> (Option<Vec<String>>, Option<Vec<String>>) {
    let Some(raw) = modality.and_then(Value::as_str).map(str::trim) else {
        return (None, None);
    };
    let Some((input, output)) = raw.split_once("->") else {
        let tokens: Vec<String> = raw
            .split(['+', ',', '|'])
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        return (
            if tokens.is_empty() {
                None
            } else {
                Some(tokens)
            },
            None,
        );
    };
    let split = |side: &str| -> Option<Vec<String>> {
        let tokens: Vec<String> = side
            .split(['+', ',', '|'])
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if tokens.is_empty() {
            None
        } else {
            Some(tokens)
        }
    };
    (split(input), split(output))
}

/// Keep models that can produce text. OpenRouter publishes
/// `architecture.output_modalities` and/or `architecture.modality`
/// (`"text+image->text"`); when unknown, keep the model.
fn outputs_text(architecture: Option<&Value>) -> bool {
    let arch = architecture;
    let declared = lowercase_list(arch.and_then(|a| a.get("output_modalities")));
    if !declared.is_empty() {
        return declared.iter().any(|m| m == "text");
    }
    let (_, output) = modality_sides(arch.and_then(|a| a.get("modality")));
    match output {
        Some(tokens) => tokens.iter().any(|m| m == "text"),
        None => true,
    }
}

fn supports_vision(architecture: Option<&Value>) -> bool {
    let declared = lowercase_list(architecture.and_then(|a| a.get("input_modalities")));
    if !declared.is_empty() {
        return declared.iter().any(|m| m == "image");
    }
    let (input, _) = modality_sides(architecture.and_then(|a| a.get("modality")));
    input.is_some_and(|tokens| tokens.iter().any(|m| m == "image"))
}

fn supports_thinking(obj: &serde_json::Map<String, Value>) -> bool {
    lowercase_list(obj.get("supported_parameters"))
        .iter()
        .any(|p| p == "reasoning" || p == "include_reasoning")
}

fn vendor_from_id(id: &str) -> String {
    id.split_once('/')
        .map(|(v, _)| v.trim())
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

/// Normalizes the public OpenRouter `/api/v1/models` payload (`{data: [...]}`).
pub(crate) fn parse_openrouter(body: &[u8]) -> anyhow::Result<Vec<CatalogModel>> {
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
        let architecture = obj.get("architecture");
        if !outputs_text(architecture) {
            continue;
        }
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| id.clone());
        let vendor = vendor_from_id(&id);
        // Meta-router entries would leak the upstream channel name through the
        // client catalog when enabled, so they are never offered.
        if vendor == "openrouter" {
            continue;
        }
        let top_provider = obj.get("top_provider");
        let context_window = {
            let direct = non_negative_i64(obj.get("context_length"));
            if direct > 0 {
                direct
            } else {
                non_negative_i64(top_provider.and_then(|t| t.get("context_length")))
            }
        };
        let pricing = obj.get("pricing");
        out.push(CatalogModel {
            id,
            name,
            vendor,
            supports_thinking: supports_thinking(obj),
            supports_vision: supports_vision(architecture),
            context_window,
            max_output_tokens: non_negative_i64(
                top_provider.and_then(|t| t.get("max_completion_tokens")),
            ),
            cost_usd_per_1m: [
                price_micro_usd(pricing, "prompt"),
                price_micro_usd(pricing, "input_cache_read"),
                price_micro_usd(pricing, "input_cache_write"),
                price_micro_usd(pricing, "completion"),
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
        anyhow::bail!("openrouter catalog upstream returned {}", response.status());
    }
    if response
        .content_length()
        .is_some_and(|n| n as usize > MAX_BODY)
    {
        anyhow::bail!("openrouter catalog response too large");
    }
    let bytes = response.bytes().await?;
    if bytes.len() > MAX_BODY {
        anyhow::bail!("openrouter catalog response too large");
    }
    Ok(bytes.to_vec())
}

async fn fetch_with_url(url: &str) -> anyhow::Result<(DateTime<Utc>, Vec<CatalogModel>)> {
    let bytes = fetch_body(url).await?;
    let models = parse_openrouter(&bytes)?;
    if models.is_empty() {
        anyhow::bail!("openrouter catalog is empty");
    }
    Ok((Utc::now(), models))
}

async fn fetch_models() -> anyhow::Result<(DateTime<Utc>, Vec<CatalogModel>)> {
    fetch_with_url(&env_url()).await
}

/// Reads the live USD→CNY rate using the same precedence as `/api/admin/fx/live`.
async fn display_fx(pool: &PgPool) -> Option<i64> {
    let today = crate::fx::shanghai_today();
    match crate::fx::latest_daily(pool, today, crate::fx::CURRENCY_USD).await {
        Ok(Some(row)) => return Some(row.cny_micro_per_unit),
        Ok(None) => {}
        Err(err) => tracing::warn!(error = %err, "openrouter catalog live fx lookup failed"),
    }
    match crate::fx::latest_monthly(pool, today, crate::fx::CURRENCY_USD).await {
        Ok(Some((_, micro))) => Some(micro),
        Ok(None) => None,
        Err(err) => {
            tracing::warn!(error = %err, "openrouter catalog monthly fx lookup failed");
            None
        }
    }
}

fn view(model: &CatalogModel, fx: Option<i64>) -> CatalogModelView {
    let cost_cny_per_1m = fx.and_then(|fx| {
        crate::fx::convert_rates(&model.cost_usd_per_1m, fx)
            .ok()
            .and_then(|rates| <[i64; 4]>::try_from(rates).ok())
    });
    CatalogModelView {
        id: model.id.clone(),
        name: model.name.clone(),
        vendor: model.vendor.clone(),
        supports_thinking: model.supports_thinking,
        supports_vision: model.supports_vision,
        context_window: model.context_window,
        max_output_tokens: model.max_output_tokens,
        cost_usd_per_1m: model.cost_usd_per_1m,
        cost_cny_per_1m,
    }
}

fn payload(
    fetched_at: DateTime<Utc>,
    stale: bool,
    models: &[CatalogModel],
    fx: Option<i64>,
) -> Json<Value> {
    let views: Vec<CatalogModelView> = models.iter().map(|m| view(m, fx)).collect();
    Json(json!({
        "fetched_at": fetched_at,
        "stale": stale,
        "fx_cny_micro_per_unit": fx,
        "fx_rate": fx.map(crate::fx::rate_number),
        "models": views,
    }))
}

/// `GET /api/admin/catalog/openrouter[?refresh=1]`.
pub(super) async fn openrouter(
    State(c): State<C>,
    Query(q): Query<OpenRouterQuery>,
) -> Result<Json<Value>> {
    let force = matches!(q.refresh.as_deref(), Some("1" | "true"));
    let started = Utc::now();
    if !force {
        let state = c.openrouter.state.lock().await;
        if let Some(entry) = state.as_ref() {
            if Utc::now().signed_duration_since(entry.fetched_at) < TTL {
                let fx = display_fx(&c.pool).await;
                return Ok(payload(entry.fetched_at, false, &entry.models, fx));
            }
        }
    }
    // Single-flight: only one upstream fetch at a time; waiters reuse its result.
    let _guard = c.openrouter.fetch.lock().await;
    {
        let state = c.openrouter.state.lock().await;
        if let Some(entry) = state.as_ref() {
            let fresh = Utc::now().signed_duration_since(entry.fetched_at) < TTL;
            if fresh && (!force || entry.fetched_at >= started) {
                let fx = display_fx(&c.pool).await;
                return Ok(payload(entry.fetched_at, false, &entry.models, fx));
            }
        }
    }
    match fetch_models().await {
        Ok((fetched_at, models)) => {
            let mut state = c.openrouter.state.lock().await;
            *state = Some(Entry {
                fetched_at,
                models: models.clone(),
            });
            drop(state);
            let fx = display_fx(&c.pool).await;
            Ok(payload(fetched_at, false, &models, fx))
        }
        Err(err) => {
            tracing::warn!(error = %err, "openrouter catalog refresh failed");
            let state = c.openrouter.state.lock().await;
            match state.as_ref() {
                Some(entry) => {
                    let fetched_at = entry.fetched_at;
                    let models = entry.models.clone();
                    drop(state);
                    let fx = display_fx(&c.pool).await;
                    Ok(payload(fetched_at, true, &models, fx))
                }
                None => Err(S::BAD_GATEWAY),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> Value {
        json!({
            "data": [
                {
                    "id": "anthropic/claude-opus-4.6",
                    "name": "Anthropic: Claude Opus 4.6",
                    "context_length": 200000,
                    "architecture": {
                        "modality": "text+image->text",
                        "input_modalities": ["image", "text"],
                        "output_modalities": ["text"]
                    },
                    "pricing": {
                        "prompt": "0.000015",
                        "completion": "0.000075",
                        "input_cache_read": "0.0000015",
                        "input_cache_write": "0.00001875"
                    },
                    "top_provider": {"context_length": 200000, "max_completion_tokens": 64000},
                    "supported_parameters": ["temperature", "reasoning", "include_reasoning"]
                },
                {
                    "id": "openai/gpt-5",
                    "name": "OpenAI: GPT-5",
                    "context_length": 400000,
                    "architecture": {
                        "modality": "text+image->text",
                        "input_modalities": ["text"],
                        "output_modalities": ["text"]
                    },
                    "pricing": {
                        "prompt": "0.00000125",
                        "completion": "0.00001",
                        "input_cache_read": "-1",
                        "input_cache_write": "not-a-number"
                    },
                    "top_provider": {"max_completion_tokens": 128000},
                    "supported_parameters": ["temperature"]
                },
                {
                    "id": "google/gemini-image",
                    "name": "Google: Gemini Image",
                    "architecture": {"modality": "text->image", "output_modalities": ["image"]},
                    "pricing": {"prompt": "0.000001", "completion": "0"},
                    "supported_parameters": []
                },
                {
                    "id": "deepseek/deepseek-v3.2",
                    "architecture": {"modality": "text->text"},
                    "context_length": 128000,
                    "pricing": {"prompt": "0.00000028", "completion": "0.00000042"},
                    "top_provider": {"max_completion_tokens": 8192},
                    "supported_parameters": ["include_reasoning"]
                },
                {
                    "id": "openrouter/auto",
                    "name": "OpenRouter: Auto",
                    "architecture": {"modality": "text->text"},
                    "pricing": {"prompt": "-1", "completion": "-1"},
                    "supported_parameters": []
                }
            ]
        })
    }

    #[test]
    fn normalizes_openrouter_payload_filters_non_text_and_clamps_pricing() {
        let models = parse_openrouter(fixture().to_string().as_bytes()).unwrap();
        // Gemini image model and OpenRouter meta-router entries are filtered
        // out; sorted by vendor then name.
        assert_eq!(models.len(), 3);
        assert_eq!(models[0].vendor, "anthropic");
        assert_eq!(models[1].vendor, "deepseek");
        assert_eq!(models[2].vendor, "openai");

        let claude = &models[0];
        assert_eq!(claude.id, "anthropic/claude-opus-4.6");
        assert_eq!(claude.name, "Anthropic: Claude Opus 4.6");
        assert!(claude.supports_thinking);
        assert!(claude.supports_vision);
        assert_eq!(claude.context_window, 200_000);
        assert_eq!(claude.max_output_tokens, 64_000);
        assert_eq!(
            claude.cost_usd_per_1m,
            [15_000_000, 1_500_000, 18_750_000, 75_000_000]
        );

        let deepseek = &models[1];
        // Falls back to id when name is missing; `include_reasoning` enables reasoning.
        assert_eq!(deepseek.name, "deepseek/deepseek-v3.2");
        assert!(deepseek.supports_thinking);
        assert!(!deepseek.supports_vision);
        assert_eq!(deepseek.cost_usd_per_1m, [280_000, 0, 0, 420_000]);

        let gpt = &models[2];
        assert!(!gpt.supports_thinking);
        assert!(!gpt.supports_vision);
        assert_eq!(gpt.context_window, 400_000);
        assert_eq!(gpt.max_output_tokens, 128_000);
        // Negative and non-numeric prices are clamped safely to zero.
        assert_eq!(gpt.cost_usd_per_1m, [1_250_000, 0, 0, 10_000_000]);
    }

    #[test]
    fn clamps_abnormal_prices_and_keeps_unknown_output_modality() {
        let body = json!({
            "data": [
                {
                    "id": "acme/rocket-1",
                    "name": "Rocket 1",
                    "pricing": {
                        "prompt": -5,
                        "completion": "-0.5",
                        "input_cache_read": null,
                        "input_cache_write": "1e30"
                    }
                },
                {
                    "id": "acme/empty-price",
                    "pricing": {"prompt": " ", "completion": "NaN"}
                }
            ]
        });
        let models = parse_openrouter(body.to_string().as_bytes()).unwrap();
        assert_eq!(models.len(), 2);
        let rocket = models.iter().find(|m| m.id == "acme/rocket-1").unwrap();
        assert_eq!(rocket.cost_usd_per_1m, [0, 0, MAX_RATE, 0]);
        assert_eq!(rocket.vendor, "acme");
        let empty = models.iter().find(|m| m.id == "acme/empty-price").unwrap();
        assert_eq!(empty.cost_usd_per_1m, [0, 0, 0, 0]);
    }

    #[test]
    fn parser_rejects_payload_without_data_array() {
        assert!(parse_openrouter(b"{}").is_err());
        assert!(parse_openrouter(b"{\"data\":{}}").is_err());
        assert!(parse_openrouter(b"not json").is_err());
    }

    #[test]
    fn converts_prices_to_cny_with_live_rate() {
        let models = parse_openrouter(fixture().to_string().as_bytes()).unwrap();
        let claude = &models[0];
        let fx = 7_123_456;
        let cny = view(claude, Some(fx)).cost_cny_per_1m.unwrap();
        assert_eq!(
            cny.to_vec(),
            crate::fx::convert_rates(&claude.cost_usd_per_1m, fx).unwrap()
        );
        // 15 USD * 7.123456 = 106.851840 CNY -> 106_851_840 micro-CNY.
        assert_eq!(cny[0], 106_851_840);
        assert_eq!(view(claude, None).cost_cny_per_1m, None);
    }
}
