//! Admin catalog proxy: ZenMux model list from models.dev with an in-memory
//! cache, single-flight refresh and stale-on-error fallback.

use super::*;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::Serialize;
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;

const DEFAULT_URL: &str = "https://models.dev/api.json";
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

fn catalog_url() -> String {
    std::env::var("HUB_ZENMUX_CATALOG_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_URL.to_string())
}

fn micro_usd(cost: Option<&Value>, key: &str) -> i64 {
    cost.and_then(|c| c.get(key))
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| (v * 1_000_000.0).round() as i64)
        .unwrap_or(0)
        .clamp(0, MAX_RATE)
}

fn non_negative_i64(v: Option<&Value>) -> i64 {
    v.and_then(Value::as_i64).unwrap_or(0).max(0)
}

/// Normalizes the `zenmux.models` map from models.dev.
pub(crate) fn parse_models(body: &[u8]) -> anyhow::Result<Vec<CatalogModel>> {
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
        let vendor = id
            .split_once('/')
            .map(|(v, _)| v)
            .filter(|v| !v.is_empty())
            .unwrap_or("other")
            .to_lowercase();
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
    out.sort_by(|a, b| {
        a.vendor
            .cmp(&b.vendor)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(out)
}

async fn fetch_models() -> anyhow::Result<(DateTime<Utc>, Vec<CatalogModel>)> {
    let url = catalog_url();
    let parsed = crate::fx::validate_fetch_url(&url)?;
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
    let models = parse_models(&bytes)?;
    if models.is_empty() {
        anyhow::bail!("zenmux catalog is empty");
    }
    Ok((Utc::now(), models))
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
    use serde_json::json;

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
        let models = parse_models(body.to_string().as_bytes()).unwrap();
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
    fn rejects_payloads_without_zenmux_models() {
        assert!(parse_models(b"{}").is_err());
        assert!(parse_models(b"{\"zenmux\":{}}").is_err());
        assert!(parse_models(b"not json").is_err());
    }
}
