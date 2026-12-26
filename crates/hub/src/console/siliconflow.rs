//! SiliconFlow (硅基流动) official model picker catalog.
//!
//! Fetches the full `/v1/models` catalog using either the explicitly requested
//! route (`?route_id=...`) or the first enabled SiliconFlow credential, filters
//! non-chat models with `NON_CHAT_KEYWORDS`, and merges with `/v1/models?sub_type=chat`
//! when available so newly launched chat models without a `sub_type=chat` tag
//! are never missed. When no credential exists or the fetch fails, returns a
//! built-in hot domestic flagship fallback labeled `source: "fallback"` with a
//! clear, secret-free diagnostic message.

use super::*;
use axum::extract::Query;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const DEFAULT_BASE_URL: &str = "https://api.siliconflow.cn";
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const MAX_BODY: usize = 16 * 1024 * 1024;

/// Keywords that identify non-chat models (OCR, embeddings, rerankers,
/// speech/audio, image/video generation, safety classifiers, …) in a
/// `/v1/models` response. Applied to both the full and chat-filtered
/// endpoints so non-chat models never reach the chat catalog.
const NON_CHAT_KEYWORDS: [&str; 41] = [
    "embedding",
    "embed",
    "reranker",
    "rerank",
    "bge-",
    "whisper",
    "sensevoice",
    "cosyvoice",
    "fish-speech",
    "indextts",
    "chattts",
    "melotts",
    "f5-tts",
    "kokoro",
    "funasr",
    "paraformer",
    "tele-speech",
    "tts",
    "speech",
    "audio",
    "asr",
    "music",
    "flux",
    "stable-diffusion",
    "sdxl",
    "kolors",
    "cogview",
    "cogvideo",
    "hunyuanvideo",
    "ltx-video",
    "mochi",
    "seedream",
    "seedance",
    "image",
    "video",
    "t2v",
    "i2v",
    "wan2",
    "wan-ai",
    "ocr",
    "moderation",
];

#[derive(Debug, Default, Deserialize)]
pub(super) struct SiliconFlowQuery {
    #[serde(default)]
    pub route_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SiliconFlowModel {
    pub public_model_id: String,
    pub upstream_model_id: String,
    pub display_name: String,
    pub family: String,
    /// Whether this is a `Pro/...` upstream model (dedicated provisioning).
    pub is_pro: bool,
    pub supports_thinking: bool,
    pub context_window: i64,
    pub max_output_tokens: i64,
    pub currency: &'static str,
    /// Micro-CNY per 1M tokens: `[input, cache_read, cache_write, output]`.
    /// Only meaningful when `pricing_known` is true.
    pub cost_cny_per_1m: [i64; 4],
    /// False when SiliconFlow has not published a price for this model (or it
    /// is not in the built-in official metadata table). The console must show
    /// "待填定价" instead of a fake `¥0.00`.
    pub pricing_known: bool,
}

/// Built-in official SiliconFlow (CNY) metadata, keyed by the lowercase last
/// path segment of the upstream model id. Prices are in micro-CNY per 1M
/// tokens: `[input, cache_read, cache_write, output]`. `None` means SiliconFlow
/// has not published a flat price (e.g. tiered or time-of-day billing).
#[derive(Debug, Clone, Copy)]
struct OfficialMeta {
    tail: &'static str,
    context_window: i64,
    max_output_tokens: i64,
    cost_cny_per_1m: Option<[i64; 4]>,
}

const M: i64 = 1_000_000;

const OFFICIAL_METADATA: &[OfficialMeta] = &[
    // ---- DeepSeek ----
    OfficialMeta {
        tail: "deepseek-v3.2",
        context_window: 163_840,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([4 * M, 400_000, 0, 6 * M]),
    },
    OfficialMeta {
        tail: "deepseek-v3.2-exp",
        context_window: 163_840,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([2 * M, 400_000, 0, 3 * M]),
    },
    OfficialMeta {
        tail: "deepseek-v3.1-terminus",
        context_window: 163_840,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([4 * M, 400_000, 0, 12 * M]),
    },
    OfficialMeta {
        tail: "deepseek-v3.1",
        context_window: 163_840,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([4 * M, 400_000, 0, 12 * M]),
    },
    OfficialMeta {
        tail: "deepseek-v3",
        context_window: 65_536,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([2 * M, 0, 0, 8 * M]),
    },
    OfficialMeta {
        tail: "deepseek-r1",
        context_window: 163_840,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([4 * M, 0, 0, 16 * M]),
    },
    OfficialMeta {
        tail: "deepseek-r1-0528",
        context_window: 163_840,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([4 * M, 0, 0, 16 * M]),
    },
    OfficialMeta {
        tail: "deepseek-v4-pro",
        context_window: 1_049_000,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([12 * M, M, 0, 24 * M]),
    },
    // ---- Qwen ----
    OfficialMeta {
        tail: "qwen3-235b-a22b-instruct-2507",
        context_window: 262_144,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([2_500_000, 0, 0, 10 * M]),
    },
    OfficialMeta {
        tail: "qwen3-235b-a22b-thinking-2507",
        context_window: 262_144,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([2_500_000, 0, 0, 10 * M]),
    },
    OfficialMeta {
        tail: "qwen3-235b-a22b",
        context_window: 131_072,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([2_500_000, 0, 0, 10 * M]),
    },
    OfficialMeta {
        tail: "qwen3-32b",
        context_window: 131_072,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([M, 0, 0, 4 * M]),
    },
    OfficialMeta {
        tail: "qwen3-30b-a3b",
        context_window: 131_072,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([700_000, 0, 0, 2_800_000]),
    },
    OfficialMeta {
        tail: "qwen3-14b",
        context_window: 131_072,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([500_000, 0, 0, 2 * M]),
    },
    OfficialMeta {
        tail: "qwen3-8b",
        context_window: 131_072,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([0, 0, 0, 0]),
    },
    OfficialMeta {
        tail: "qwen3-coder-480b-a35b-instruct",
        context_window: 262_144,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([4 * M, 0, 0, 16 * M]),
    },
    OfficialMeta {
        tail: "qwen3-coder-30b-a3b-instruct",
        context_window: 262_144,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([700_000, 0, 0, 2_800_000]),
    },
    OfficialMeta {
        tail: "qwen3.5-397b-a17b",
        context_window: 262_144,
        max_output_tokens: 8_192,
        cost_cny_per_1m: None,
    },
    OfficialMeta {
        tail: "qwen3.5-122b-a10b",
        context_window: 262_144,
        max_output_tokens: 8_192,
        cost_cny_per_1m: None,
    },
    OfficialMeta {
        tail: "qwen3.5-35b-a3b",
        context_window: 262_144,
        max_output_tokens: 8_192,
        cost_cny_per_1m: None,
    },
    OfficialMeta {
        tail: "qwen3.5-27b",
        context_window: 262_144,
        max_output_tokens: 8_192,
        cost_cny_per_1m: None,
    },
    OfficialMeta {
        tail: "qwen3.5-9b",
        context_window: 262_144,
        max_output_tokens: 8_192,
        cost_cny_per_1m: None,
    },
    OfficialMeta {
        tail: "qwen3.5-4b",
        context_window: 262_144,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([0, 0, 0, 0]),
    },
    // ---- GLM ----
    OfficialMeta {
        tail: "glm-4.7",
        context_window: 204_800,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([3 * M, 600_000, 0, 14 * M]),
    },
    OfficialMeta {
        tail: "glm-4.6",
        context_window: 204_800,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([4 * M, 0, 0, 16 * M]),
    },
    OfficialMeta {
        tail: "glm-4.5",
        context_window: 131_072,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([3_500_000, 0, 0, 14 * M]),
    },
    OfficialMeta {
        tail: "glm-4.5-air",
        context_window: 131_072,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([M, 0, 0, 6 * M]),
    },
    OfficialMeta {
        tail: "glm-5",
        context_window: 204_800,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([4 * M, 0, 0, 18 * M]),
    },
    OfficialMeta {
        tail: "glm-z1-9b-0414",
        context_window: 131_072,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([0, 0, 0, 0]),
    },
    // ---- Kimi ----
    OfficialMeta {
        tail: "kimi-k2-instruct",
        context_window: 131_072,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([4 * M, 0, 0, 16 * M]),
    },
    OfficialMeta {
        tail: "kimi-k2-instruct-0905",
        context_window: 262_144,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([4 * M, 0, 0, 16 * M]),
    },
    OfficialMeta {
        tail: "kimi-k2-thinking",
        context_window: 262_144,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([4 * M, 0, 0, 16 * M]),
    },
    OfficialMeta {
        tail: "kimi-k2.5",
        context_window: 262_144,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([4 * M, 700_000, 0, 21 * M]),
    },
    OfficialMeta {
        tail: "kimi-k2.6",
        context_window: 262_144,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([6_500_000, 1_100_000, 0, 27 * M]),
    },
    OfficialMeta {
        tail: "kimi-k2.7-code",
        context_window: 262_144,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([6_500_000, 1_300_000, 0, 27 * M]),
    },
    // ---- MiniMax ----
    OfficialMeta {
        tail: "minimax-m2.5",
        context_window: 204_800,
        max_output_tokens: 8_192,
        cost_cny_per_1m: Some([2_100_000, 0, 0, 8_400_000]),
    },
    OfficialMeta {
        tail: "minimax-m2.1",
        context_window: 204_800,
        max_output_tokens: 8_192,
        cost_cny_per_1m: None,
    },
    OfficialMeta {
        tail: "minimax-m2",
        context_window: 204_800,
        max_output_tokens: 8_192,
        cost_cny_per_1m: None,
    },
];

fn official_meta(upstream: &str) -> Option<&'static OfficialMeta> {
    let tail = upstream
        .rsplit('/')
        .next()
        .unwrap_or(upstream)
        .trim()
        .to_ascii_lowercase();
    OFFICIAL_METADATA.iter().find(|m| m.tail == tail)
}

fn family_label(family: &str) -> &'static str {
    match family {
        "deepseek" => "DeepSeek",
        "qwen" => "通义千问 Qwen",
        "glm" => "智谱 GLM",
        "kimi" => "Kimi",
        "minimax" => "MiniMax",
        _ => "其他",
    }
}

fn family_of(id: &str, name: &str) -> String {
    let family = crate::llm::service::model_family_vendor(id, name);
    if family.is_empty() {
        "other".into()
    } else {
        family
    }
}

fn is_pro_upstream(upstream: &str) -> bool {
    upstream.trim().to_ascii_lowercase().starts_with("pro/")
}

/// Derive a clean, URL-safe public model id from the upstream provider id.
/// `Pro/...` upstreams get a `pro-` prefix so they never collide with the
/// standard model of the same name (e.g. `pro-deepseek-r1` vs
/// `deepseek-r1`).
fn clean_public_id(upstream: &str) -> String {
    let last = upstream.rsplit('/').next().unwrap_or(upstream).trim();
    let mut out = String::with_capacity(last.len());
    for ch in last.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    let base = if trimmed.is_empty() {
        "model".to_string()
    } else {
        trimmed
    };
    if is_pro_upstream(upstream) {
        format!("pro-{base}")
    } else {
        base
    }
}

fn clean_display_name(upstream: &str) -> String {
    upstream
        .rsplit('/')
        .next()
        .unwrap_or(upstream)
        .trim()
        .to_string()
}

fn looks_thinking(haystack: &str) -> bool {
    let hay = haystack.to_ascii_lowercase();
    [
        "reasoner",
        "thinking",
        "deepseek-r1",
        "deepseek-v3",
        "deepseek-v4",
        "qwen3",
        "qwq",
        "glm-4.5",
        "glm-4.6",
        "glm-4.7",
        "glm-5",
        "kimi-k2.5",
        "kimi-k2.6",
        "kimi-k2.7",
        "minimax-m2",
    ]
    .iter()
    .any(|needle| hay.contains(needle))
}

fn non_negative(v: Option<&Value>) -> i64 {
    v.and_then(Value::as_i64).unwrap_or(0).max(0)
}

/// Built-in fallback catalog of hot domestic flagship models, enriched with
/// official SiliconFlow pricing and context metadata. Both `Pro/...` and
/// standard upstreams are listed so their distinct public ids stay visible.
fn fallback_models() -> Vec<SiliconFlowModel> {
    let rows: [(&str, &str, bool); 11] = [
        ("Pro/deepseek-ai/DeepSeek-V3.2", "DeepSeek V3.2", true),
        ("deepseek-ai/DeepSeek-V3.2", "DeepSeek V3.2", true),
        ("Pro/deepseek-ai/DeepSeek-R1", "DeepSeek R1", true),
        ("deepseek-ai/DeepSeek-R1", "DeepSeek R1", true),
        (
            "Qwen/Qwen3-235B-A22B-Instruct-2507",
            "Qwen3 235B A22B",
            true,
        ),
        (
            "Qwen/Qwen3-Coder-480B-A35B-Instruct",
            "Qwen3 Coder 480B A35B",
            false,
        ),
        ("zai-org/GLM-4.7", "GLM-4.7", true),
        ("zai-org/GLM-5", "GLM-5", true),
        ("moonshotai/Kimi-K2.5", "Kimi K2.5", true),
        ("moonshotai/Kimi-K2-Instruct", "Kimi K2 Instruct", false),
        ("MiniMaxAI/MiniMax-M2.5", "MiniMax M2.5", true),
    ];
    rows.iter()
        .map(|(upstream, display, thinking)| {
            let meta = official_meta(upstream);
            let (cost, pricing_known) = meta
                .and_then(|m| m.cost_cny_per_1m)
                .map(|cost| (cost, true))
                .unwrap_or(([0; 4], false));
            SiliconFlowModel {
                public_model_id: clean_public_id(upstream),
                upstream_model_id: (*upstream).into(),
                display_name: (*display).into(),
                family: family_of(upstream, display),
                is_pro: is_pro_upstream(upstream),
                supports_thinking: *thinking,
                context_window: meta.map(|m| m.context_window).unwrap_or(0),
                max_output_tokens: meta.map(|m| m.max_output_tokens).unwrap_or(0),
                currency: "CNY",
                cost_cny_per_1m: cost,
                pricing_known,
            }
        })
        .collect()
}

fn is_non_chat_model(upstream: &str, display: &str) -> bool {
    let hay = format!("{upstream} {display}").to_ascii_lowercase();
    NON_CHAT_KEYWORDS.iter().any(|needle| hay.contains(needle))
        || hay.contains("-guard")
        || hay.contains("/guard")
        || hay.contains("guard-")
}

fn parse_live_filtered(body: &[u8]) -> anyhow::Result<Vec<SiliconFlowModel>> {
    let root: Value = serde_json::from_slice(body)?;
    let data = root
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| root.get("models").and_then(Value::as_array))
        .ok_or_else(|| anyhow::anyhow!("data[] missing"))?;
    let mut out: Vec<SiliconFlowModel> = Vec::new();
    for item in data {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let upstream = obj
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if upstream.is_empty() {
            continue;
        }
        if out
            .iter()
            .any(|m| m.upstream_model_id.eq_ignore_ascii_case(&upstream))
        {
            continue;
        }
        let display = obj
            .get("display_name")
            .or_else(|| obj.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| clean_display_name(&upstream));
        if is_non_chat_model(&upstream, &display) {
            continue;
        }
        let family = family_of(&upstream, &display);
        let thinking_flag = obj
            .get("supports_thinking")
            .and_then(Value::as_bool)
            .or_else(|| {
                obj.get("capabilities")
                    .and_then(|c| c.get("reasoning"))
                    .and_then(Value::as_bool)
            })
            .or_else(|| obj.get("reasoning").and_then(Value::as_bool));
        let supports_thinking =
            thinking_flag.unwrap_or_else(|| looks_thinking(&format!("{upstream} {display}")));
        let api_context = non_negative(
            obj.get("context_length")
                .or_else(|| obj.get("context_window"))
                .or_else(|| obj.get("max_context_length")),
        );
        let api_max_output = non_negative(
            obj.get("max_tokens")
                .or_else(|| obj.get("max_output_tokens")),
        );
        let meta = official_meta(&upstream);
        let context_window = if api_context > 0 {
            api_context
        } else {
            meta.map(|m| m.context_window).unwrap_or(0)
        };
        let max_output_tokens = if api_max_output > 0 {
            api_max_output
        } else {
            meta.map(|m| m.max_output_tokens).unwrap_or(0)
        };
        let (cost_cny_per_1m, pricing_known) = meta
            .and_then(|m| m.cost_cny_per_1m)
            .map(|cost| (cost, true))
            .unwrap_or(([0; 4], false));
        out.push(SiliconFlowModel {
            public_model_id: clean_public_id(&upstream),
            is_pro: is_pro_upstream(&upstream),
            upstream_model_id: upstream,
            display_name: display,
            family,
            supports_thinking,
            context_window,
            max_output_tokens,
            currency: "CNY",
            cost_cny_per_1m,
            pricing_known,
        });
    }
    Ok(out)
}

fn sort_models(models: &mut [SiliconFlowModel]) {
    models.sort_by(|a, b| {
        a.family
            .cmp(&b.family)
            .then_with(|| {
                a.display_name
                    .to_lowercase()
                    .cmp(&b.display_name.to_lowercase())
            })
            .then_with(|| a.upstream_model_id.cmp(&b.upstream_model_id))
    });
}

fn families_json(models: &[SiliconFlowModel]) -> Vec<Value> {
    const ORDER: [&str; 6] = ["deepseek", "qwen", "glm", "kimi", "minimax", "other"];
    let mut grouped: BTreeMap<String, Vec<&SiliconFlowModel>> = BTreeMap::new();
    for model in models {
        grouped.entry(model.family.clone()).or_default().push(model);
    }
    let mut keys: Vec<String> = grouped.keys().cloned().collect();
    keys.sort_by_key(|family| {
        ORDER
            .iter()
            .position(|k| k == family)
            .unwrap_or(ORDER.len())
    });
    keys.into_iter()
        .map(|family| {
            let items = grouped.remove(&family).unwrap_or_default();
            json!({
                "family": family,
                "label": family_label(&family),
                "models": items,
            })
        })
        .collect()
}

fn catalog_json(
    source: &str,
    error: Option<String>,
    endpoint_hint: Option<String>,
    mut models: Vec<SiliconFlowModel>,
) -> Value {
    sort_models(&mut models);
    let families = families_json(&models);
    json!({
        "source": source,
        "fetched_at": Utc::now(),
        "currency": "CNY",
        "default_currency": "CNY",
        "group_key": "siliconflow",
        "endpoint_hint": endpoint_hint,
        "error": error,
        "families": families,
        "models": models,
    })
}

/// Produce a safe, secret-free origin hint (`scheme://host[:port]`) for console diagnostics.
fn sanitized_endpoint_hint(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    if let Ok(parsed) = reqwest::Url::parse(trimmed) {
        if let Some(host) = parsed.host_str() {
            return match parsed.port() {
                Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
                None => format!("{}://{host}", parsed.scheme()),
            };
        }
    }
    DEFAULT_BASE_URL.to_string()
}

/// Ensure no part of the decrypted API key can ever leak into a diagnostic message.
fn scrub_secret(msg: String, api_key: &str) -> String {
    let key = api_key.trim();
    if key.is_empty() {
        return msg;
    }
    msg.replace(key, "[REDACTED]")
}

/// Normalize a configured SiliconFlow base URL into the prefix that serves
/// `/v1/models`, dropping trailing `/`, `/v1/messages` and `/v1`.
fn normalize_base_url(base_url: &str) -> String {
    let mut base = base_url.trim().trim_end_matches('/').to_string();
    for suffix in ["/v1/messages", "/v1"] {
        if let Some(stripped) = base
            .strip_suffix(suffix)
            .filter(|stripped| !stripped.is_empty())
        {
            base = stripped.trim_end_matches('/').to_string();
            break;
        }
    }
    if base.is_empty() {
        DEFAULT_BASE_URL.to_string()
    } else {
        base
    }
}

/// Primary full catalog URL (`/v1/models`) and the secondary chat-filtered URL
/// (`/v1/models?sub_type=chat`). Querying the full `/v1/models` first avoids
/// missing newly launched chat models that SiliconFlow has not tagged with
/// `sub_type=chat` yet; merging with `sub_type=chat` ensures nothing is lost
/// if an upstream proxy only populates one view.
/// A non-empty `HUB_SILICONFLOW_CATALOG_URL` wins (tests point it at a mock).
fn catalog_endpoints(override_url: Option<&str>, base_url: &str) -> (String, String) {
    if let Some(override_url) = override_url.map(str::trim).filter(|s| !s.is_empty()) {
        let base_override = override_url
            .split(['?', '#'])
            .next()
            .unwrap_or(override_url)
            .to_string();
        if base_override != override_url {
            return (base_override, override_url.to_string());
        }
        return (override_url.to_string(), override_url.to_string());
    }
    let base = normalize_base_url(base_url);
    (
        format!("{base}/v1/models"),
        format!("{base}/v1/models?sub_type=chat"),
    )
}

/// Merge two parsed SiliconFlow model lists by `upstream_model_id` (case-insensitive),
/// preferring entries with richer metadata (known pricing or positive token limits).
fn merge_catalog_models(
    primary: Vec<SiliconFlowModel>,
    secondary: Vec<SiliconFlowModel>,
) -> Vec<SiliconFlowModel> {
    let mut merged: Vec<SiliconFlowModel> = Vec::with_capacity(primary.len() + secondary.len());
    for item in primary.into_iter().chain(secondary) {
        if let Some(existing) = merged.iter_mut().find(|m| {
            m.upstream_model_id
                .eq_ignore_ascii_case(&item.upstream_model_id)
        }) {
            if !existing.pricing_known && item.pricing_known {
                existing.pricing_known = true;
                existing.cost_cny_per_1m = item.cost_cny_per_1m;
            }
            if existing.context_window == 0 && item.context_window > 0 {
                existing.context_window = item.context_window;
            }
            if existing.max_output_tokens == 0 && item.max_output_tokens > 0 {
                existing.max_output_tokens = item.max_output_tokens;
            }
            if !existing.supports_thinking && item.supports_thinking {
                existing.supports_thinking = true;
            }
        } else {
            merged.push(item);
        }
    }
    merged
}

fn status_error(code: u16, endpoint_hint: &str) -> String {
    if code == 401 || code == 403 {
        format!(
            "硅基流动官方目录（{endpoint_hint}）返回 HTTP {code}（请检查 API Key 是否有效、前缀是否为硅基流动标准密钥，以及账户余额），当前显示内置兜底目录"
        )
    } else {
        format!("硅基流动官方目录（{endpoint_hint}）返回 HTTP {code}，已使用内置兜底目录")
    }
}

#[derive(Debug)]
enum CatalogProbeError {
    /// 4xx other than 401/403: the caller may retry the secondary endpoint.
    ClientError(u16),
    /// Terminal failure, already formatted for the console.
    Fatal(String),
}

async fn request_models_body(
    url: &str,
    api_key: &str,
) -> std::result::Result<Vec<u8>, CatalogProbeError> {
    let hint = sanitized_endpoint_hint(url);
    let parsed = crate::fx::validate_fetch_url(url).map_err(|err| {
        CatalogProbeError::Fatal(scrub_secret(
            format!("硅基流动目录地址无效（{hint}：{err}），已使用内置兜底目录"),
            api_key,
        ))
    })?;
    let response = crate::fx::shared_client()
        .get(parsed)
        .header("accept", "application/json")
        .header("user-agent", "AgenTeam-Hub")
        .bearer_auth(api_key)
        .timeout(TIMEOUT)
        .send()
        .await
        .map_err(|err| {
            CatalogProbeError::Fatal(scrub_secret(
                format!("请求硅基流动官方目录失败（{hint}：{err}），已使用内置兜底目录"),
                api_key,
            ))
        })?;
    let status = response.status();
    if !status.is_success() {
        let code = status.as_u16();
        if (400..500).contains(&code) && code != 401 && code != 403 {
            return Err(CatalogProbeError::ClientError(code));
        }
        return Err(CatalogProbeError::Fatal(status_error(code, &hint)));
    }
    if response
        .content_length()
        .is_some_and(|n| n as usize > MAX_BODY)
    {
        return Err(CatalogProbeError::Fatal(format!(
            "硅基流动官方目录（{hint}）响应过大，已使用内置兜底目录"
        )));
    }
    let bytes = response.bytes().await.map_err(|err| {
        CatalogProbeError::Fatal(scrub_secret(
            format!("读取硅基流动官方目录失败（{hint}：{err}），已使用内置兜底目录"),
            api_key,
        ))
    })?;
    if bytes.len() > MAX_BODY {
        return Err(CatalogProbeError::Fatal(format!(
            "硅基流动官方目录（{hint}）响应过大，已使用内置兜底目录"
        )));
    }
    Ok(bytes.to_vec())
}

async fn probe_catalog(
    url: &str,
    api_key: &str,
) -> std::result::Result<Vec<SiliconFlowModel>, CatalogProbeError> {
    let hint = sanitized_endpoint_hint(url);
    let bytes = request_models_body(url, api_key).await?;
    parse_live_filtered(&bytes).map_err(|err| {
        CatalogProbeError::Fatal(scrub_secret(
            format!("解析硅基流动官方目录失败（{hint}：{err}），已使用内置兜底目录"),
            api_key,
        ))
    })
}

async fn fetch_and_merge_catalog(
    primary_url: &str,
    secondary_url: &str,
    api_key: &str,
) -> std::result::Result<Vec<SiliconFlowModel>, String> {
    let hint = sanitized_endpoint_hint(primary_url);
    let primary_res = probe_catalog(primary_url, api_key).await;
    match primary_res {
        Ok(primary_models) if !primary_models.is_empty() => {
            if secondary_url != primary_url {
                if let Ok(secondary_models) = probe_catalog(secondary_url, api_key).await {
                    if !secondary_models.is_empty() {
                        return Ok(merge_catalog_models(primary_models, secondary_models));
                    }
                }
            }
            Ok(primary_models)
        }
        Ok(_) => {
            if secondary_url == primary_url {
                return Err(format!(
                    "硅基流动官方目录（{hint}）为空，已使用内置兜底目录"
                ));
            }
            match probe_catalog(secondary_url, api_key).await {
                Ok(models) if !models.is_empty() => Ok(models),
                Ok(_) => Err(format!(
                    "硅基流动官方目录（{hint}）为空，已使用内置兜底目录"
                )),
                Err(CatalogProbeError::Fatal(err)) => Err(err),
                Err(CatalogProbeError::ClientError(code)) => Err(status_error(code, &hint)),
            }
        }
        Err(CatalogProbeError::Fatal(err)) => Err(err),
        Err(CatalogProbeError::ClientError(code)) => {
            if secondary_url == primary_url {
                return Err(status_error(code, &hint));
            }
            match probe_catalog(secondary_url, api_key).await {
                Ok(models) if !models.is_empty() => Ok(models),
                Ok(_) => Err(status_error(code, &hint)),
                Err(CatalogProbeError::Fatal(err)) => Err(err),
                Err(CatalogProbeError::ClientError(c2)) => Err(status_error(c2, &hint)),
            }
        }
    }
}

enum FetchLiveError {
    /// Explicit `?route_id=` does not point to an enabled SiliconFlow route.
    InvalidRoute,
    /// Recoverable catalog fetch failure that degrades to the built-in fallback.
    Fallback(String, Option<String>),
}

async fn fetch_live(
    c: &C,
    route_id: Option<Uuid>,
) -> std::result::Result<(Vec<SiliconFlowModel>, String), FetchLiveError> {
    let row = if let Some(rid) = route_id {
        let found = sqlx::query(
            "SELECT c.id, c.endpoint_id, c.key_version, c.key_nonce, c.encrypted_api_key, e.base_url
             FROM llm_routes r
             JOIN llm_credentials c ON c.id=r.credential_id
             JOIN llm_endpoints e ON e.id=r.endpoint_id
             WHERE r.id=$1 AND e.vendor='siliconflow' AND r.enabled AND c.enabled AND e.enabled
             LIMIT 1",
        )
        .bind(rid)
        .fetch_optional(&c.pool)
        .await
        .map_err(|_| {
            FetchLiveError::Fallback("读取所选线路凭据失败，已使用内置兜底目录".to_string(), None)
        })?;
        match found {
            Some(row) => row,
            None => return Err(FetchLiveError::InvalidRoute),
        }
    } else {
        let found = sqlx::query(
            "SELECT c.id, c.endpoint_id, c.key_version, c.key_nonce, c.encrypted_api_key, e.base_url
             FROM llm_credentials c JOIN llm_endpoints e ON e.id=c.endpoint_id
             WHERE e.vendor='siliconflow' AND c.enabled AND e.enabled
             ORDER BY c.id LIMIT 1",
        )
        .fetch_optional(&c.pool)
        .await
        .map_err(|_| {
            FetchLiveError::Fallback("读取硅基流动凭据失败，已使用内置兜底目录".to_string(), None)
        })?;
        match found {
            Some(row) => row,
            None => {
                return Err(FetchLiveError::Fallback(
                    "未配置已启用的硅基流动凭据，已使用内置兜底目录".into(),
                    None,
                ));
            }
        }
    };
    let credential_id: Uuid = row.try_get("id").map_err(|_| {
        FetchLiveError::Fallback("读取硅基流动凭据失败，已使用内置兜底目录".to_string(), None)
    })?;
    let endpoint_id: Uuid = row.try_get("endpoint_id").map_err(|_| {
        FetchLiveError::Fallback("读取硅基流动凭据失败，已使用内置兜底目录".to_string(), None)
    })?;
    let key_version: i16 = row.try_get("key_version").map_err(|_| {
        FetchLiveError::Fallback("读取硅基流动凭据失败，已使用内置兜底目录".to_string(), None)
    })?;
    let key_nonce: Vec<u8> = row.try_get("key_nonce").map_err(|_| {
        FetchLiveError::Fallback("读取硅基流动凭据失败，已使用内置兜底目录".to_string(), None)
    })?;
    let encrypted_api_key: Vec<u8> = row.try_get("encrypted_api_key").map_err(|_| {
        FetchLiveError::Fallback("读取硅基流动凭据失败，已使用内置兜底目录".to_string(), None)
    })?;
    let base_url: String = row.try_get("base_url").map_err(|_| {
        FetchLiveError::Fallback("读取硅基流动凭据失败，已使用内置兜底目录".to_string(), None)
    })?;
    let hint = sanitized_endpoint_hint(&base_url);
    let gateway = c.gateway.as_ref().ok_or_else(|| {
        FetchLiveError::Fallback(
            format!("模型网关未初始化，无法解密硅基流动凭据（{hint}），已使用内置兜底目录"),
            Some(hint.clone()),
        )
    })?;
    let api_key = gateway
        .master()
        .decrypt(
            credential_id,
            &format!("route-v2:{endpoint_id}:{base_url}"),
            key_version,
            &key_nonce,
            &encrypted_api_key,
        )
        .map_err(|_| {
            FetchLiveError::Fallback(
                format!("硅基流动凭据解密失败（{hint}），已使用内置兜底目录"),
                Some(hint.clone()),
            )
        })?;
    let env_override = std::env::var("HUB_SILICONFLOW_CATALOG_URL").ok();
    let (primary_url, secondary_url) = catalog_endpoints(env_override.as_deref(), &base_url);
    let effective_hint = sanitized_endpoint_hint(&primary_url);
    match fetch_and_merge_catalog(&primary_url, &secondary_url, api_key.as_str()).await {
        Ok(models) => Ok((models, effective_hint)),
        Err(err) => Err(FetchLiveError::Fallback(
            scrub_secret(err, api_key.as_str()),
            Some(effective_hint),
        )),
    }
}

/// `GET /api/admin/catalog/siliconflow` (optional `?route_id=<uuid>`).
pub(super) async fn siliconflow(
    State(c): State<C>,
    Query(query): Query<SiliconFlowQuery>,
) -> Result<Json<Value>> {
    match fetch_live(&c, query.route_id).await {
        Ok((models, hint)) => Ok(Json(catalog_json("live", None, Some(hint), models))),
        Err(FetchLiveError::InvalidRoute) => Err(S::BAD_REQUEST),
        Err(FetchLiveError::Fallback(err, hint)) => Ok(Json(catalog_json(
            "fallback",
            Some(err),
            hint,
            fallback_models(),
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_live_ids_into_clean_public_ids_and_families() {
        let body = br#"{"data":[
            {"id":"Pro/deepseek-ai/DeepSeek-V3.2","owned_by":"deepseek-ai"},
            {"id":"deepseek-ai/DeepSeek-V3.2","owned_by":"deepseek-ai"},
            {"id":"Pro/deepseek-ai/DeepSeek-R1","owned_by":"deepseek-ai"},
            {"id":"deepseek-ai/DeepSeek-R1","owned_by":"deepseek-ai"},
            {"id":"deepseek-ai/DeepSeek-OCR","owned_by":"deepseek-ai"},
            {"id":"Qwen/Qwen3-235B-A22B-Instruct-2507","owned_by":"Qwen"},
            {"id":"Qwen/Qwen3-Embedding-8B","owned_by":"Qwen"},
            {"id":"zai-org/GLM-4.6","display_name":"GLM-4.6"},
            {"id":"moonshotai/Kimi-K2-Instruct"},
            {"id":"acme/Future-Mystery-9B"}
        ]}"#;
        let models = parse_live_filtered(body).unwrap();
        assert_eq!(models.len(), 8, "OCR and embedding models are excluded");
        assert!(models
            .iter()
            .all(|m| !m.upstream_model_id.contains("OCR")
                && !m.upstream_model_id.contains("Embedding")));
        let pro_v32 = models
            .iter()
            .find(|m| m.upstream_model_id == "Pro/deepseek-ai/DeepSeek-V3.2")
            .expect("pro deepseek");
        let std_v32 = models
            .iter()
            .find(|m| m.upstream_model_id == "deepseek-ai/DeepSeek-V3.2")
            .expect("standard deepseek");
        assert_eq!(pro_v32.public_model_id, "pro-deepseek-v3.2");
        assert_eq!(std_v32.public_model_id, "deepseek-v3.2");
        assert_ne!(pro_v32.public_model_id, std_v32.public_model_id);
        assert!(pro_v32.is_pro);
        assert!(!std_v32.is_pro);
        assert_eq!(pro_v32.currency, "CNY");
        assert!(pro_v32.supports_thinking);
        assert_eq!(pro_v32.context_window, 163_840);
        assert_eq!(pro_v32.max_output_tokens, 8_192);
        assert!(pro_v32.pricing_known);
        assert_eq!(pro_v32.cost_cny_per_1m, [4_000_000, 400_000, 0, 6_000_000]);
        let pro_r1 = models
            .iter()
            .find(|m| m.upstream_model_id == "Pro/deepseek-ai/DeepSeek-R1")
            .unwrap();
        let std_r1 = models
            .iter()
            .find(|m| m.upstream_model_id == "deepseek-ai/DeepSeek-R1")
            .unwrap();
        assert_eq!(pro_r1.public_model_id, "pro-deepseek-r1");
        assert_eq!(std_r1.public_model_id, "deepseek-r1");
        assert!(pro_r1.is_pro);
        assert!(!std_r1.is_pro);
        let qwen = models.iter().find(|m| m.family == "qwen").unwrap();
        assert_eq!(qwen.public_model_id, "qwen3-235b-a22b-instruct-2507");
        assert_eq!(qwen.upstream_model_id, "Qwen/Qwen3-235B-A22B-Instruct-2507");
        assert_eq!(qwen.context_window, 262_144);
        assert_eq!(qwen.cost_cny_per_1m, [2_500_000, 0, 0, 10_000_000]);
        assert!(qwen.pricing_known);
        let glm = models.iter().find(|m| m.family == "glm").unwrap();
        assert!(glm.pricing_known);
        assert_eq!(glm.context_window, 204_800);
        assert_eq!(glm.cost_cny_per_1m, [4_000_000, 0, 0, 16_000_000]);
        assert!(models.iter().any(|m| m.family == "kimi"));
        // Unknown models never fabricate a zero price or metadata.
        let unknown = models
            .iter()
            .find(|m| m.upstream_model_id == "acme/Future-Mystery-9B")
            .expect("unknown model kept");
        assert!(!unknown.pricing_known);
        assert_eq!(unknown.cost_cny_per_1m, [0; 4]);
        assert_eq!(unknown.context_window, 0);
        assert_eq!(unknown.max_output_tokens, 0);
    }

    #[test]
    fn api_metadata_wins_over_builtin_metadata_when_positive() {
        let body = br#"{"data":[{
            "id":"zai-org/GLM-4.7",
            "context_length": 4096,
            "max_tokens": 1024
        }]}"#;
        let models = parse_live_filtered(body).unwrap();
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].context_window, 4096);
        assert_eq!(models[0].max_output_tokens, 1024);
        assert!(models[0].pricing_known);
    }

    #[test]
    fn fallback_contains_domestic_families_with_clean_ids() {
        let mut models = fallback_models();
        sort_models(&mut models);
        for family in ["deepseek", "qwen", "glm", "kimi", "minimax"] {
            assert!(models.iter().any(|m| m.family == family), "{family}");
        }
        let ids: Vec<&str> = models.iter().map(|m| m.public_model_id.as_str()).collect();
        for expected in [
            "pro-deepseek-v3.2",
            "deepseek-v3.2",
            "pro-deepseek-r1",
            "deepseek-r1",
            "qwen3-235b-a22b-instruct-2507",
            "qwen3-coder-480b-a35b-instruct",
            "glm-4.7",
            "glm-5",
            "kimi-k2.5",
            "kimi-k2-instruct",
            "minimax-m2.5",
        ] {
            assert!(ids.contains(&expected), "{expected}");
        }
        assert_eq!(
            ids.iter().collect::<std::collections::BTreeSet<_>>().len(),
            ids.len(),
            "public model ids must be unique"
        );
        assert!(models
            .iter()
            .all(|m| m.currency == "CNY" && !m.public_model_id.contains('/')));
        assert!(models.iter().all(|m| m.pricing_known
            && m.context_window > 0
            && m.max_output_tokens > 0
            && m.cost_cny_per_1m.iter().any(|v| *v > 0)));
        assert!(models
            .iter()
            .filter(|m| m.is_pro)
            .all(|m| m.public_model_id.starts_with("pro-")));
    }

    #[test]
    fn groups_by_family_in_stable_order() {
        let mut models = fallback_models();
        sort_models(&mut models);
        let families = families_json(&models);
        let keys: Vec<&str> = families
            .iter()
            .map(|f| f["family"].as_str().unwrap())
            .collect();
        assert_eq!(keys, vec!["deepseek", "qwen", "glm", "kimi", "minimax"]);
    }

    #[test]
    fn normalizes_base_url_and_derives_catalog_endpoints() {
        for base in [
            "https://api.siliconflow.cn",
            "https://api.siliconflow.cn/",
            "https://api.siliconflow.cn/v1",
            "https://api.siliconflow.cn/v1/",
            "https://api.siliconflow.cn/v1/messages",
            "https://api.siliconflow.cn/v1/messages/",
            "  https://api.siliconflow.cn/v1/messages  ",
        ] {
            assert_eq!(
                normalize_base_url(base),
                "https://api.siliconflow.cn",
                "{base}"
            );
        }
        assert_eq!(normalize_base_url(""), DEFAULT_BASE_URL);
        assert_eq!(normalize_base_url("///"), DEFAULT_BASE_URL);
        assert_eq!(
            catalog_endpoints(None, "https://api.siliconflow.cn/v1/messages"),
            (
                "https://api.siliconflow.cn/v1/models".to_string(),
                "https://api.siliconflow.cn/v1/models?sub_type=chat".to_string()
            )
        );
        assert_eq!(
            catalog_endpoints(
                Some("  http://127.0.0.1:9/v1/models?type=text&sub_type=chat "),
                "https://api.siliconflow.cn"
            ),
            (
                "http://127.0.0.1:9/v1/models".to_string(),
                "http://127.0.0.1:9/v1/models?type=text&sub_type=chat".to_string()
            )
        );
        assert_eq!(
            catalog_endpoints(Some("  "), "https://api.siliconflow.cn/v1"),
            (
                "https://api.siliconflow.cn/v1/models".to_string(),
                "https://api.siliconflow.cn/v1/models?sub_type=chat".to_string()
            )
        );
        // An override without a query string yields no distinct secondary URL.
        let (primary, fallback) = catalog_endpoints(
            Some("http://127.0.0.1:9/v1/models"),
            "https://api.siliconflow.cn",
        );
        assert_eq!(primary, "http://127.0.0.1:9/v1/models");
        assert_eq!(fallback, primary);
    }

    #[test]
    fn filters_obviously_non_chat_models_from_unfiltered_catalog() {
        let body = br#"{"data":[
            {"id":"Pro/deepseek-ai/DeepSeek-V3.2"},
            {"id":"deepseek-ai/DeepSeek-OCR"},
            {"id":"Qwen/Qwen3-Embedding-8B"},
            {"id":"BAAI/bge-reranker-v2-m3"},
            {"id":"FunAudioLLM/SenseVoiceSmall"},
            {"id":"fishaudio/fish-speech-1.5"},
            {"id":"IndexTeam/IndexTTS-2"},
            {"id":"black-forest-labs/FLUX.1-schnell"},
            {"id":"stabilityai/stable-diffusion-xl-base-1.0"},
            {"id":"Kwai-Kolors/Kolors"},
            {"id":"Wan-AI/Wan2.2-T2V-A14B"},
            {"id":"Qwen/Qwen-Image"},
            {"id":"zai-org/GLM-5"},
            {"id":"moonshotai/Kimi-K2.5"},
            {"id":"MiniMaxAI/MiniMax-M2.5"}
        ]}"#;
        let filtered = parse_live_filtered(body).unwrap();
        let ids: Vec<&str> = filtered
            .iter()
            .map(|m| m.upstream_model_id.as_str())
            .collect();
        assert_eq!(
            ids,
            vec![
                "Pro/deepseek-ai/DeepSeek-V3.2",
                "zai-org/GLM-5",
                "moonshotai/Kimi-K2.5",
                "MiniMaxAI/MiniMax-M2.5",
            ]
        );
        assert!(filtered.iter().any(|m| m.family == "minimax"));
        assert!(filtered
            .iter()
            .all(|m| !m.upstream_model_id.contains("OCR")));
    }

    #[tokio::test]
    async fn probe_reports_auth_failure_and_falls_back_to_unfiltered_catalog() {
        use axum::http::{StatusCode, Uri};
        use axum::response::{IntoResponse, Response};
        use axum::routing::get;
        use axum::Router;

        async fn mock(uri: Uri) -> Response {
            match uri.path() {
                "/bad/v1/models" => (StatusCode::BAD_REQUEST, "bad query").into_response(),
                "/auth/v1/models" => (StatusCode::UNAUTHORIZED, "unauthorized").into_response(),
                "/down/v1/models" => (StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response(),
                _ if uri.query().unwrap_or("").contains("sub_type=chat") => {
                    (StatusCode::OK, axum::Json(json!({"data": []}))).into_response()
                }
                _ => (
                    StatusCode::OK,
                    axum::Json(json!({"data": [
                        {"id": "Pro/deepseek-ai/DeepSeek-V3.2"},
                        {"id": "deepseek-ai/DeepSeek-OCR"},
                        {"id": "Qwen/Qwen3-Embedding-8B"},
                        {"id": "zai-org/GLM-5"}
                    ]})),
                )
                    .into_response(),
            }
        }

        let app = Router::new()
            .route("/v1/models", get(mock))
            .route("/bad/v1/models", get(mock))
            .route("/auth/v1/models", get(mock))
            .route("/down/v1/models", get(mock));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base = format!("http://{addr}");

        // A chat-filtered request that comes back empty is retryable; the
        // unfiltered endpoint then yields chat models only.
        let empty = probe_catalog(
            &format!("{base}/v1/models?sub_type=chat"),
            "sk-secret-value-9f2a",
        )
        .await
        .expect("empty chat list is not a transport error");
        assert!(empty.is_empty());
        let models = probe_catalog(&format!("{base}/v1/models"), "sk-secret-value-9f2a")
            .await
            .unwrap();
        let ids: Vec<&str> = models
            .iter()
            .map(|m| m.upstream_model_id.as_str())
            .collect();
        assert_eq!(ids, vec!["Pro/deepseek-ai/DeepSeek-V3.2", "zai-org/GLM-5"]);

        // 4xx other than 401/403 asks the caller to retry the unfiltered URL.
        match probe_catalog(&format!("{base}/bad/v1/models"), "sk-x").await {
            Err(CatalogProbeError::ClientError(400)) => {}
            Err(CatalogProbeError::ClientError(code)) => panic!("unexpected status {code}"),
            Err(CatalogProbeError::Fatal(err)) => panic!("unexpected fatal: {err}"),
            Ok(_) => panic!("expected client error"),
        }

        // 401/403 explanations name the likely causes and never echo the key.
        match probe_catalog(&format!("{base}/auth/v1/models"), "sk-secret-value-9f2a").await {
            Err(CatalogProbeError::Fatal(err)) => {
                assert!(err.contains("HTTP 401"), "{err}");
                assert!(err.contains("请检查 API Key"), "{err}");
                assert!(err.contains("当前显示内置兜底目录"), "{err}");
                assert!(!err.contains("sk-secret-value-9f2a"), "{err}");
            }
            Err(CatalogProbeError::ClientError(_)) => panic!("401 must not be retried"),
            Ok(_) => panic!("expected auth failure"),
        }

        // Server errors degrade immediately without a second request.
        match probe_catalog(&format!("{base}/down/v1/models"), "sk-x").await {
            Err(CatalogProbeError::Fatal(err)) => {
                assert!(err.contains("HTTP 500"), "{err}");
                assert!(err.contains("已使用内置兜底目录"), "{err}");
            }
            Err(CatalogProbeError::ClientError(_)) => panic!("5xx must not be retried"),
            Ok(_) => panic!("expected server error"),
        }
    }

    #[tokio::test]
    async fn full_models_merges_with_chat_subset_without_missing_new_models_or_leaking_secrets() {
        use axum::http::{StatusCode, Uri};
        use axum::response::{IntoResponse, Response};
        use axum::routing::get;
        use axum::Router;

        async fn mock(uri: Uri) -> Response {
            if uri.query().unwrap_or("").contains("sub_type=chat") {
                // Simulate SiliconFlow tagging older models with sub_type=chat
                // while omitting a brand-new untagged flagship model.
                return (
                    StatusCode::OK,
                    axum::Json(json!({"data": [
                        {"id": "Pro/deepseek-ai/DeepSeek-V3.2", "context_length": 163840},
                        {"id": "moonshotai/Kimi-K2.5"}
                    ]})),
                )
                    .into_response();
            }
            (
                StatusCode::OK,
                axum::Json(json!({"data": [
                    {"id": "Pro/deepseek-ai/DeepSeek-V3.2"},
                    {"id": "deepseek-ai/DeepSeek-V4-Untagged-Preview"},
                    {"id": "Qwen/Qwen3.5-397B-A17B"},
                    {"id": "deepseek-ai/DeepSeek-OCR"},
                    {"id": "Qwen/Qwen3-Embedding-8B"},
                    {"id": "THUDM/CogVideoX-5B"}
                ]})),
            )
                .into_response()
        }

        let app = Router::new().route("/v1/models", get(mock));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base = format!("http://{addr}");
        let (primary, secondary) = catalog_endpoints(None, &base);
        let merged = fetch_and_merge_catalog(&primary, &secondary, "sk-top-secret-key-999")
            .await
            .expect("merged catalog");
        let ids: Vec<&str> = merged
            .iter()
            .map(|m| m.upstream_model_id.as_str())
            .collect();
        assert!(
            ids.contains(&"deepseek-ai/DeepSeek-V4-Untagged-Preview"),
            "brand-new untagged chat model from /v1/models must be preserved: {ids:?}"
        );
        assert!(
            ids.contains(&"Qwen/Qwen3.5-397B-A17B"),
            "new Qwen3.5 model must be preserved: {ids:?}"
        );
        assert!(
            ids.contains(&"moonshotai/Kimi-K2.5"),
            "chat-subset-only model must also be merged: {ids:?}"
        );
        assert_eq!(
            ids.iter()
                .filter(|&&id| id == "Pro/deepseek-ai/DeepSeek-V3.2")
                .count(),
            1,
            "duplicate upstream ids must be deduplicated"
        );
        assert!(
            ids.iter().all(|id| !id.contains("OCR")
                && !id.contains("Embedding")
                && !id.contains("CogVideo")),
            "non-chat models must be filtered out: {ids:?}"
        );

        // Sanitized endpoint hint never retains query params or userinfo;
        // scrub_secret strips any accidental key echo.
        assert_eq!(
            sanitized_endpoint_hint("https://user:sk-leak@api.siliconflow.cn/v1/models?token=abc"),
            "https://api.siliconflow.cn"
        );
        assert_eq!(
            scrub_secret(
                "err sk-top-secret-key-999 failed".into(),
                "sk-top-secret-key-999"
            ),
            "err [REDACTED] failed"
        );
    }
}
