//! SiliconFlow (硅基流动) official model picker catalog.
//!
//! Prefers a configured, enabled SiliconFlow credential and the official
//! `/v1/models?sub_type=chat` endpoint derived from that endpoint's base URL
//! (or `HUB_SILICONFLOW_CATALOG_URL` when set); when a query-filtered request
//! is rejected or empty it retries once against `/v1/models` and filters out
//! non-chat models. When no credential exists or the fetch fails, returns a
//! built-in hot domestic flagship fallback labeled `source: "fallback"` with a
//! clear error message.

use super::*;
use chrono::Utc;
use serde::Serialize;
use std::collections::BTreeMap;

const DEFAULT_BASE_URL: &str = "https://api.siliconflow.cn";
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const MAX_BODY: usize = 16 * 1024 * 1024;

/// Keywords that identify obviously non-chat models in an unfiltered
/// `/v1/models` response.
const NON_CHAT_KEYWORDS: [&str; 13] = [
    "embedding",
    "reranker",
    "whisper",
    "tts",
    "flux",
    "stable-diffusion",
    "kolors",
    "speech",
    "audio",
    "video",
    "image",
    "t2v",
    "i2v",
];

#[derive(Debug, Clone, Serialize)]
pub struct SiliconFlowModel {
    pub public_model_id: String,
    pub upstream_model_id: String,
    pub display_name: String,
    pub family: String,
    pub supports_thinking: bool,
    pub context_window: i64,
    pub max_output_tokens: i64,
    pub currency: &'static str,
    /// Micro-CNY per 1M tokens: `[input, cache_read, cache_write, output]`.
    pub cost_cny_per_1m: [i64; 4],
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

/// Derive a clean, URL-safe public model id from the upstream provider id.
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
    if trimmed.is_empty() {
        "model".into()
    } else {
        trimmed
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
        "qwen3",
        "qwq",
        "glm-4.5",
        "glm-4.6",
        "glm-4.7",
        "glm-5",
        "kimi-k2.5",
        "minimax-m2",
    ]
    .iter()
    .any(|needle| hay.contains(needle))
}

fn non_negative(v: Option<&Value>) -> i64 {
    v.and_then(Value::as_i64).unwrap_or(0).max(0)
}

/// Built-in fallback catalog of hot domestic flagship models.
fn fallback_models() -> Vec<SiliconFlowModel> {
    let rows: [(&str, &str, &str, bool, i64, i64); 8] = [
        (
            "deepseek-v3.2",
            "Pro/deepseek-ai/DeepSeek-V3.2",
            "DeepSeek V3.2",
            true,
            128_000,
            8_192,
        ),
        (
            "deepseek-r1",
            "Pro/deepseek-ai/DeepSeek-R1",
            "DeepSeek R1",
            true,
            128_000,
            8_192,
        ),
        (
            "qwen3-235b",
            "Qwen/Qwen3-235B-A22B-Instruct-2507",
            "Qwen3 235B A22B",
            true,
            128_000,
            8_192,
        ),
        (
            "qwen3-coder",
            "Qwen/Qwen3-Coder-480B-A35B-Instruct",
            "Qwen3 Coder 480B A35B",
            false,
            256_000,
            8_192,
        ),
        (
            "glm-4.7",
            "zai-org/GLM-4.7",
            "GLM-4.7",
            true,
            200_000,
            8_192,
        ),
        ("glm-5", "zai-org/GLM-5", "GLM-5", true, 200_000, 8_192),
        (
            "kimi-k2.5",
            "moonshotai/Kimi-K2.5",
            "Kimi K2.5",
            true,
            256_000,
            8_192,
        ),
        (
            "minimax-m2.5",
            "MiniMaxAI/MiniMax-M2.5",
            "MiniMax M2.5",
            true,
            204_800,
            8_192,
        ),
    ];
    rows.iter()
        .map(
            |(public, upstream, display, thinking, ctx, max_out)| SiliconFlowModel {
                public_model_id: (*public).into(),
                upstream_model_id: (*upstream).into(),
                display_name: (*display).into(),
                family: family_of(upstream, display),
                supports_thinking: *thinking,
                context_window: *ctx,
                max_output_tokens: *max_out,
                currency: "CNY",
                cost_cny_per_1m: [0; 4],
            },
        )
        .collect()
}

fn is_non_chat_model(upstream: &str, display: &str) -> bool {
    let hay = format!("{upstream} {display}").to_ascii_lowercase();
    NON_CHAT_KEYWORDS.iter().any(|needle| hay.contains(needle))
}

fn parse_live_filtered(
    body: &[u8],
    filter_non_chat: bool,
) -> anyhow::Result<Vec<SiliconFlowModel>> {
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
        if filter_non_chat && is_non_chat_model(&upstream, &display) {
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
        let context_window = non_negative(
            obj.get("context_length")
                .or_else(|| obj.get("context_window"))
                .or_else(|| obj.get("max_context_length")),
        );
        let max_output_tokens = non_negative(
            obj.get("max_tokens")
                .or_else(|| obj.get("max_output_tokens")),
        );
        out.push(SiliconFlowModel {
            public_model_id: clean_public_id(&upstream),
            upstream_model_id: upstream,
            display_name: display,
            family,
            supports_thinking,
            context_window,
            max_output_tokens,
            currency: "CNY",
            cost_cny_per_1m: [0; 4],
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

fn catalog_json(source: &str, error: Option<String>, mut models: Vec<SiliconFlowModel>) -> Value {
    sort_models(&mut models);
    let families = families_json(&models);
    json!({
        "source": source,
        "fetched_at": Utc::now(),
        "currency": "CNY",
        "default_currency": "CNY",
        "group_key": "siliconflow",
        "error": error,
        "families": families,
        "models": models,
    })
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

/// Primary chat-filtered catalog URL and the unfiltered fallback URL.
/// A non-empty `HUB_SILICONFLOW_CATALOG_URL` wins (tests point it at a mock).
fn catalog_endpoints(override_url: Option<&str>, base_url: &str) -> (String, String) {
    if let Some(override_url) = override_url.map(str::trim).filter(|s| !s.is_empty()) {
        let fallback = override_url
            .split(['?', '#'])
            .next()
            .unwrap_or(override_url)
            .to_string();
        return (override_url.to_string(), fallback);
    }
    let base = normalize_base_url(base_url);
    (
        format!("{base}/v1/models?sub_type=chat"),
        format!("{base}/v1/models"),
    )
}

fn status_error(code: u16) -> String {
    if code == 401 || code == 403 {
        format!(
            "硅基流动官方目录返回 HTTP {code}（请检查 API Key 是否有效、前缀是否为硅基流动标准密钥，以及账户余额），当前显示内置兜底目录"
        )
    } else {
        format!("硅基流动官方目录返回 HTTP {code}，已使用内置兜底目录")
    }
}

#[derive(Debug)]
enum CatalogProbeError {
    /// 4xx other than 401/403: the caller may retry the unfiltered endpoint.
    ClientError(u16),
    /// Terminal failure, already formatted for the console.
    Fatal(String),
}

async fn request_models_body(
    url: &str,
    api_key: &str,
) -> std::result::Result<Vec<u8>, CatalogProbeError> {
    let parsed = crate::fx::validate_fetch_url(url).map_err(|err| {
        CatalogProbeError::Fatal(format!("硅基流动目录地址无效（{err}），已使用内置兜底目录"))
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
            CatalogProbeError::Fatal(format!(
                "请求硅基流动官方目录失败（{err}），已使用内置兜底目录"
            ))
        })?;
    let status = response.status();
    if !status.is_success() {
        let code = status.as_u16();
        if (400..500).contains(&code) && code != 401 && code != 403 {
            return Err(CatalogProbeError::ClientError(code));
        }
        return Err(CatalogProbeError::Fatal(status_error(code)));
    }
    if response
        .content_length()
        .is_some_and(|n| n as usize > MAX_BODY)
    {
        return Err(CatalogProbeError::Fatal(
            "硅基流动官方目录响应过大，已使用内置兜底目录".into(),
        ));
    }
    let bytes = response.bytes().await.map_err(|err| {
        CatalogProbeError::Fatal(format!(
            "读取硅基流动官方目录失败（{err}），已使用内置兜底目录"
        ))
    })?;
    if bytes.len() > MAX_BODY {
        return Err(CatalogProbeError::Fatal(
            "硅基流动官方目录响应过大，已使用内置兜底目录".into(),
        ));
    }
    Ok(bytes.to_vec())
}

async fn probe_catalog(
    url: &str,
    api_key: &str,
    filter_non_chat: bool,
) -> std::result::Result<Vec<SiliconFlowModel>, CatalogProbeError> {
    let bytes = request_models_body(url, api_key).await?;
    parse_live_filtered(&bytes, filter_non_chat).map_err(|err| {
        CatalogProbeError::Fatal(format!(
            "解析硅基流动官方目录失败（{err}），已使用内置兜底目录"
        ))
    })
}

async fn fetch_live(c: &C) -> std::result::Result<Vec<SiliconFlowModel>, String> {
    let row = sqlx::query(
        "SELECT c.id, c.endpoint_id, c.key_version, c.key_nonce, c.encrypted_api_key, e.base_url
         FROM llm_credentials c JOIN llm_endpoints e ON e.id=c.endpoint_id
         WHERE e.vendor='siliconflow' AND c.enabled AND e.enabled
         ORDER BY c.id LIMIT 1",
    )
    .fetch_optional(&c.pool)
    .await
    .map_err(|_| "读取硅基流动凭据失败，已使用内置兜底目录".to_string())?;
    let Some(row) = row else {
        return Err("未配置已启用的硅基流动凭据，已使用内置兜底目录".into());
    };
    let credential_id: Uuid = row
        .try_get("id")
        .map_err(|_| "读取硅基流动凭据失败，已使用内置兜底目录".to_string())?;
    let endpoint_id: Uuid = row
        .try_get("endpoint_id")
        .map_err(|_| "读取硅基流动凭据失败，已使用内置兜底目录".to_string())?;
    let key_version: i16 = row
        .try_get("key_version")
        .map_err(|_| "读取硅基流动凭据失败，已使用内置兜底目录".to_string())?;
    let key_nonce: Vec<u8> = row
        .try_get("key_nonce")
        .map_err(|_| "读取硅基流动凭据失败，已使用内置兜底目录".to_string())?;
    let encrypted_api_key: Vec<u8> = row
        .try_get("encrypted_api_key")
        .map_err(|_| "读取硅基流动凭据失败，已使用内置兜底目录".to_string())?;
    let base_url: String = row
        .try_get("base_url")
        .map_err(|_| "读取硅基流动凭据失败，已使用内置兜底目录".to_string())?;
    let gateway = c
        .gateway
        .as_ref()
        .ok_or_else(|| "模型网关未初始化，无法解密硅基流动凭据，已使用内置兜底目录".to_string())?;
    let api_key = gateway
        .master()
        .decrypt(
            credential_id,
            &format!("route-v2:{endpoint_id}:{base_url}"),
            key_version,
            &key_nonce,
            &encrypted_api_key,
        )
        .map_err(|_| "硅基流动凭据解密失败，已使用内置兜底目录".to_string())?;
    let env_override = std::env::var("HUB_SILICONFLOW_CATALOG_URL").ok();
    let (primary_url, fallback_url) = catalog_endpoints(env_override.as_deref(), &base_url);
    let primary_error = match probe_catalog(&primary_url, api_key.as_str(), false).await {
        Ok(models) if !models.is_empty() => return Ok(models),
        Ok(_) => "硅基流动官方目录为空，已使用内置兜底目录".to_string(),
        Err(CatalogProbeError::Fatal(err)) => return Err(err),
        Err(CatalogProbeError::ClientError(code)) => status_error(code),
    };
    // Without a distinct unfiltered URL there is nothing new to try.
    if fallback_url == primary_url {
        return Err(primary_error);
    }
    // The chat-filtered request was rejected or returned nothing: retry once
    // against the unfiltered endpoint and drop obvious non-chat models.
    match probe_catalog(&fallback_url, api_key.as_str(), true).await {
        Ok(models) if !models.is_empty() => Ok(models),
        Ok(_) => Err(primary_error),
        Err(CatalogProbeError::Fatal(err)) => Err(err),
        Err(CatalogProbeError::ClientError(code)) => Err(status_error(code)),
    }
}

/// `GET /api/admin/catalog/siliconflow`.
pub(super) async fn siliconflow(State(c): State<C>) -> Result<Json<Value>> {
    match fetch_live(&c).await {
        Ok(models) => Ok(Json(catalog_json("live", None, models))),
        Err(err) => Ok(Json(catalog_json("fallback", Some(err), fallback_models()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_live_ids_into_clean_public_ids_and_families() {
        let body = br#"{"data":[
            {"id":"Pro/deepseek-ai/DeepSeek-V3.2","owned_by":"deepseek-ai"},
            {"id":"Qwen/Qwen3-235B-A22B-Instruct-2507","owned_by":"Qwen"},
            {"id":"zai-org/GLM-4.6","display_name":"GLM-4.6"},
            {"id":"moonshotai/Kimi-K2-Instruct"}
        ]}"#;
        let models = parse_live_filtered(body, false).unwrap();
        assert_eq!(models.len(), 4);
        let ds = models
            .iter()
            .find(|m| m.family == "deepseek")
            .expect("deepseek");
        assert_eq!(ds.public_model_id, "deepseek-v3.2");
        assert_eq!(ds.upstream_model_id, "Pro/deepseek-ai/DeepSeek-V3.2");
        assert_eq!(ds.currency, "CNY");
        assert!(ds.supports_thinking);
        let qwen = models.iter().find(|m| m.family == "qwen").unwrap();
        assert_eq!(qwen.public_model_id, "qwen3-235b-a22b-instruct-2507");
        assert_eq!(qwen.upstream_model_id, "Qwen/Qwen3-235B-A22B-Instruct-2507");
        assert!(models.iter().any(|m| m.family == "glm"));
        assert!(models.iter().any(|m| m.family == "kimi"));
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
            "deepseek-v3.2",
            "deepseek-r1",
            "qwen3-235b",
            "qwen3-coder",
            "glm-4.7",
            "glm-5",
            "kimi-k2.5",
            "minimax-m2.5",
        ] {
            assert!(ids.contains(&expected), "{expected}");
        }
        assert!(models
            .iter()
            .all(|m| m.currency == "CNY" && !m.public_model_id.contains('/')));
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
                "https://api.siliconflow.cn/v1/models?sub_type=chat".to_string(),
                "https://api.siliconflow.cn/v1/models".to_string()
            )
        );
        assert_eq!(
            catalog_endpoints(
                Some("  http://127.0.0.1:9/v1/models?type=text&sub_type=chat "),
                "https://api.siliconflow.cn"
            ),
            (
                "http://127.0.0.1:9/v1/models?type=text&sub_type=chat".to_string(),
                "http://127.0.0.1:9/v1/models".to_string()
            )
        );
        assert_eq!(
            catalog_endpoints(Some("  "), "https://api.siliconflow.cn/v1"),
            (
                "https://api.siliconflow.cn/v1/models?sub_type=chat".to_string(),
                "https://api.siliconflow.cn/v1/models".to_string()
            )
        );
        // An override without a query string yields no distinct retry URL.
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
        let filtered = parse_live_filtered(body, true).unwrap();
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
        // Filtering is opt-in: the direct chat endpoint keeps its full payload.
        assert_eq!(parse_live_filtered(body, false).unwrap().len(), 14);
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
            false,
        )
        .await
        .expect("empty chat list is not a transport error");
        assert!(empty.is_empty());
        let models = probe_catalog(&format!("{base}/v1/models"), "sk-secret-value-9f2a", true)
            .await
            .unwrap();
        let ids: Vec<&str> = models
            .iter()
            .map(|m| m.upstream_model_id.as_str())
            .collect();
        assert_eq!(ids, vec!["Pro/deepseek-ai/DeepSeek-V3.2", "zai-org/GLM-5"]);

        // 4xx other than 401/403 asks the caller to retry the unfiltered URL.
        match probe_catalog(&format!("{base}/bad/v1/models"), "sk-x", false).await {
            Err(CatalogProbeError::ClientError(400)) => {}
            Err(CatalogProbeError::ClientError(code)) => panic!("unexpected status {code}"),
            Err(CatalogProbeError::Fatal(err)) => panic!("unexpected fatal: {err}"),
            Ok(_) => panic!("expected client error"),
        }

        // 401/403 explanations name the likely causes and never echo the key.
        match probe_catalog(
            &format!("{base}/auth/v1/models"),
            "sk-secret-value-9f2a",
            false,
        )
        .await
        {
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
        match probe_catalog(&format!("{base}/down/v1/models"), "sk-x", false).await {
            Err(CatalogProbeError::Fatal(err)) => {
                assert!(err.contains("HTTP 500"), "{err}");
                assert!(err.contains("已使用内置兜底目录"), "{err}");
            }
            Err(CatalogProbeError::ClientError(_)) => panic!("5xx must not be retried"),
            Ok(_) => panic!("expected server error"),
        }
    }
}
