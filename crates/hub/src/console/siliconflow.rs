//! SiliconFlow (硅基流动) official model picker catalog.
//!
//! Prefers a configured, enabled SiliconFlow credential and the official
//! `/v1/models?type=text&sub_type=chat` endpoint; when no credential exists or
//! the fetch fails, returns a built-in hot domestic flagship fallback labeled
//! `source: "fallback"` with a clear error message.

use super::*;
use chrono::Utc;
use serde::Serialize;
use std::collections::BTreeMap;

const DEFAULT_URL: &str = "https://api.siliconflow.cn/v1/models?type=text&sub_type=chat";
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const MAX_BODY: usize = 16 * 1024 * 1024;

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
        "glm-5",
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
    let rows: [(&str, &str, &str, bool, i64, i64); 6] = [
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
            "glm-4.6",
            "zai-org/GLM-4.6",
            "GLM-4.6",
            true,
            200_000,
            8_192,
        ),
        (
            "kimi-k2",
            "moonshotai/Kimi-K2-Instruct",
            "Kimi K2 Instruct",
            false,
            128_000,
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

fn parse_live(body: &[u8]) -> anyhow::Result<Vec<SiliconFlowModel>> {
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
    let url = std::env::var("HUB_SILICONFLOW_CATALOG_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_URL.to_string());
    let parsed = crate::fx::validate_fetch_url(&url)
        .map_err(|err| format!("硅基流动目录地址无效（{err}），已使用内置兜底目录"))?;
    let response = crate::fx::shared_client()
        .get(parsed)
        .header("accept", "application/json")
        .header("user-agent", "AgenTeam-Hub")
        .bearer_auth(api_key.as_str())
        .timeout(TIMEOUT)
        .send()
        .await
        .map_err(|err| format!("请求硅基流动官方目录失败（{err}），已使用内置兜底目录"))?;
    if !response.status().is_success() {
        return Err(format!(
            "硅基流动官方目录返回 HTTP {}，已使用内置兜底目录",
            response.status().as_u16()
        ));
    }
    if response
        .content_length()
        .is_some_and(|n| n as usize > MAX_BODY)
    {
        return Err("硅基流动官方目录响应过大，已使用内置兜底目录".into());
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|err| format!("读取硅基流动官方目录失败（{err}），已使用内置兜底目录"))?;
    if bytes.len() > MAX_BODY {
        return Err("硅基流动官方目录响应过大，已使用内置兜底目录".into());
    }
    let models = parse_live(&bytes)
        .map_err(|err| format!("解析硅基流动官方目录失败（{err}），已使用内置兜底目录"))?;
    if models.is_empty() {
        return Err("硅基流动官方目录为空，已使用内置兜底目录".into());
    }
    Ok(models)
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
        let models = parse_live(body).unwrap();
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
        for family in ["deepseek", "qwen", "glm", "kimi"] {
            assert!(models.iter().any(|m| m.family == family), "{family}");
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
        assert_eq!(keys, vec!["deepseek", "qwen", "glm", "kimi"]);
    }
}
