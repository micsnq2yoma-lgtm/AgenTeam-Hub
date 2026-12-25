//! Read-only credential connectivity probe for the admin console.
//!
//! The upstream API key is decrypted only in memory and sent to the
//! configured endpoint. It is never logged or echoed in the response, and
//! upstream response bodies are never forwarded.

use super::*;
use std::time::{Duration, Instant};

const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BODY: usize = 1 << 20;
const ANTHROPIC_VERSION: &str = "2023-06-01";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthStyle {
    Bearer,
    Anthropic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbeTarget {
    url: String,
    auth: AuthStyle,
    count_models: bool,
}

struct Outcome {
    ok: bool,
    status: Option<u16>,
    latency_ms: u64,
    models: Option<usize>,
    error: Option<String>,
}

impl Outcome {
    fn failed(error: String) -> Self {
        Self {
            ok: false,
            status: None,
            latency_ms: 0,
            models: None,
            error: Some(error),
        }
    }

    fn json(self, secret: &str) -> Value {
        let error = self.error.map(|m| redact(&m, secret));
        json!({
            "ok": self.ok,
            "status": self.status,
            "latencyMs": self.latency_ms,
            "models": self.models,
            "error": error,
        })
    }
}

fn redact(message: &str, secret: &str) -> String {
    if secret.is_empty() {
        message.to_owned()
    } else {
        message.replace(secret, "***")
    }
}

fn trim_suffix<'a>(value: &'a str, suffix: &str) -> &'a str {
    value.strip_suffix(suffix).unwrap_or(value)
}

fn build_target(vendor: &str, base_url: &str) -> ProbeTarget {
    let vendor = vendor.trim().to_ascii_lowercase();
    let base = base_url.trim().trim_end_matches('/');
    if vendor == "openrouter" {
        let root = trim_suffix(base, "/v1");
        return ProbeTarget {
            url: format!("{root}/v1/key"),
            auth: AuthStyle::Bearer,
            count_models: false,
        };
    }
    let root = if vendor == "zenmux" {
        let anthropic_root = trim_suffix(base, "/anthropic");
        trim_suffix(anthropic_root, "/v1")
    } else {
        let messages_root = trim_suffix(base, "/v1/messages");
        trim_suffix(messages_root, "/v1")
    };
    ProbeTarget {
        url: format!("{root}/v1/models"),
        auth: if vendor == "anthropic" {
            AuthStyle::Anthropic
        } else {
            AuthStyle::Bearer
        },
        count_models: true,
    }
}

fn status_error(status: u16) -> String {
    match status {
        401 => "密钥无效或未通过认证（HTTP 401）".to_owned(),
        403 => "密钥无权限访问上游接口（HTTP 403）".to_owned(),
        404 => "探测端点不存在（HTTP 404），请检查 Base URL 是否正确".to_owned(),
        429 => "上游限流，请稍后重试（HTTP 429）".to_owned(),
        500..=599 => format!("上游服务异常（HTTP {status}）"),
        _ => format!("上游返回异常状态（HTTP {status}）"),
    }
}

fn transport_error(err: &reqwest::Error) -> String {
    if err.is_timeout() {
        "连接超时（10 秒内未响应）".to_owned()
    } else if err.is_connect() {
        "无法连接上游服务（DNS 解析失败或网络不可达）".to_owned()
    } else {
        "请求失败，无法连接上游服务".to_owned()
    }
}

async fn count_models(mut response: reqwest::Response) -> Option<usize> {
    if response
        .content_length()
        .is_some_and(|n| n as usize > MAX_BODY)
    {
        return None;
    }
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if body.len() + chunk.len() > MAX_BODY {
                    return None;
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return None,
        }
    }
    let value: Value = serde_json::from_slice(&body).ok()?;
    value["data"].as_array().map(Vec::len)
}

async fn probe(target: &ProbeTarget, api_key: &str) -> Outcome {
    let parsed = match crate::fx::validate_fetch_url(&target.url) {
        Ok(url) => url,
        Err(_) => {
            return Outcome::failed(
                "上游地址不受支持：仅允许使用 HTTPS 地址（本机测试可用环回地址）".to_owned(),
            )
        }
    };
    let mut request = crate::fx::shared_client()
        .get(parsed)
        .header("accept", "application/json")
        .header("user-agent", "AgenTeam-Hub")
        .header("anthropic-version", ANTHROPIC_VERSION)
        .timeout(PROBE_TIMEOUT);
    request = match target.auth {
        AuthStyle::Bearer => request.bearer_auth(api_key),
        AuthStyle::Anthropic => request.header("x-api-key", api_key),
    };
    let started = Instant::now();
    let response = match request.send().await {
        Ok(response) => response,
        Err(err) => {
            return Outcome {
                ok: false,
                status: None,
                latency_ms: started.elapsed().as_millis() as u64,
                models: None,
                error: Some(transport_error(&err)),
            }
        }
    };
    let status = response.status();
    if !status.is_success() {
        return Outcome {
            ok: false,
            status: Some(status.as_u16()),
            latency_ms: started.elapsed().as_millis() as u64,
            models: None,
            error: Some(status_error(status.as_u16())),
        };
    }
    let models = if target.count_models {
        count_models(response).await
    } else {
        None
    };
    Outcome {
        ok: true,
        status: Some(status.as_u16()),
        latency_ms: started.elapsed().as_millis() as u64,
        models,
        error: None,
    }
}

/// `POST /api/admin/credentials/{id}/test`.
pub(super) async fn test_credential(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>> {
    let gateway = c.gateway.as_ref().ok_or(S::SERVICE_UNAVAILABLE)?;
    let row = sqlx::query(
        "SELECT c.endpoint_id,c.key_version,c.key_nonce,c.encrypted_api_key,e.vendor,e.base_url
         FROM llm_credentials c JOIN llm_endpoints e ON e.id=c.endpoint_id WHERE c.id=$1",
    )
    .bind(id)
    .fetch_optional(&c.pool)
    .await
    .map_err(db)?
    .ok_or(S::NOT_FOUND)?;
    let endpoint_id: Uuid = row.try_get("endpoint_id").map_err(db)?;
    let key_version: i16 = row.try_get("key_version").map_err(db)?;
    let key_nonce: Vec<u8> = row.try_get("key_nonce").map_err(db)?;
    let encrypted_api_key: Vec<u8> = row.try_get("encrypted_api_key").map_err(db)?;
    let vendor: String = row.try_get("vendor").map_err(db)?;
    let base_url: String = row.try_get("base_url").map_err(db)?;
    let target = build_target(&vendor, &base_url);
    let encrypted = gateway.master().decrypt(
        id,
        &format!("route-v2:{endpoint_id}:{base_url}"),
        key_version,
        &key_nonce,
        &encrypted_api_key,
    );
    let (outcome, secret) = match encrypted {
        Ok(key) => {
            let outcome = probe(&target, key.as_str()).await;
            (outcome, key.as_str().to_owned())
        }
        Err(_) => (
            Outcome::failed("密钥解密失败，无法读取该凭据".to_owned()),
            String::new(),
        ),
    };
    let mut conn = c.pool.acquire().await.map_err(db)?;
    audit(
        &mut conn,
        a.id,
        "credential.test",
        json!({"id": id, "ok": outcome.ok, "status": outcome.status}),
    )
    .await
    .map_err(db)?;
    drop(conn);
    Ok(Json(outcome.json(&secret)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use std::sync::{Arc, Mutex};

    #[test]
    fn builds_vendor_specific_probe_targets() {
        assert_eq!(
            build_target("siliconflow", "https://api.siliconflow.cn"),
            ProbeTarget {
                url: "https://api.siliconflow.cn/v1/models".to_owned(),
                auth: AuthStyle::Bearer,
                count_models: true,
            }
        );
        assert_eq!(
            build_target("siliconflow", "https://api.siliconflow.cn/v1/messages/"),
            ProbeTarget {
                url: "https://api.siliconflow.cn/v1/models".to_owned(),
                auth: AuthStyle::Bearer,
                count_models: true,
            }
        );
        assert_eq!(
            build_target("openrouter", "https://openrouter.ai/api"),
            ProbeTarget {
                url: "https://openrouter.ai/api/v1/key".to_owned(),
                auth: AuthStyle::Bearer,
                count_models: false,
            }
        );
        assert_eq!(
            build_target("openrouter", "https://openrouter.ai/api/v1/"),
            ProbeTarget {
                url: "https://openrouter.ai/api/v1/key".to_owned(),
                auth: AuthStyle::Bearer,
                count_models: false,
            }
        );
        assert_eq!(
            build_target("zenmux", "https://zenmux.ai/api/anthropic"),
            ProbeTarget {
                url: "https://zenmux.ai/api/v1/models".to_owned(),
                auth: AuthStyle::Bearer,
                count_models: true,
            }
        );
        assert_eq!(
            build_target("anthropic", "https://api.anthropic.com"),
            ProbeTarget {
                url: "https://api.anthropic.com/v1/models".to_owned(),
                auth: AuthStyle::Anthropic,
                count_models: true,
            }
        );
        assert_eq!(
            build_target("custom", "https://gateway.example.com/v1/messages"),
            ProbeTarget {
                url: "https://gateway.example.com/v1/models".to_owned(),
                auth: AuthStyle::Bearer,
                count_models: true,
            }
        );
    }

    #[test]
    fn maps_statuses_to_readable_errors_without_echoing_bodies() {
        assert!(status_error(401).contains("401"));
        assert!(status_error(401).contains("密钥无效"));
        assert!(status_error(403).contains("403"));
        assert!(status_error(404).contains("Base URL"));
        assert!(status_error(429).contains("限流"));
        assert!(status_error(503).contains("503"));
        let secret = "pk-probe-secret-1234";
        let out = Outcome::failed(format!("echo {secret}")).json(secret);
        assert_eq!(out["ok"], false);
        assert!(!out.to_string().contains(secret));
    }

    async fn serve(handler: axum::Router) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, handler).await.unwrap();
        });
        addr
    }

    #[tokio::test]
    async fn probes_models_with_bearer_and_counts_results() {
        let seen = Arc::new(Mutex::new(String::new()));
        let probe_seen = seen.clone();
        let addr = serve(axum::Router::new().route(
            "/v1/models",
            get(move |h: HeaderMap| {
                let probe_seen = probe_seen.clone();
                async move {
                    *probe_seen.lock().unwrap() = h
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    (
                        S::OK,
                        Json(json!({"data":[{"id":"m1"},{"id":"m2"},{"id":"m3"}]})),
                    )
                }
            }),
        ))
        .await;
        let target = build_target("siliconflow", &format!("http://{addr}"));
        let outcome = probe(&target, "pk-probe-secret-1234").await;
        assert!(outcome.ok);
        assert_eq!(outcome.status, Some(200));
        assert_eq!(outcome.models, Some(3));
        assert!(outcome.error.is_none());
        assert_eq!(*seen.lock().unwrap(), "Bearer pk-probe-secret-1234");
    }

    #[tokio::test]
    async fn probes_anthropic_with_api_key_header() {
        let seen = Arc::new(Mutex::new((String::new(), String::new())));
        let probe_seen = seen.clone();
        let addr = serve(axum::Router::new().route(
            "/v1/models",
            get(move |h: HeaderMap| {
                let probe_seen = probe_seen.clone();
                async move {
                    *probe_seen.lock().unwrap() = (
                        h.get("x-api-key")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default()
                            .to_owned(),
                        h.get("authorization").is_some().to_string(),
                    );
                    (S::OK, Json(json!({"data":[{"id":"claude"}]})))
                }
            }),
        ))
        .await;
        let target = build_target("anthropic", &format!("http://{addr}"));
        let outcome = probe(&target, "sk-ant-secret").await;
        assert!(outcome.ok);
        assert_eq!(outcome.models, Some(1));
        assert_eq!(
            *seen.lock().unwrap(),
            ("sk-ant-secret".to_owned(), "false".to_owned())
        );
    }

    #[tokio::test]
    async fn reports_auth_failure_without_leaking_key_or_body() {
        let addr = serve(axum::Router::new().route(
            "/v1/models",
            get(|| async {
                (
                    S::UNAUTHORIZED,
                    "key pk-probe-secret-1234 is invalid; recheck auth header",
                )
            }),
        ))
        .await;
        let target = build_target("siliconflow", &format!("http://{addr}"));
        let secret = "pk-probe-secret-1234";
        let outcome = probe(&target, secret).await;
        assert!(!outcome.ok);
        assert_eq!(outcome.status, Some(401));
        assert!(outcome.models.is_none());
        let error = outcome.error.unwrap();
        assert!(error.contains("401"));
        assert!(error.contains("密钥无效"));
        assert!(!error.contains(secret));
        let out = Outcome {
            ok: false,
            status: Some(401),
            latency_ms: outcome.latency_ms,
            models: None,
            error: Some(error),
        }
        .json(secret);
        assert!(!out.to_string().contains(secret));
    }

    #[tokio::test]
    async fn reports_connection_failure_as_structured_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let target = build_target("siliconflow", &format!("http://{addr}"));
        let outcome = probe(&target, "pk-probe-secret-1234").await;
        assert!(!outcome.ok);
        assert!(outcome.status.is_none());
        assert!(outcome.models.is_none());
        assert!(outcome.error.unwrap().contains("无法连接上游服务"));
    }

    #[tokio::test]
    async fn rejects_non_https_upstream_urls() {
        let target = ProbeTarget {
            url: "http://example.com/v1/models".to_owned(),
            auth: AuthStyle::Bearer,
            count_models: true,
        };
        let outcome = probe(&target, "pk-probe-secret-1234").await;
        assert!(!outcome.ok);
        assert!(outcome.status.is_none());
        assert!(outcome.error.unwrap().contains("HTTPS"));
    }
}
