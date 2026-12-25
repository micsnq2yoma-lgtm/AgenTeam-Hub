//! Integration tests for `GET /api/admin/catalog/zenmux` against PostgreSQL.
//! Official ZenMux and models.dev upstreams are replaced by local loopback
//! mocks (no external network).

use axum::{
    body::{to_bytes, Body},
    extract::State,
    http::{Request, StatusCode},
    response::IntoResponse,
    routing::get,
    Router,
};
use hub::{
    console,
    llm::MasterKey,
    store::{PgStore, Store},
};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use tower::ServiceExt;
use uuid::Uuid;

const PW: &str = "A-very-test-only-4747!";

fn fixture(models: usize) -> Value {
    let all = json!({
        "object": "list",
        "data": [
            {
                "id": "anthropic/claude-sonnet-4.5",
                "display_name": "Claude Sonnet 4.5",
                "owned_by": "anthropic",
                "capabilities": {"reasoning": true},
                "context_length": 200000,
                "max_tokens": 64000,
                "pricings": {
                    "prompt": [{"value": 3, "unit": "perMTokens", "currency": "USD"}],
                    "completion": [{"value": 15, "unit": "perMTokens", "currency": "USD"}],
                    "input_cache_read": [{"value": 0.3, "unit": "perMTokens", "currency": "USD"}],
                    "input_cache_write": [{"value": 3.75, "unit": "perMTokens", "currency": "USD"}]
                }
            },
            {
                "id": "openai/gpt-5",
                "display_name": "GPT-5",
                "owned_by": "openai",
                "context_length": 400000,
                "max_tokens": 128000,
                "pricings": {
                    "prompt": [{"value": 1.25, "unit": "perMTokens", "currency": "USD"}],
                    "completion": [{"value": 10, "unit": "perMTokens", "currency": "USD"}]
                }
            },
            {
                "id": "deepseek/deepseek-v3.2",
                "display_name": "DeepSeek V3.2",
                "owned_by": "deepseek",
                "capabilities": {"reasoning": true},
                "context_length": 128000,
                "max_tokens": 8192,
                "pricings": {
                    "prompt": [{"value": 0.28, "unit": "perMTokens", "currency": "USD"}],
                    "completion": [{"value": 0.42, "unit": "perMTokens", "currency": "USD"}]
                }
            }
        ]
    });
    if models >= 3 {
        return all;
    }
    let mut trimmed = all.clone();
    trimmed["data"]
        .as_array_mut()
        .unwrap()
        .retain(|m| m["id"] != "openai/gpt-5");
    trimmed
}

fn dev_fallback_fixture() -> Value {
    json!({
        "zenmux": {
            "models": {
                "z-ai/glm-4.6": {
                    "id": "z-ai/glm-4.6",
                    "name": "GLM 4.6",
                    "reasoning": true,
                    "limit": {"context": 204800, "output": 131072},
                    "cost": {"input": 0.45, "output": 2.24}
                }
            }
        }
    })
}

#[derive(Clone)]
struct Mock {
    hits: Arc<AtomicUsize>,
    payload: Arc<Mutex<Option<Value>>>,
    fallback_hits: Arc<AtomicUsize>,
    fallback_payload: Arc<Mutex<Option<Value>>>,
}

async fn mock(initial: Value) -> (String, String, Mock) {
    let state = Mock {
        hits: Arc::new(AtomicUsize::new(0)),
        payload: Arc::new(Mutex::new(Some(initial))),
        fallback_hits: Arc::new(AtomicUsize::new(0)),
        fallback_payload: Arc::new(Mutex::new(None)),
    };
    let app = Router::new()
        .route(
            "/api/v1/models",
            get(|State(s): State<Mock>| async move {
                s.hits.fetch_add(1, Ordering::SeqCst);
                match s.payload.lock().unwrap().clone() {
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
        .route(
            "/api.json",
            get(|State(s): State<Mock>| async move {
                s.fallback_hits.fetch_add(1, Ordering::SeqCst);
                match s.fallback_payload.lock().unwrap().clone() {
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
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (
        format!("http://{addr}/api/v1/models"),
        format!("http://{addr}/api.json"),
        state,
    )
}

async fn call(
    app: &Router,
    m: &str,
    p: &str,
    cookie: &str,
    csrf: &str,
    v: Value,
) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(m)
                .uri(p)
                .header("content-type", "application/json")
                .header("cookie", cookie)
                .header("x-console-csrf", csrf)
                .body(Body::from(v.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn body(r: axum::response::Response) -> Value {
    serde_json::from_slice(&to_bytes(r.into_body(), 1 << 20).await.unwrap()).unwrap()
}

async fn login(app: &Router, name: &str) -> (String, String) {
    let r = call(
        app,
        "POST",
        "/api/login",
        "",
        "login",
        json!({"username": name, "password": PW}),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let h = r.headers()["set-cookie"].to_str().unwrap();
    let cookie = h.split(';').next().unwrap().to_owned();
    let r = call(app, "GET", "/api/session", &cookie, "", Value::Null).await;
    assert_eq!(r.status(), StatusCode::OK);
    let session = body(r).await;
    (cookie, session["csrf"].as_str().unwrap().into())
}

fn openrouter_fixture(with_gpt: bool) -> Value {
    let mut data = vec![
        json!({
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
        }),
        json!({
            "id": "google/gemini-image",
            "name": "Google: Gemini Image",
            "architecture": {"modality": "text->image", "output_modalities": ["image"]},
            "pricing": {"prompt": "0.000001", "completion": "0"},
            "supported_parameters": []
        }),
        json!({
            "id": "deepseek/deepseek-v3.2",
            "name": "DeepSeek V3.2",
            "context_length": 128000,
            "architecture": {"modality": "text->text"},
            "pricing": {"prompt": "-1", "completion": "0.00000042"},
            "top_provider": {"max_completion_tokens": 8192},
            "supported_parameters": ["include_reasoning"]
        }),
    ];
    if with_gpt {
        data.push(json!({
            "id": "openai/gpt-5",
            "name": "OpenAI: GPT-5",
            "context_length": 400000,
            "architecture": {"modality": "text+image->text", "input_modalities": ["text"], "output_modalities": ["text"]},
            "pricing": {"prompt": "0.00000125", "completion": "0.00001"},
            "top_provider": {"max_completion_tokens": 128000},
            "supported_parameters": []
        }));
    }
    json!({"data": data})
}

#[derive(Clone)]
struct OpenRouterMock {
    hits: Arc<AtomicUsize>,
    payload: Arc<Mutex<Option<Value>>>,
}

async fn mock_openrouter(initial: Value) -> (String, OpenRouterMock) {
    let state = OpenRouterMock {
        hits: Arc::new(AtomicUsize::new(0)),
        payload: Arc::new(Mutex::new(Some(initial))),
    };
    let app = Router::new()
        .route(
            "/api/v1/models",
            get(|State(s): State<OpenRouterMock>| async move {
                s.hits.fetch_add(1, Ordering::SeqCst);
                match s.payload.lock().unwrap().clone() {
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
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/api/v1/models"), state)
}

#[tokio::test]
async fn openrouter_catalog_auth_cache_and_degradation() -> anyhow::Result<()> {
    let url = std::env::var("HUB_TEST_DATABASE_URL")?;
    let root = PgStore::connect(&url, 2).await?;
    let schema = format!("catalog_or_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(root.pool())
        .await?;
    let sep = if url.contains('?') { '&' } else { '?' };
    let db = PgStore::connect(&format!("{url}{sep}options=-c%20search_path%3D{schema}"), 8).await?;
    db.migrate().await?;
    let pool = db.pool().clone();
    console::create(&pool, "root", None, PW).await?;
    let team = db
        .create_team("org", "Org", 0, 0, chrono::Utc::now())
        .await?
        .unwrap()
        .id;
    console::create(&pool, "viewer", Some(team), PW).await?;

    // Seed the live USD→CNY daily rate used for display conversion.
    let fx_date = chrono::Utc::now().date_naive() - chrono::Duration::days(1);
    sqlx::query(
        "INSERT INTO llm_daily_fx(fx_date,currency,cny_micro_per_unit,source,fetched_at)
         VALUES($1,'USD',7123456,'test',now())",
    )
    .bind(fx_date)
    .execute(&pool)
    .await?;

    let (mock_url, mock) = mock_openrouter(openrouter_fixture(true)).await;
    std::env::set_var("HUB_OPENROUTER_CATALOG_URL", &mock_url);
    let key = || MasterKey::from_bytes([78; 32], None);
    let app = console::router_with_pepper(pool.clone(), key(), None, None)?;
    let (cookie, csrf) = login(&app, "root").await;
    let (viewer_cookie, viewer_csrf) = login(&app, "viewer").await;

    // Non-super-admin viewers are rejected by the admin guard (404, hidden route).
    let r = call(
        &app,
        "GET",
        "/api/admin/catalog/openrouter",
        &viewer_cookie,
        &viewer_csrf,
        Value::Null,
    )
    .await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert_eq!(mock.hits.load(Ordering::SeqCst), 0);

    // First super-admin read fetches upstream, filters non-text output models
    // and converts USD pricing into micro-CNY at the live rate.
    let r = call(
        &app,
        "GET",
        "/api/admin/catalog/openrouter",
        &cookie,
        &csrf,
        Value::Null,
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let v = body(r).await;
    assert_eq!(v["stale"], json!(false));
    assert!(v["fetched_at"].as_str().is_some());
    assert_eq!(v["fx_cny_micro_per_unit"], json!(7_123_456));
    assert_eq!(v["fx_rate"], json!(7.123456));
    let models = v["models"].as_array().unwrap();
    // google/gemini-image is filtered out; sorted by vendor: anthropic, deepseek, openai.
    assert_eq!(models.len(), 3);
    assert_eq!(models[0]["id"], json!("anthropic/claude-opus-4.6"));
    assert_eq!(models[0]["vendor"], json!("anthropic"));
    assert_eq!(models[0]["name"], json!("Anthropic: Claude Opus 4.6"));
    assert_eq!(models[0]["supports_thinking"], json!(true));
    assert_eq!(models[0]["supports_vision"], json!(true));
    assert_eq!(models[0]["context_window"], json!(200000));
    assert_eq!(models[0]["max_output_tokens"], json!(64000));
    assert_eq!(
        models[0]["cost_usd_per_1m"],
        json!([15_000_000, 1_500_000, 18_750_000, 75_000_000])
    );
    // 15 USD * 7.123456 = 106.851840 CNY; cache read 1.5 -> 10.685184 CNY.
    assert_eq!(
        models[0]["cost_cny_per_1m"],
        json!([106_851_840, 10_685_184, 133_564_800, 534_259_200])
    );
    assert_eq!(models[1]["id"], json!("deepseek/deepseek-v3.2"));
    assert_eq!(models[1]["vendor"], json!("deepseek"));
    assert_eq!(models[1]["supports_thinking"], json!(true));
    assert_eq!(models[1]["supports_vision"], json!(false));
    // Negative prompt price "-1" is clamped to zero.
    assert_eq!(models[1]["cost_usd_per_1m"], json!([0, 0, 0, 420_000]));
    assert_eq!(models[2]["id"], json!("openai/gpt-5"));
    assert_eq!(models[2]["vendor"], json!("openai"));
    assert_eq!(models[2]["supports_thinking"], json!(false));
    assert_eq!(mock.hits.load(Ordering::SeqCst), 1);

    // Cached read does not hit upstream.
    let r = call(
        &app,
        "GET",
        "/api/admin/catalog/openrouter",
        &cookie,
        &csrf,
        Value::Null,
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(body(r).await["models"].as_array().unwrap().len(), 3);
    assert_eq!(mock.hits.load(Ordering::SeqCst), 1);

    // `?refresh=1` bypasses the TTL cache and picks up upstream changes.
    *mock.payload.lock().unwrap() = Some(openrouter_fixture(false));
    let r = call(
        &app,
        "GET",
        "/api/admin/catalog/openrouter?refresh=1",
        &cookie,
        &csrf,
        Value::Null,
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let v = body(r).await;
    assert_eq!(v["stale"], json!(false));
    assert_eq!(v["models"].as_array().unwrap().len(), 2);
    assert_eq!(mock.hits.load(Ordering::SeqCst), 2);

    // Upstream failure with a warm cache degrades to stale data.
    *mock.payload.lock().unwrap() = None;
    let r = call(
        &app,
        "GET",
        "/api/admin/catalog/openrouter?refresh=1",
        &cookie,
        &csrf,
        Value::Null,
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let v = body(r).await;
    assert_eq!(v["stale"], json!(true));
    assert_eq!(v["models"].as_array().unwrap().len(), 2);
    assert_eq!(mock.hits.load(Ordering::SeqCst), 3);
    let stale_at = v["fetched_at"].clone();

    // A cold cache with a failing upstream returns a clear 502.
    let cold = console::router_with_pepper(pool.clone(), key(), None, None)?;
    let (cold_cookie, cold_csrf) = login(&cold, "root").await;
    let r = call(
        &cold,
        "GET",
        "/api/admin/catalog/openrouter",
        &cold_cookie,
        &cold_csrf,
        Value::Null,
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(mock.hits.load(Ordering::SeqCst), 4);

    // Stale response keeps the timestamp of the cached snapshot.
    let r = call(
        &app,
        "GET",
        "/api/admin/catalog/openrouter",
        &cookie,
        &csrf,
        Value::Null,
    )
    .await;
    assert_eq!(body(r).await["fetched_at"], stale_at);

    // Successful admin reads are audited by route template only.
    let reads: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM console_audit_log
 WHERE action='admin.read' AND target->>'route'='/api/admin/catalog/openrouter'",
    )
    .fetch_one(&pool)
    .await?;
    assert!(reads > 0, "catalog read was not audited");

    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(root.pool())
        .await?;
    Ok(())
}

#[tokio::test]
async fn zenmux_catalog_auth_cache_and_degradation() -> anyhow::Result<()> {
    let url = std::env::var("HUB_TEST_DATABASE_URL")?;
    let root = PgStore::connect(&url, 2).await?;
    let schema = format!("catalog_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(root.pool())
        .await?;
    let sep = if url.contains('?') { '&' } else { '?' };
    let db = PgStore::connect(&format!("{url}{sep}options=-c%20search_path%3D{schema}"), 8).await?;
    db.migrate().await?;
    let pool = db.pool().clone();
    console::create(&pool, "root", None, PW).await?;
    let team = db
        .create_team("org", "Org", 0, 0, chrono::Utc::now())
        .await?
        .unwrap()
        .id;
    console::create(&pool, "viewer", Some(team), PW).await?;

    let (mock_url, fallback_url, mock) = mock(fixture(3)).await;
    std::env::set_var("HUB_ZENMUX_CATALOG_URL", &mock_url);
    std::env::set_var("HUB_ZENMUX_CATALOG_FALLBACK_URL", &fallback_url);
    let key = || MasterKey::from_bytes([77; 32], None);
    let app = console::router_with_pepper(pool.clone(), key(), None, None)?;
    let (cookie, csrf) = login(&app, "root").await;
    let (viewer_cookie, viewer_csrf) = login(&app, "viewer").await;

    // Non-super-admin viewers are rejected by the admin guard (404, hidden route).
    let r = call(
        &app,
        "GET",
        "/api/admin/catalog/zenmux",
        &viewer_cookie,
        &viewer_csrf,
        Value::Null,
    )
    .await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert_eq!(mock.hits.load(Ordering::SeqCst), 0);

    // First super-admin read fetches upstream and normalizes micro-USD rates.
    let r = call(
        &app,
        "GET",
        "/api/admin/catalog/zenmux",
        &cookie,
        &csrf,
        Value::Null,
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let v = body(r).await;
    assert_eq!(v["stale"], json!(false));
    assert!(v["fetched_at"].as_str().is_some());
    let models = v["models"].as_array().unwrap();
    assert_eq!(models.len(), 3);
    assert_eq!(models[0]["id"], json!("anthropic/claude-sonnet-4.5"));
    assert_eq!(models[0]["vendor"], json!("anthropic"));
    assert_eq!(models[0]["name"], json!("Claude Sonnet 4.5"));
    assert_eq!(models[0]["supports_thinking"], json!(true));
    assert_eq!(models[0]["context_window"], json!(200000));
    assert_eq!(models[0]["max_output_tokens"], json!(64000));
    assert_eq!(
        models[0]["cost_usd_per_1m"],
        json!([3_000_000, 300_000, 3_750_000, 15_000_000])
    );
    assert_eq!(models[1]["vendor"], json!("deepseek"));
    assert_eq!(models[1]["id"], json!("deepseek/deepseek-v3.2"));
    assert_eq!(models[1]["supports_thinking"], json!(true));
    assert_eq!(models[2]["vendor"], json!("openai"));
    assert_eq!(mock.hits.load(Ordering::SeqCst), 1);

    // Cached read does not hit upstream.
    let r = call(
        &app,
        "GET",
        "/api/admin/catalog/zenmux",
        &cookie,
        &csrf,
        Value::Null,
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(body(r).await["models"].as_array().unwrap().len(), 3);
    assert_eq!(mock.hits.load(Ordering::SeqCst), 1);
    assert_eq!(mock.fallback_hits.load(Ordering::SeqCst), 0);

    // `?refresh=1` bypasses the TTL cache and picks up upstream changes.
    *mock.payload.lock().unwrap() = Some(fixture(2));
    let r = call(
        &app,
        "GET",
        "/api/admin/catalog/zenmux?refresh=1",
        &cookie,
        &csrf,
        Value::Null,
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let v = body(r).await;
    assert_eq!(v["stale"], json!(false));
    assert_eq!(v["models"].as_array().unwrap().len(), 2);
    assert_eq!(mock.hits.load(Ordering::SeqCst), 2);

    // Upstream failure with a warm cache degrades to stale data.
    *mock.payload.lock().unwrap() = None;
    let r = call(
        &app,
        "GET",
        "/api/admin/catalog/zenmux?refresh=1",
        &cookie,
        &csrf,
        Value::Null,
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let v = body(r).await;
    assert_eq!(v["stale"], json!(true));
    assert_eq!(v["models"].as_array().unwrap().len(), 2);
    assert_eq!(mock.hits.load(Ordering::SeqCst), 3);
    let stale_at = v["fetched_at"].clone();

    // A cold cache with a failing upstream returns a clear 502.
    let cold = console::router_with_pepper(pool.clone(), key(), None, None)?;
    let (cold_cookie, cold_csrf) = login(&cold, "root").await;
    let r = call(
        &cold,
        "GET",
        "/api/admin/catalog/zenmux",
        &cold_cookie,
        &cold_csrf,
        Value::Null,
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(mock.hits.load(Ordering::SeqCst), 4);

    // Stale response keeps the timestamp of the cached snapshot.
    let r = call(
        &app,
        "GET",
        "/api/admin/catalog/zenmux",
        &cookie,
        &csrf,
        Value::Null,
    )
    .await;
    assert_eq!(body(r).await["fetched_at"], stale_at);

    // Primary failure falls back to models.dev for a fresh catalog cache.
    *mock.fallback_payload.lock().unwrap() = Some(dev_fallback_fixture());
    let fallback_before = mock.fallback_hits.load(Ordering::SeqCst);
    let fallback_app = console::router_with_pepper(pool.clone(), key(), None, None)?;
    let (fb_cookie, fb_csrf) = login(&fallback_app, "root").await;
    let r = call(
        &fallback_app,
        "GET",
        "/api/admin/catalog/zenmux",
        &fb_cookie,
        &fb_csrf,
        Value::Null,
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let v = body(r).await;
    assert_eq!(v["stale"], json!(false));
    let models = v["models"].as_array().unwrap();
    assert_eq!(models.len(), 1);
    assert_eq!(models[0]["id"], json!("z-ai/glm-4.6"));
    assert_eq!(models[0]["vendor"], json!("z-ai"));
    assert_eq!(models[0]["supports_thinking"], json!(true));
    assert_eq!(
        models[0]["cost_usd_per_1m"],
        json!([450_000, 0, 0, 2_240_000])
    );
    assert_eq!(
        mock.fallback_hits.load(Ordering::SeqCst),
        fallback_before + 1
    );

    // Successful admin reads are audited by route template only.
    let reads: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM console_audit_log
 WHERE action='admin.read' AND target->>'route'='/api/admin/catalog/zenmux'",
    )
    .fetch_one(&pool)
    .await?;
    assert!(reads > 0, "catalog read was not audited");

    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(root.pool())
        .await?;
    Ok(())
}
