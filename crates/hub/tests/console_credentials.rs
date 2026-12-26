//! Credential delete conflict handling and connectivity probe.
use axum::{
    body::{to_bytes, Body},
    http::{HeaderMap, Request, StatusCode as S, Uri},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use hub::{
    clock::ManualClock,
    console,
    llm::{LlmGateway, MasterKey},
    store::PgStore,
};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;
const PW: &str = "A-very-test-only-4747!";

async fn setup() -> anyhow::Result<(Router, Arc<PgStore>, sqlx::PgPool, String)> {
    let url = std::env::var("HUB_TEST_DATABASE_URL")?;
    let root = PgStore::connect(&url, 2).await?;
    let schema = format!("console_cred_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(root.pool())
        .await?;
    let sep = if url.contains('?') { "&" } else { "?" };
    let pg = Arc::new(
        PgStore::connect(&format!("{url}{sep}options=-c%20search_path%3D{schema}"), 5).await?,
    );
    pg.migrate().await?;
    console::create(pg.pool(), "operator", None, PW).await?;
    let gateway = Arc::new(LlmGateway::new(
        pg.clone(),
        Arc::new(ManualClock::default()),
        MasterKey::from_bytes([93; 32], None),
        Default::default(),
    )?);
    let app = console::router_with_pepper(
        pg.pool().clone(),
        MasterKey::from_bytes([92; 32], None),
        Some(gateway),
        Some(vec![14; 32]),
    )?;
    Ok((app, pg, root.pool().clone(), schema))
}

async fn call(app: &Router, m: &str, p: &str, cookie: &str, csrf: &str, v: Value) -> Response {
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

async fn read(r: Response) -> (S, Value) {
    let status = r.status();
    let bytes = to_bytes(r.into_body(), 1 << 20).await.unwrap();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, body)
}

async fn req(
    app: &Router,
    method: &str,
    path: &str,
    cookie: &str,
    csrf: &str,
    v: Value,
) -> (S, Value) {
    read(call(app, method, path, cookie, csrf, v).await).await
}

async fn login(app: &Router) -> (String, String) {
    let r = call(
        app,
        "POST",
        "/api/login",
        "",
        "login",
        json!({"username":"operator","password":PW}),
    )
    .await;
    assert_eq!(r.status(), S::OK);
    let cookie = r.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let (status, session) = req(app, "GET", "/api/session", &cookie, "", Value::Null).await;
    assert_eq!(status, S::OK);
    (cookie, session["csrf"].as_str().unwrap().into())
}

async fn cleanup(root: &sqlx::PgPool, schema: &str) {
    let _ = sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(root)
        .await;
}

async fn put_endpoint(app: &Router, cookie: &str, csrf: &str) -> Value {
    let (status, endpoint) = req(
        app,
        "PUT",
        "/api/admin/endpoints",
        cookie,
        csrf,
        json!({
            "vendor":"siliconflow",
            "base_url":"https://api.siliconflow.cn",
            "protocol":"anthropic_messages",
            "region":"cn",
            "compliance":"approved",
            "enabled":true
        }),
    )
    .await;
    assert_eq!(status, S::OK);
    endpoint
}

async fn put_credential(
    app: &Router,
    cookie: &str,
    csrf: &str,
    endpoint_id: &Value,
    key: &str,
) -> Value {
    let (status, cred) = req(
        app,
        "PUT",
        "/api/admin/credentials",
        cookie,
        csrf,
        json!({"endpoint_id":endpoint_id,"key":key,"enabled":true}),
    )
    .await;
    assert_eq!(status, S::OK);
    cred
}

#[tokio::test]
async fn deleting_a_referenced_credential_is_explicit_and_then_final() -> anyhow::Result<()> {
    let (app, pg, root, schema) = setup().await?;
    let (cookie, csrf) = login(&app).await;
    let endpoint = put_endpoint(&app, &cookie, &csrf).await;
    let old = put_credential(&app, &cookie, &csrf, &endpoint["id"], "sk-old-secret-1W54").await;
    let (status, route) = req(
        &app,
        "PUT",
        "/api/admin/routes",
        &cookie,
        &csrf,
        json!({
            "endpoint_id": endpoint["id"],
            "credential_id": old["id"],
            "group_key": "siliconflow",
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, S::OK);
    // The user adds a replacement key before removing the old one.
    let new = put_credential(&app, &cookie, &csrf, &endpoint["id"], "pk-new-secret-jbje").await;

    // Deleting a credential that still backs a route must never look like a
    // success: it returns an explicit, machine-readable conflict.
    let (status, conflict) = req(
        &app,
        "DELETE",
        "/api/admin/credentials",
        &cookie,
        &csrf,
        json!({"id": old["id"], "endpoint_id": endpoint["id"], "enabled": true}),
    )
    .await;
    assert_eq!(
        status,
        S::CONFLICT,
        "referenced credential delete: {conflict}"
    );
    assert_eq!(conflict["error"], "credential_in_use");
    assert_eq!(conflict["routes"], 1);
    let (_, listed) = req(
        &app,
        "GET",
        "/api/admin/credentials",
        &cookie,
        &csrf,
        Value::Null,
    )
    .await;
    assert_eq!(listed.as_array().unwrap().len(), 2);
    let hint_of = |id: &Value| {
        listed
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == *id)
            .and_then(|c| c["key_hint"].as_str().map(str::to_owned))
            .expect("credential hint")
    };
    assert_eq!(hint_of(&old["id"]), "sk-...1W54");
    // `pk-` SiliconFlow keys keep their prefix in the non-reversible hint and
    // the plaintext key never appears in admin responses.
    assert_eq!(hint_of(&new["id"]), "pk-...jbje");
    let listed_text = listed.to_string();
    assert!(!listed_text.contains("sk-old-secret-1W54"), "{listed_text}");
    assert!(!listed_text.contains("pk-new-secret-jbje"), "{listed_text}");
    assert!(!old.to_string().contains("sk-old-secret-1W54"));
    assert!(!new.to_string().contains("pk-new-secret-jbje"));

    // Once the route no longer references it, deletion is real and visible in
    // the database and in the admin list.
    let (status, _) = req(&app, "DELETE", "/api/admin/routes", &cookie, &csrf, route).await;
    assert_eq!(status, S::NO_CONTENT);
    let (status, _) = req(
        &app,
        "DELETE",
        "/api/admin/credentials",
        &cookie,
        &csrf,
        json!({"id": old["id"], "endpoint_id": endpoint["id"], "enabled": true}),
    )
    .await;
    assert_eq!(status, S::NO_CONTENT);
    let old_id: Uuid = old["id"].as_str().unwrap().parse()?;
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM llm_credentials WHERE id=$1")
        .bind(old_id)
        .fetch_one(pg.pool())
        .await?;
    assert_eq!(remaining, 0);
    let (_, listed) = req(
        &app,
        "GET",
        "/api/admin/credentials",
        &cookie,
        &csrf,
        Value::Null,
    )
    .await;
    let ids: Vec<&str> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec![new["id"].as_str().unwrap()]);
    assert_eq!(listed[0]["key_hint"], "pk-...jbje");

    // Deleting an already removed credential is reported, not silently ignored.
    let (status, _) = req(
        &app,
        "DELETE",
        "/api/admin/credentials",
        &cookie,
        &csrf,
        json!({"id": old["id"], "endpoint_id": endpoint["id"], "enabled": true}),
    )
    .await;
    assert_eq!(status, S::NOT_FOUND);
    cleanup(&root, &schema).await;
    Ok(())
}

async fn mock_upstream(headers: HeaderMap, uri: Uri) -> Response {
    if uri.path() != "/v1/models" {
        return (S::NOT_FOUND, "unexpected path").into_response();
    }
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth == "Bearer pk-probe-secret-1234" {
        return (
            S::OK,
            axum::Json(json!({"data":[{"id":"m1"},{"id":"m2"},{"id":"m3"}]})),
        )
            .into_response();
    }
    // Echo the rejected credential to prove the probe never forwards it.
    (S::UNAUTHORIZED, format!("invalid api key: {auth}")).into_response()
}

#[tokio::test]
async fn credential_probe_reports_success_and_failure_without_leaking_key() -> anyhow::Result<()> {
    let (app, pg, root, schema) = setup().await?;
    let (cookie, csrf) = login(&app).await;
    let mock = Router::new().route("/v1/models", get(mock_upstream));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock).await;
    });
    // The isolated test schema drops the HTTPS-only check so the probe can be
    // pointed at the local upstream without leaving the machine.
    sqlx::query("ALTER TABLE llm_endpoints DROP CONSTRAINT llm_endpoints_base_url_check")
        .execute(pg.pool())
        .await?;
    let endpoint = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO llm_endpoints(id,vendor,base_url,region,compliance,enabled) VALUES($1,'siliconflow',$2,'cn','approved',true)",
    )
    .bind(endpoint)
    .bind(format!("http://{addr}"))
    .execute(pg.pool())
    .await?;
    let good = put_credential(
        &app,
        &cookie,
        &csrf,
        &json!(endpoint),
        "pk-probe-secret-1234",
    )
    .await;
    let (status, listed) = req(
        &app,
        "GET",
        "/api/admin/credentials",
        &cookie,
        &csrf,
        Value::Null,
    )
    .await;
    assert_eq!(status, S::OK);
    assert_eq!(listed[0]["key_hint"], "pk-...1234");
    assert!(!listed.to_string().contains("pk-probe-secret-1234"));
    let path = format!(
        "/api/admin/credentials/{}/test",
        good["id"].as_str().unwrap()
    );
    let (status, result) = req(&app, "POST", &path, &cookie, &csrf, json!({})).await;
    assert_eq!(status, S::OK, "probe: {result}");
    assert_eq!(result["ok"], true);
    assert_eq!(result["status"], 200);
    assert_eq!(result["models"], 3);
    assert!(result["latencyMs"].is_u64(), "{result}");
    assert!(result["error"].is_null(), "{result}");
    let text = result.to_string();
    assert!(!text.contains("pk-probe-secret-1234"), "{text}");

    let bad = put_credential(&app, &cookie, &csrf, &json!(endpoint), "pk-bad-secret-9999").await;
    let path = format!(
        "/api/admin/credentials/{}/test",
        bad["id"].as_str().unwrap()
    );
    let (status, result) = req(&app, "POST", &path, &cookie, &csrf, json!({})).await;
    assert_eq!(status, S::OK, "probe: {result}");
    assert_eq!(result["ok"], false);
    assert_eq!(result["status"], 401);
    assert!(result["models"].is_null(), "{result}");
    assert!(result["latencyMs"].is_u64(), "{result}");
    let error = result["error"].as_str().unwrap();
    assert!(error.contains("401"), "{error}");
    assert!(error.contains("密钥无效"), "{error}");
    assert!(!error.contains("pk-bad-secret-9999"), "{error}");
    assert!(
        !result.to_string().contains("pk-bad-secret-9999"),
        "{result}"
    );

    let missing = Uuid::new_v4();
    let path = format!("/api/admin/credentials/{missing}/test");
    let (status, _) = req(&app, "POST", &path, &cookie, &csrf, json!({})).await;
    assert_eq!(status, S::NOT_FOUND);
    cleanup(&root, &schema).await;
    Ok(())
}
