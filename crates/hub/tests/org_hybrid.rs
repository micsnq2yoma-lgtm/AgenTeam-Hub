//! End-to-end PostgreSQL tests for organization reasoning-effort policy,
//! the hybrid routing template (overseas ZenMux + domestic SiliconFlow),
//! the SiliconFlow catalog picker, and gateway effort/failover behavior.
//!
//! Every test runs in its own schema. Upstream and catalog servers are local
//! loopback mocks; secrets are fake test strings only.

mod common;

use std::io;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{Harness, Resp, IP};
use ed25519_dalek::{Signer, SigningKey};
use futures_util::stream;
use http_body_util::BodyExt;
use hub::clock::ManualClock;
use hub::console;
use hub::crypto::token_digest;
use hub::llm::{pop, LlmGateway, LlmSettings, MasterKey};
use hub::store::llm::LlmStore;
use hub::store::{NewTokens, PgStore, Platform, Store};
use hub::teams::TeamRole;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

const PW: &str = "A-very-test-only-4747!";
const MASTER: [u8; 32] = [77u8; 32];
const START_FRAME: &str = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\n";
const OK_BODY: &str = "{\"id\":\"msg_ok\",\"type\":\"message\",\"content\":[{\"type\":\"text\",\"text\":\"ok\"}],\"usage\":{\"input_tokens\":1000,\"cache_read_input_tokens\":0,\"cache_creation_input_tokens\":0,\"output_tokens\":100}}";

fn epoch() -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000, 0).expect("valid epoch")
}

// ------------------------------------------------------------ schema isolation

async fn schema_db(url: &str) -> anyhow::Result<(PgStore, Arc<PgStore>, String)> {
    let root = PgStore::connect(url, 2).await?;
    let schema = format!("hybrid_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(root.pool())
        .await?;
    let sep = if url.contains('?') { '&' } else { '?' };
    let db = Arc::new(
        PgStore::connect(&format!("{url}{sep}options=-c%20search_path%3D{schema}"), 8).await?,
    );
    db.migrate().await?;
    Ok((root, db, schema))
}

async fn drop_schema(root: &PgStore, schema: &str) {
    let _ = sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(root.pool())
        .await;
}

async fn allow_loopback_upstreams(db: &PgStore) -> anyhow::Result<()> {
    sqlx::query("ALTER TABLE llm_endpoints DROP CONSTRAINT IF EXISTS llm_endpoints_base_url_check")
        .execute(db.pool())
        .await?;
    Ok(())
}

async fn seed_usd_fx(db: &PgStore) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO llm_pricing_fx(month_start,currency,cny_micro_per_unit)
         VALUES('2027-01-01','USD',7123456)",
    )
    .execute(db.pool())
    .await?;
    Ok(())
}

// ---------------------------------------------------------------- route helpers

async fn add_route(
    db: &PgStore,
    base_url: &str,
    vendor: &str,
    group: &str,
    secret: &str,
) -> anyhow::Result<Uuid> {
    let key = MasterKey::from_bytes(MASTER, None);
    let endpoint = Uuid::new_v4();
    let credential = Uuid::new_v4();
    let route = Uuid::new_v4();
    let sealed = key.seal_route(credential, endpoint, base_url, secret)?;
    sqlx::query(
        "INSERT INTO llm_endpoints(id,vendor,base_url,region,compliance,enabled)
         VALUES($1,$2,$3,'global','approved',true)",
    )
    .bind(endpoint)
    .bind(vendor)
    .bind(base_url)
    .execute(db.pool())
    .await?;
    sqlx::query(
        "INSERT INTO llm_credentials(id,endpoint_id,key_version,key_nonce,encrypted_api_key,enabled)
         VALUES($1,$2,$3,$4,$5,true)",
    )
    .bind(credential)
    .bind(endpoint)
    .bind(sealed.key_version)
    .bind(sealed.nonce.as_slice())
    .bind(sealed.ciphertext)
    .execute(db.pool())
    .await?;
    sqlx::query(
        "INSERT INTO llm_routes(id,endpoint_id,credential_id,group_key,enabled)
         VALUES($1,$2,$3,$4,true)",
    )
    .bind(route)
    .bind(endpoint)
    .bind(credential)
    .bind(group)
    .execute(db.pool())
    .await?;
    Ok(route)
}

#[allow(clippy::too_many_arguments)]
async fn add_model(
    db: &PgStore,
    id: Uuid,
    public_id: &str,
    upstream_id: &str,
    display: &str,
    group: &str,
    currency: &str,
    cost: [i64; 4],
    billing: [i64; 4],
) -> anyhow::Result<()> {
    sqlx::query(&format!(
        "INSERT INTO llm_model_registry
         (id,public_model_id,upstream_model_id,display_name,supports_thinking,group_key,
          context_window,max_output_tokens,cost_version,billing_version,currency,
          cost_rates,billing_rates,enabled)
         VALUES('{id}','{public_id}','{upstream_id}','{display}',true,'{group}',
          128000,8192,1,1,'{currency}',
          ARRAY[{},{},{},{}]::bigint[],ARRAY[{},{},{},{}]::bigint[],true)",
        cost[0], cost[1], cost[2], cost[3], billing[0], billing[1], billing[2], billing[3]
    ))
    .execute(db.pool())
    .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn bind(
    db: &PgStore,
    team: Uuid,
    route: Uuid,
    model: Uuid,
    group: &str,
    rank: i32,
    hide: Option<bool>,
    allowed: Option<Vec<&str>>,
    default: Option<&str>,
) -> anyhow::Result<()> {
    let allowed: Option<Vec<String>> =
        allowed.map(|items| items.into_iter().map(str::to_string).collect());
    sqlx::query(
        "INSERT INTO llm_model_bindings
         (team_id,route_id,model,group_key,enabled,priority_rank,hide_reasoning_effort,
          allowed_reasoning_efforts,default_reasoning_effort)
         VALUES($1,$2,$3,$4,true,$5,$6,$7,$8)",
    )
    .bind(team)
    .bind(route)
    .bind(model)
    .bind(group)
    .bind(rank)
    .bind(hide)
    .bind(allowed)
    .bind(default)
    .execute(db.pool())
    .await?;
    Ok(())
}

async fn grant(db: &PgStore, team: Uuid, route: Uuid) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO llm_team_route_grants(team_id,route_id,is_exclusive_override,enabled)
         VALUES($1,$2,false,true)
         ON CONFLICT(team_id,route_id) DO UPDATE SET enabled=true",
    )
    .bind(team)
    .bind(route)
    .execute(db.pool())
    .await?;
    Ok(())
}

// ------------------------------------------------------------ console helpers

async fn call(
    app: &Router,
    method: &str,
    path: &str,
    cookie: &str,
    csrf: &str,
    value: Value,
) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("content-type", "application/json")
                .header("cookie", cookie)
                .header("x-console-csrf", csrf)
                .body(Body::from(value.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn body(response: axum::response::Response) -> Value {
    serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap(),
    )
    .unwrap()
}

async fn login(app: &Router, name: &str) -> (String, String) {
    let response = call(
        app,
        "POST",
        "/api/login",
        "",
        "login",
        json!({"username": name, "password": PW}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let response = call(app, "GET", "/api/session", &cookie, "", Value::Null).await;
    assert_eq!(response.status(), StatusCode::OK);
    let session = body(response).await;
    (cookie, session["csrf"].as_str().unwrap().into())
}

async fn audit_count(db: &PgStore, action: &str) -> anyhow::Result<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*)::bigint FROM console_audit_log WHERE action=$1")
            .bind(action)
            .fetch_one(db.pool())
            .await?,
    )
}

// ------------------------------------------------------- test 1: console APIs

#[tokio::test]
async fn console_policy_template_and_apply_are_atomic() -> anyhow::Result<()> {
    let Ok(url) = std::env::var("HUB_TEST_DATABASE_URL") else {
        return Ok(());
    };
    let (root, db, schema) = schema_db(&url).await?;
    let pool = db.pool().clone();
    console::create(&pool, "root", None, PW).await?;
    let now = epoch();
    let team_a = db
        .create_team("orga", "Org A", 0, 0, now)
        .await?
        .expect("team a")
        .id;
    let team_b = db
        .create_team("orgb", "Org B", 0, 0, now)
        .await?
        .expect("team b")
        .id;
    let team_c = db
        .create_team("orgc", "Org C", 0, 0, now)
        .await?
        .expect("team c")
        .id;
    console::create(&pool, "viewer", Some(team_a), PW).await?;

    let route_zm = add_route(
        &db,
        "https://zenmux.ai/api/anthropic",
        "zenmux",
        "overseas_premium",
        "sk-test-zenmux",
    )
    .await?;
    let route_sf = add_route(
        &db,
        "https://api.siliconflow.cn",
        "siliconflow",
        "siliconflow",
        "sk-test-siliconflow",
    )
    .await?;
    let usd = [3_000_000, 300_000, 3_750_000, 15_000_000];
    let zm_claude = Uuid::new_v4();
    let zm_deepseek = Uuid::new_v4();
    let sf_deepseek = Uuid::new_v4();
    let sf_qwen = Uuid::new_v4();
    add_model(
        &db,
        zm_claude,
        "claude-sonnet-4.5",
        "anthropic/claude-sonnet-4.5",
        "Claude Sonnet 4.5",
        "overseas_premium",
        "USD",
        usd,
        usd,
    )
    .await?;
    add_model(
        &db,
        zm_deepseek,
        "deepseek-v3.2",
        "deepseek/deepseek-v3.2",
        "DeepSeek V3.2",
        "overseas_premium",
        "USD",
        [280_000, 0, 0, 420_000],
        [2_000_000, 0, 0, 4_000_000],
    )
    .await?;
    add_model(
        &db,
        sf_deepseek,
        "deepseek-v3.2",
        "Pro/deepseek-ai/DeepSeek-V3.2",
        "DeepSeek V3.2",
        "siliconflow",
        "CNY",
        [1_000_000, 0, 0, 2_000_000],
        [1_000_000, 0, 0, 2_000_000],
    )
    .await?;
    add_model(
        &db,
        sf_qwen,
        "qwen3-235b",
        "Qwen/Qwen3-235B-A22B-Instruct-2507",
        "Qwen3 235B A22B",
        "siliconflow",
        "CNY",
        [500_000, 0, 0, 1_500_000],
        [500_000, 0, 0, 1_500_000],
    )
    .await?;

    let app = console::router_with_pepper(
        pool.clone(),
        MasterKey::from_bytes(MASTER, None),
        None,
        None,
    )?;
    let (cookie, csrf) = login(&app, "root").await;
    let (viewer_cookie, viewer_csrf) = login(&app, "viewer").await;
    let template_path = "/api/admin/hybrid-routing-template";
    let policy_a = format!("/api/admin/teams/{team_a}/llm-policy");
    let apply_a = format!("/api/admin/teams/{team_a}/apply-hybrid-routing");

    // Admin guard: non-super-admin gets 404 on every admin route.
    for (method, path, payload) in [
        ("GET", template_path, Value::Null),
        ("PUT", template_path, json!({})),
        ("GET", policy_a.as_str(), Value::Null),
        (
            "PUT",
            policy_a.as_str(),
            json!({"hide_reasoning_effort": true}),
        ),
        ("POST", apply_a.as_str(), json!({})),
    ] {
        let response = call(&app, method, path, &viewer_cookie, &viewer_csrf, payload).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
    }
    // Missing CSRF on mutating routes is rejected with 403.
    for (method, path, payload) in [
        ("PUT", template_path, json!({})),
        (
            "PUT",
            policy_a.as_str(),
            json!({"hide_reasoning_effort": true}),
        ),
        ("POST", apply_a.as_str(), json!({})),
    ] {
        let response = call(&app, method, path, &cookie, "", payload).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {path}");
    }

    // Default template.
    let response = call(&app, "GET", template_path, &cookie, &csrf, Value::Null).await;
    assert_eq!(response.status(), StatusCode::OK);
    let template = body(response).await;
    assert!(template["overseas_route_id"].is_null());
    assert!(template["overseas_backup_route_id"].is_null());
    assert!(template["domestic_route_id"].is_null());
    assert_eq!(template["failover_mode"], "strict_single");
    assert_eq!(template["overseas_model_ids"], json!([]));
    assert_eq!(template["domestic_model_ids"], json!([]));

    // Invalid template writes are rejected and leave the template untouched.
    let too_many: Vec<String> = (0..501).map(|i| format!("m{i}")).collect();
    let too_long = "x".repeat(201);
    for invalid in [
        json!({"failover_mode": "auto"}),
        json!({"overseas_route_id": "not-a-uuid"}),
        json!({"overseas_route_id": Uuid::new_v4()}),
        json!({"overseas_route_id": route_zm, "domestic_route_id": route_zm}),
        json!({"overseas_backup_route_id": "not-a-uuid"}),
        json!({"overseas_backup_route_id": Uuid::new_v4()}),
        json!({"overseas_route_id": route_zm, "overseas_backup_route_id": route_zm}),
        json!({"domestic_route_id": route_sf, "overseas_backup_route_id": route_sf}),
        json!({"overseas_model_ids": too_many}),
        json!({"domestic_model_ids": [too_long]}),
        json!({"domestic_model_ids": ["  "]}),
        json!({"overseas_model_ids": [123]}),
    ] {
        let response = call(&app, "PUT", template_path, &cookie, &csrf, invalid.clone()).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{invalid}");
    }
    let response = call(&app, "GET", template_path, &cookie, &csrf, Value::Null).await;
    let after_invalid = body(response).await;
    assert_eq!(after_invalid, template);

    // Valid template write trims and dedupes model lists.
    let response = call(
        &app,
        "PUT",
        template_path,
        &cookie,
        &csrf,
        json!({
            "overseas_route_id": route_zm,
            "domestic_route_id": route_sf,
            "failover_mode": "failover_to_backup",
            "overseas_model_ids": [" claude-sonnet-4.5 ", "deepseek-v3.2", "claude-sonnet-4.5"],
            "domestic_model_ids": ["deepseek-v3.2", " qwen3-235b ", "deepseek-v3.2"],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let saved = body(response).await;
    assert_eq!(saved["overseas_route_id"], json!(route_zm));
    assert_eq!(saved["domestic_route_id"], json!(route_sf));
    assert_eq!(saved["failover_mode"], "failover_to_backup");
    assert_eq!(
        saved["overseas_model_ids"],
        json!(["claude-sonnet-4.5", "deepseek-v3.2"])
    );
    assert_eq!(
        saved["domestic_model_ids"],
        json!(["deepseek-v3.2", "qwen3-235b"])
    );
    assert!(saved["updated_at"].as_str().is_some());
    let response = call(&app, "GET", template_path, &cookie, &csrf, Value::Null).await;
    let persisted_template = body(response).await;
    assert_eq!(persisted_template["overseas_route_id"], json!(route_zm));
    assert_eq!(persisted_template["domestic_route_id"], json!(route_sf));
    assert_eq!(persisted_template["failover_mode"], "failover_to_backup");
    assert_eq!(
        persisted_template["overseas_model_ids"],
        json!(["claude-sonnet-4.5", "deepseek-v3.2"])
    );
    assert_eq!(
        persisted_template["domestic_model_ids"],
        json!(["deepseek-v3.2", "qwen3-235b"])
    );
    assert_eq!(audit_count(&db, "write.hybrid_routing_template").await?, 1);

    // Policy defaults for a team with no persisted policy row.
    let response = call(&app, "GET", &policy_a, &cookie, &csrf, Value::Null).await;
    assert_eq!(response.status(), StatusCode::OK);
    let policy = body(response).await;
    assert_eq!(policy["team_id"], json!(team_a));
    assert_eq!(policy["hide_reasoning_effort"], json!(false));
    assert!(policy["allowed_reasoning_efforts"].is_null());
    assert!(policy["default_reasoning_effort"].is_null());
    assert_eq!(policy["hybrid_failover_mode"], "strict_single");
    assert_eq!(policy["member_daily_cap_micro"], 50_000_000);
    assert_eq!(policy["team_daily_cap_micro"], 200_000_000);
    assert_eq!(policy["member_max_concurrent"], 3);
    assert_eq!(policy["member_rpm_limit"], 20);
    assert_eq!(policy["require_device_pop"], json!(true));

    // Invalid policy writes are rejected without persisting anything.
    for invalid in [
        json!({"hide_reasoning_effort": "yes"}),
        json!({"allowed_reasoning_efforts": ["low", "turbo"]}),
        json!({"allowed_reasoning_efforts": "low"}),
        json!({"default_reasoning_effort": "ultra"}),
        json!({"default_reasoning_effort": 5}),
        json!({"hybrid_failover_mode": "auto"}),
        json!([]),
    ] {
        let response = call(&app, "PUT", &policy_a, &cookie, &csrf, invalid.clone()).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{invalid}");
    }
    let response = call(&app, "GET", &policy_a, &cookie, &csrf, Value::Null).await;
    assert!(body(response).await["allowed_reasoning_efforts"].is_null());
    assert_eq!(audit_count(&db, "write.llm_policy").await?, 0);

    // Valid policy write canonicalizes the allowed subset.
    let response = call(
        &app,
        "PUT",
        &policy_a,
        &cookie,
        &csrf,
        json!({
            "hide_reasoning_effort": true,
            "allowed_reasoning_efforts": ["max", "high", "low", "high"],
            "default_reasoning_effort": "high",
            "hybrid_failover_mode": "failover_to_backup",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let policy = body(response).await;
    assert_eq!(policy["hide_reasoning_effort"], json!(true));
    assert_eq!(
        policy["allowed_reasoning_efforts"],
        json!(["low", "high", "max"])
    );
    assert_eq!(policy["default_reasoning_effort"], "high");
    assert_eq!(policy["hybrid_failover_mode"], "failover_to_backup");
    // The policy row is persisted in Postgres, not just echoed in the response.
    let stored_policy: (bool, Option<Vec<String>>, Option<String>, String) = sqlx::query_as(
        "SELECT hide_reasoning_effort, allowed_reasoning_efforts, default_reasoning_effort,
                hybrid_failover_mode
         FROM team_llm_policies WHERE team_id=$1",
    )
    .bind(team_a)
    .fetch_one(db.pool())
    .await?;
    assert_eq!(
        stored_policy,
        (
            true,
            Some(vec!["low".into(), "high".into(), "max".into()]),
            Some("high".into()),
            "failover_to_backup".into(),
        )
    );

    // Partial updates leave untouched fields intact.
    let response = call(
        &app,
        "PUT",
        &policy_a,
        &cookie,
        &csrf,
        json!({"hide_reasoning_effort": false}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let policy = body(response).await;
    assert_eq!(policy["hide_reasoning_effort"], json!(false));
    assert_eq!(
        policy["allowed_reasoning_efforts"],
        json!(["low", "high", "max"])
    );
    assert_eq!(policy["default_reasoning_effort"], "high");
    assert_eq!(policy["hybrid_failover_mode"], "failover_to_backup");

    // Empty allowed list clears the restriction to NULL (unrestricted).
    let response = call(
        &app,
        "PUT",
        &policy_a,
        &cookie,
        &csrf,
        json!({"allowed_reasoning_efforts": []}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let policy = body(response).await;
    assert!(policy["allowed_reasoning_efforts"].is_null());
    assert_eq!(policy["default_reasoning_effort"], "high");

    let response = call(
        &app,
        "PUT",
        &policy_a,
        &cookie,
        &csrf,
        json!({"default_reasoning_effort": null}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let policy = body(response).await;
    assert!(policy["default_reasoning_effort"].is_null());
    assert_eq!(policy["hybrid_failover_mode"], "failover_to_backup");
    let response = call(&app, "GET", &policy_a, &cookie, &csrf, Value::Null).await;
    assert_eq!(body(response).await, policy);
    assert_eq!(audit_count(&db, "write.llm_policy").await?, 4);

    // One-click hybrid apply must not wipe the saved effort policy.
    let response = call(
        &app,
        "PUT",
        &policy_a,
        &cookie,
        &csrf,
        json!({
            "hide_reasoning_effort": true,
            "allowed_reasoning_efforts": ["low", "medium"],
            "default_reasoning_effort": "medium",
            "hybrid_failover_mode": "failover_to_backup",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = call(&app, "GET", &policy_a, &cookie, &csrf, Value::Null).await;
    let before_apply = body(response).await;
    assert_eq!(before_apply["hide_reasoning_effort"], json!(true));
    assert_eq!(
        before_apply["allowed_reasoning_efforts"],
        json!(["low", "medium"])
    );
    assert_eq!(before_apply["default_reasoning_effort"], "medium");
    assert_eq!(before_apply["hybrid_failover_mode"], "failover_to_backup");
    assert_eq!(audit_count(&db, "write.llm_policy").await?, 5);

    // Apply in template failover mode: domestic primary + overseas backup.
    let response = call(&app, "POST", &apply_a, &cookie, &csrf, json!({})).await;
    assert_eq!(response.status(), StatusCode::OK);
    let applied = body(response).await;
    assert_eq!(applied["team_id"], json!(team_a));
    assert_eq!(applied["overseas_route_id"], json!(route_zm));
    assert_eq!(applied["domestic_route_id"], json!(route_sf));
    assert_eq!(applied["failover_mode"], "failover_to_backup");
    assert_eq!(applied["overseas_bound_count"], 2);
    assert_eq!(applied["domestic_bound_count"], 2);
    assert_eq!(applied["backup_bound_count"], 1);
    assert_eq!(applied["cleaned_backup_bindings"], 0);
    let routes = db.llm_routes(team_a, "deepseek-v3.2").await?;
    assert_eq!(routes.len(), 2, "primary plus one backup");
    assert_eq!(routes[0].upstream.base_url, "https://api.siliconflow.cn");
    assert_eq!(
        routes[1].upstream.base_url,
        "https://zenmux.ai/api/anthropic"
    );
    let claude_routes = db.llm_routes(team_a, "claude-sonnet-4.5").await?;
    assert_eq!(claude_routes.len(), 1);
    assert_eq!(
        claude_routes[0].upstream.base_url,
        "https://zenmux.ai/api/anthropic"
    );
    let bindings: Vec<(String, String, i32)> = sqlx::query_as(
        "SELECT r.group_key, m.public_model_id, b.priority_rank
         FROM llm_model_bindings b
         JOIN llm_routes r ON r.id=b.route_id
         JOIN llm_model_registry m ON m.id=b.model
         WHERE b.team_id=$1 AND b.enabled
         ORDER BY r.group_key, m.public_model_id",
    )
    .bind(team_a)
    .fetch_all(db.pool())
    .await?;
    assert_eq!(
        bindings,
        vec![
            ("overseas_premium".into(), "claude-sonnet-4.5".into(), 1),
            ("overseas_premium".into(), "deepseek-v3.2".into(), 2),
            ("siliconflow".into(), "deepseek-v3.2".into(), 1),
            ("siliconflow".into(), "qwen3-235b".into(), 1),
        ]
    );
    let mode: String =
        sqlx::query_scalar("SELECT hybrid_failover_mode FROM team_llm_policies WHERE team_id=$1")
            .bind(team_a)
            .fetch_one(db.pool())
            .await?;
    assert_eq!(mode, "failover_to_backup");
    let response = call(&app, "GET", &policy_a, &cookie, &csrf, Value::Null).await;
    let after_apply = body(response).await;
    assert_eq!(after_apply["hide_reasoning_effort"], json!(true));
    assert_eq!(
        after_apply["allowed_reasoning_efforts"],
        json!(["low", "medium"])
    );
    assert_eq!(after_apply["default_reasoning_effort"], "medium");
    assert_eq!(after_apply["hybrid_failover_mode"], "failover_to_backup");

    // Re-apply in strict single mode: redundant overseas binding is deleted.
    let response = call(
        &app,
        "POST",
        &apply_a,
        &cookie,
        &csrf,
        json!({
            "failover_mode": "strict_single",
            "overseas_model_ids": ["claude-sonnet-4.5", "deepseek-v3.2"],
            "domestic_model_ids": ["deepseek-v3.2", "qwen3-235b"],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let applied = body(response).await;
    assert_eq!(applied["failover_mode"], "strict_single");
    assert_eq!(applied["overseas_bound_count"], 2);
    assert_eq!(applied["domestic_bound_count"], 2);
    assert_eq!(applied["backup_bound_count"], 0);
    assert_eq!(applied["cleaned_backup_bindings"], 1);
    let bindings: Vec<(String, String, i32)> = sqlx::query_as(
        "SELECT r.group_key, m.public_model_id, b.priority_rank
         FROM llm_model_bindings b
         JOIN llm_routes r ON r.id=b.route_id
         JOIN llm_model_registry m ON m.id=b.model
         WHERE b.team_id=$1 AND b.enabled
         ORDER BY r.group_key, m.public_model_id",
    )
    .bind(team_a)
    .fetch_all(db.pool())
    .await?;
    assert_eq!(
        bindings,
        vec![
            ("overseas_premium".into(), "claude-sonnet-4.5".into(), 1),
            ("siliconflow".into(), "deepseek-v3.2".into(), 1),
            ("siliconflow".into(), "qwen3-235b".into(), 1),
        ]
    );
    let routes = db.llm_routes(team_a, "deepseek-v3.2").await?;
    assert_eq!(
        routes.len(),
        1,
        "strict single never keeps an overseas backup"
    );
    assert_eq!(routes[0].upstream.base_url, "https://api.siliconflow.cn");
    let mode: String =
        sqlx::query_scalar("SELECT hybrid_failover_mode FROM team_llm_policies WHERE team_id=$1")
            .bind(team_a)
            .fetch_one(db.pool())
            .await?;
    assert_eq!(mode, "strict_single");

    // Team B overrides model lists and inherits the template failover mode.
    // Pre-insert a disabled domestic grant to prove apply re-enables it.
    sqlx::query(
        "INSERT INTO llm_team_route_grants(team_id,route_id,is_exclusive_override,enabled)
         VALUES($1,$2,false,false)",
    )
    .bind(team_b)
    .bind(route_sf)
    .execute(db.pool())
    .await?;
    let apply_b = format!("/api/admin/teams/{team_b}/apply-hybrid-routing");
    let response = call(
        &app,
        "POST",
        &apply_b,
        &cookie,
        &csrf,
        json!({
            "overseas_model_ids": ["claude-sonnet-4.5"],
            "domestic_model_ids": ["qwen3-235b"],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let applied = body(response).await;
    assert_eq!(applied["failover_mode"], "failover_to_backup");
    assert_eq!(applied["overseas_bound_count"], 1);
    assert_eq!(applied["domestic_bound_count"], 1);
    assert_eq!(applied["backup_bound_count"], 0);
    assert_eq!(applied["cleaned_backup_bindings"], 0);
    let grants: Vec<(Uuid, bool)> = sqlx::query_as(
        "SELECT route_id, enabled FROM llm_team_route_grants WHERE team_id=$1 ORDER BY route_id",
    )
    .bind(team_b)
    .fetch_all(db.pool())
    .await?;
    assert_eq!(grants.len(), 2);
    assert!(grants.iter().all(|(_, enabled)| *enabled));

    // Failed apply (unknown domestic route) rolls back with zero side effects.
    let apply_c = format!("/api/admin/teams/{team_c}/apply-hybrid-routing");
    let response = call(
        &app,
        "POST",
        &apply_c,
        &cookie,
        &csrf,
        json!({"domestic_route_id": Uuid::new_v4()}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let grants: i64 =
        sqlx::query_scalar("SELECT count(*)::bigint FROM llm_team_route_grants WHERE team_id=$1")
            .bind(team_c)
            .fetch_one(db.pool())
            .await?;
    let bindings: i64 =
        sqlx::query_scalar("SELECT count(*)::bigint FROM llm_model_bindings WHERE team_id=$1")
            .bind(team_c)
            .fetch_one(db.pool())
            .await?;
    let policies: i64 =
        sqlx::query_scalar("SELECT count(*)::bigint FROM team_llm_policies WHERE team_id=$1")
            .bind(team_c)
            .fetch_one(db.pool())
            .await?;
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM console_audit_log
         WHERE action='apply_hybrid_routing' AND target->>'team_id'=$1",
    )
    .bind(team_c.to_string())
    .fetch_one(db.pool())
    .await?;
    assert_eq!((grants, bindings, policies, audits), (0, 0, 0, 0));
    // Unknown team is also a 404.
    let response = call(
        &app,
        "POST",
        &format!("/api/admin/teams/{}/apply-hybrid-routing", Uuid::new_v4()),
        &cookie,
        &csrf,
        json!({}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(audit_count(&db, "apply_hybrid_routing").await?, 3);

    drop_schema(&root, &schema).await;
    Ok(())
}

async fn team_bindings(db: &PgStore, team: Uuid) -> anyhow::Result<Vec<(String, String, i32)>> {
    let rows = sqlx::query_as(
        "SELECT r.group_key, m.public_model_id, b.priority_rank
         FROM llm_model_bindings b
         JOIN llm_routes r ON r.id=b.route_id
         JOIN llm_model_registry m ON m.id=b.model
         WHERE b.team_id=$1 AND b.enabled
         ORDER BY r.group_key, m.public_model_id, b.priority_rank",
    )
    .bind(team)
    .fetch_all(db.pool())
    .await?;
    Ok(rows)
}

#[tokio::test]
async fn console_openrouter_hybrid_cross_failover() -> anyhow::Result<()> {
    let Ok(url) = std::env::var("HUB_TEST_DATABASE_URL") else {
        return Ok(());
    };
    let (root, db, schema) = schema_db(&url).await?;
    let pool = db.pool().clone();
    console::create(&pool, "root", None, PW).await?;
    let now = epoch();
    let team_a = db
        .create_team("orga", "Org A", 0, 0, now)
        .await?
        .expect("team a")
        .id;
    let team_b = db
        .create_team("orgb", "Org B", 0, 0, now)
        .await?
        .expect("team b")
        .id;

    let route_zm = add_route(
        &db,
        "https://zenmux.ai/api/anthropic",
        "zenmux",
        "overseas_premium",
        "sk-test-zenmux",
    )
    .await?;
    let route_or = add_route(
        &db,
        "https://openrouter.ai/api",
        "openrouter",
        "openrouter",
        "sk-test-openrouter",
    )
    .await?;
    let route_sf = add_route(
        &db,
        "https://api.siliconflow.cn",
        "siliconflow",
        "siliconflow",
        "sk-test-siliconflow",
    )
    .await?;

    let usd = [3_000_000, 0, 0, 15_000_000];
    for (id, public, upstream, display, group) in [
        (
            Uuid::new_v4(),
            "claude-sonnet-4.5",
            "anthropic/claude-sonnet-4.5",
            "Claude Sonnet 4.5",
            "overseas_premium",
        ),
        (
            Uuid::new_v4(),
            "gpt-5",
            "openai/gpt-5",
            "GPT-5",
            "overseas_premium",
        ),
        (
            Uuid::new_v4(),
            "deepseek-v3.2",
            "deepseek/deepseek-v3.2",
            "DeepSeek V3.2",
            "overseas_premium",
        ),
        (
            Uuid::new_v4(),
            "claude-sonnet-4.5",
            "anthropic/claude-sonnet-4.5",
            "Claude Sonnet 4.5",
            "openrouter",
        ),
        (
            Uuid::new_v4(),
            "gpt-5",
            "openai/gpt-5",
            "GPT-5",
            "openrouter",
        ),
        (
            Uuid::new_v4(),
            "meta-llama/llama-4",
            "meta-llama/llama-4-maverick",
            "Llama 4",
            "openrouter",
        ),
    ] {
        add_model(&db, id, public, upstream, display, group, "USD", usd, usd).await?;
    }
    let cny = [1_000_000, 0, 0, 2_000_000];
    add_model(
        &db,
        Uuid::new_v4(),
        "deepseek-v3.2",
        "Pro/deepseek-ai/DeepSeek-V3.2",
        "DeepSeek V3.2",
        "siliconflow",
        "CNY",
        cny,
        cny,
    )
    .await?;
    add_model(
        &db,
        Uuid::new_v4(),
        "qwen3-235b",
        "Qwen/Qwen3-235B-A22B-Instruct-2507",
        "Qwen3 235B",
        "siliconflow",
        "CNY",
        [500_000, 0, 0, 1_500_000],
        [500_000, 0, 0, 1_500_000],
    )
    .await?;

    let app = console::router_with_pepper(
        pool.clone(),
        MasterKey::from_bytes(MASTER, None),
        None,
        None,
    )?;
    let (cookie, csrf) = login(&app, "root").await;
    let template_path = "/api/admin/hybrid-routing-template";
    let apply_a = format!("/api/admin/teams/{team_a}/apply-hybrid-routing");
    let apply_b = format!("/api/admin/teams/{team_b}/apply-hybrid-routing");

    // Template: OpenRouter primary + ZenMux backup, SiliconFlow domestic.
    let response = call(
        &app,
        "PUT",
        template_path,
        &cookie,
        &csrf,
        json!({
            "overseas_route_id": route_or,
            "overseas_backup_route_id": route_zm,
            "domestic_route_id": route_sf,
            "failover_mode": "failover_to_backup",
            "overseas_model_ids": ["claude-sonnet-4.5", "gpt-5", "meta-llama/llama-4"],
            "domestic_model_ids": ["deepseek-v3.2", "qwen3-235b"],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let saved = body(response).await;
    assert_eq!(saved["overseas_route_id"], json!(route_or));
    assert_eq!(saved["overseas_backup_route_id"], json!(route_zm));
    assert_eq!(saved["domestic_route_id"], json!(route_sf));
    assert_eq!(saved["failover_mode"], "failover_to_backup");
    let response = call(&app, "GET", template_path, &cookie, &csrf, Value::Null).await;
    assert_eq!(
        body(response).await["overseas_backup_route_id"],
        json!(route_zm)
    );

    // Invalid backup overrides are rejected before writing anything.
    for (payload, status) in [
        (
            json!({"overseas_backup_route_id": route_or}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"overseas_backup_route_id": route_sf}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"overseas_backup_route_id": Uuid::new_v4()}),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let response = call(&app, "POST", &apply_a, &cookie, &csrf, payload.clone()).await;
        assert_eq!(response.status(), status, "{payload}");
    }
    let bindings: i64 =
        sqlx::query_scalar("SELECT count(*)::bigint FROM llm_model_bindings WHERE team_id=$1")
            .bind(team_a)
            .fetch_one(&pool)
            .await?;
    assert_eq!(bindings, 0, "rejected applies must not leave side effects");

    // Team A: OpenRouter primary, ZenMux backup for overseas models; domestic
    // models fail over to ZenMux (the only overseas group with deepseek-v3.2).
    let response = call(&app, "POST", &apply_a, &cookie, &csrf, json!({})).await;
    assert_eq!(response.status(), StatusCode::OK);
    let applied = body(response).await;
    assert_eq!(applied["overseas_route_id"], json!(route_or));
    assert_eq!(applied["overseas_backup_route_id"], json!(route_zm));
    assert_eq!(applied["domestic_route_id"], json!(route_sf));
    assert_eq!(applied["failover_mode"], "failover_to_backup");
    assert_eq!(applied["overseas_bound_count"], json!(3));
    assert_eq!(applied["domestic_bound_count"], json!(2));
    assert_eq!(applied["backup_bound_count"], json!(1));
    assert_eq!(applied["overseas_backup_bound_count"], json!(2));
    assert_eq!(applied["cleaned_backup_bindings"], json!(0));
    assert_eq!(
        applied["overseas_model_ids"],
        json!(["claude-sonnet-4.5", "gpt-5", "meta-llama/llama-4"])
    );
    assert_eq!(
        applied["domestic_model_ids"],
        json!(["deepseek-v3.2", "qwen3-235b"])
    );
    assert_eq!(
        team_bindings(&db, team_a).await?,
        vec![
            ("openrouter".into(), "claude-sonnet-4.5".into(), 1),
            ("openrouter".into(), "gpt-5".into(), 1),
            ("openrouter".into(), "meta-llama/llama-4".into(), 1),
            ("overseas_premium".into(), "claude-sonnet-4.5".into(), 2),
            ("overseas_premium".into(), "deepseek-v3.2".into(), 2),
            ("overseas_premium".into(), "gpt-5".into(), 2),
            ("siliconflow".into(), "deepseek-v3.2".into(), 1),
            ("siliconflow".into(), "qwen3-235b".into(), 1),
        ]
    );
    let claude_routes = db.llm_routes(team_a, "claude-sonnet-4.5").await?;
    assert_eq!(claude_routes.len(), 2);
    assert_eq!(
        claude_routes[0].upstream.base_url,
        "https://openrouter.ai/api"
    );
    assert_eq!(
        claude_routes[1].upstream.base_url,
        "https://zenmux.ai/api/anthropic"
    );
    let deepseek_routes = db.llm_routes(team_a, "deepseek-v3.2").await?;
    assert_eq!(deepseek_routes.len(), 2);
    assert_eq!(
        deepseek_routes[0].upstream.base_url,
        "https://api.siliconflow.cn"
    );
    assert_eq!(
        deepseek_routes[1].upstream.base_url,
        "https://zenmux.ai/api/anthropic"
    );
    let llama_routes = db.llm_routes(team_a, "meta-llama/llama-4").await?;
    assert_eq!(llama_routes.len(), 1);
    assert_eq!(
        llama_routes[0].upstream.base_url,
        "https://openrouter.ai/api"
    );
    let grants: Vec<(Uuid, bool)> = sqlx::query_as(
        "SELECT route_id, enabled FROM llm_team_route_grants WHERE team_id=$1 ORDER BY route_id",
    )
    .bind(team_a)
    .fetch_all(&pool)
    .await?;
    assert_eq!(grants.len(), 3);
    assert!(grants.iter().all(|(_, enabled)| *enabled));

    // Switch the template to ZenMux primary + OpenRouter backup.
    let response = call(
        &app,
        "PUT",
        template_path,
        &cookie,
        &csrf,
        json!({
            "overseas_route_id": route_zm,
            "overseas_backup_route_id": route_or,
            "domestic_route_id": route_sf,
            "failover_mode": "failover_to_backup",
            "overseas_model_ids": ["claude-sonnet-4.5", "gpt-5"],
            "domestic_model_ids": ["deepseek-v3.2", "qwen3-235b"],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        body(response).await["overseas_backup_route_id"],
        json!(route_or)
    );

    // Fresh team B inherits ZenMux primary + OpenRouter backup.
    let response = call(&app, "POST", &apply_b, &cookie, &csrf, json!({})).await;
    assert_eq!(response.status(), StatusCode::OK);
    let applied = body(response).await;
    assert_eq!(applied["overseas_route_id"], json!(route_zm));
    assert_eq!(applied["overseas_backup_route_id"], json!(route_or));
    assert_eq!(applied["overseas_bound_count"], json!(2));
    assert_eq!(applied["domestic_bound_count"], json!(2));
    assert_eq!(applied["backup_bound_count"], json!(1));
    assert_eq!(applied["overseas_backup_bound_count"], json!(2));
    assert_eq!(applied["cleaned_backup_bindings"], json!(0));
    assert_eq!(
        team_bindings(&db, team_b).await?,
        vec![
            ("openrouter".into(), "claude-sonnet-4.5".into(), 2),
            ("openrouter".into(), "gpt-5".into(), 2),
            ("overseas_premium".into(), "claude-sonnet-4.5".into(), 1),
            ("overseas_premium".into(), "deepseek-v3.2".into(), 2),
            ("overseas_premium".into(), "gpt-5".into(), 1),
            ("siliconflow".into(), "deepseek-v3.2".into(), 1),
            ("siliconflow".into(), "qwen3-235b".into(), 1),
        ]
    );
    let claude_routes = db.llm_routes(team_b, "claude-sonnet-4.5").await?;
    assert_eq!(claude_routes.len(), 2);
    assert_eq!(
        claude_routes[0].upstream.base_url,
        "https://zenmux.ai/api/anthropic"
    );
    assert_eq!(
        claude_routes[1].upstream.base_url,
        "https://openrouter.ai/api"
    );
    let deepseek_routes = db.llm_routes(team_b, "deepseek-v3.2").await?;
    assert_eq!(deepseek_routes.len(), 2);
    assert_eq!(
        deepseek_routes[0].upstream.base_url,
        "https://api.siliconflow.cn"
    );
    assert_eq!(
        deepseek_routes[1].upstream.base_url,
        "https://zenmux.ai/api/anthropic"
    );

    // Re-applying team A after the primary/backup swap rebinds ranks and
    // removes the stale OpenRouter-only primary binding.
    let response = call(&app, "POST", &apply_a, &cookie, &csrf, json!({})).await;
    assert_eq!(response.status(), StatusCode::OK);
    let applied = body(response).await;
    assert_eq!(applied["overseas_bound_count"], json!(2));
    assert_eq!(applied["domestic_bound_count"], json!(2));
    assert_eq!(applied["backup_bound_count"], json!(1));
    assert_eq!(applied["overseas_backup_bound_count"], json!(2));
    assert_eq!(applied["cleaned_backup_bindings"], json!(1));
    assert_eq!(
        team_bindings(&db, team_a).await?,
        team_bindings(&db, team_b).await?
    );
    let claude_routes = db.llm_routes(team_a, "claude-sonnet-4.5").await?;
    assert_eq!(
        claude_routes[0].upstream.base_url,
        "https://zenmux.ai/api/anthropic"
    );
    assert_eq!(
        claude_routes[1].upstream.base_url,
        "https://openrouter.ai/api"
    );
    assert!(db
        .llm_routes(team_a, "meta-llama/llama-4")
        .await?
        .is_empty());

    // Strict single clears every overseas backup, including the backup route.
    let response = call(
        &app,
        "POST",
        &apply_a,
        &cookie,
        &csrf,
        json!({"failover_mode": "strict_single"}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let applied = body(response).await;
    assert_eq!(applied["failover_mode"], "strict_single");
    assert_eq!(applied["overseas_bound_count"], json!(2));
    assert_eq!(applied["domestic_bound_count"], json!(2));
    assert_eq!(applied["backup_bound_count"], json!(0));
    assert_eq!(applied["overseas_backup_bound_count"], json!(0));
    assert_eq!(applied["cleaned_backup_bindings"], json!(3));
    assert_eq!(
        team_bindings(&db, team_a).await?,
        vec![
            ("overseas_premium".into(), "claude-sonnet-4.5".into(), 1),
            ("overseas_premium".into(), "gpt-5".into(), 1),
            ("siliconflow".into(), "deepseek-v3.2".into(), 1),
            ("siliconflow".into(), "qwen3-235b".into(), 1),
        ]
    );
    let claude_routes = db.llm_routes(team_a, "claude-sonnet-4.5").await?;
    assert_eq!(claude_routes.len(), 1);
    assert_eq!(
        claude_routes[0].upstream.base_url,
        "https://zenmux.ai/api/anthropic"
    );
    let deepseek_routes = db.llm_routes(team_a, "deepseek-v3.2").await?;
    assert_eq!(deepseek_routes.len(), 1);
    assert_eq!(
        deepseek_routes[0].upstream.base_url,
        "https://api.siliconflow.cn"
    );
    assert_eq!(audit_count(&db, "apply_hybrid_routing").await?, 4);

    drop_schema(&root, &schema).await;
    Ok(())
}

// ------------------------------------------- test 2: SiliconFlow catalog picker

#[derive(Clone)]
struct SfMock {
    status: Arc<AtomicU16>,
    body: Arc<Mutex<String>>,
    seen_auth: Arc<Mutex<Vec<String>>>,
    hits: Arc<AtomicUsize>,
}

async fn sf_mock() -> (String, SfMock) {
    let state = SfMock {
        status: Arc::new(AtomicU16::new(200)),
        body: Arc::new(Mutex::new(String::new())),
        seen_auth: Arc::new(Mutex::new(Vec::new())),
        hits: Arc::new(AtomicUsize::new(0)),
    };
    let app = Router::new()
        .route("/v1/models", get(sf_handle))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/v1/models"), state)
}

async fn sf_handle(State(state): State<SfMock>, headers: HeaderMap) -> Response {
    state.hits.fetch_add(1, Ordering::SeqCst);
    state.seen_auth.lock().unwrap().push(
        headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string(),
    );
    let status = StatusCode::from_u16(state.status.load(Ordering::SeqCst)).unwrap();
    if status != StatusCode::OK {
        return (status, "mock failure").into_response();
    }
    let text = state.body.lock().unwrap().clone();
    (StatusCode::OK, [("content-type", "application/json")], text).into_response()
}

struct EnvGuard;
impl Drop for EnvGuard {
    fn drop(&mut self) {
        std::env::remove_var("HUB_SILICONFLOW_CATALOG_URL");
    }
}

#[tokio::test]
async fn console_siliconflow_catalog_fallback_and_live() -> anyhow::Result<()> {
    let Ok(url) = std::env::var("HUB_TEST_DATABASE_URL") else {
        return Ok(());
    };
    let (root, db, schema) = schema_db(&url).await?;
    let pool = db.pool().clone();
    console::create(&pool, "root", None, PW).await?;
    let team = db
        .create_team("sfview", "SF Viewer", 0, 0, Utc::now())
        .await?
        .expect("team")
        .id;
    console::create(&pool, "viewer", Some(team), PW).await?;

    let (mock_url, mock) = sf_mock().await;
    std::env::set_var("HUB_SILICONFLOW_CATALOG_URL", &mock_url);
    let _env_guard = EnvGuard;

    let clock = Arc::new(ManualClock::new(epoch()));
    let gateway = Arc::new(LlmGateway::new(
        db.clone(),
        clock,
        MasterKey::from_bytes(MASTER, None),
        LlmSettings::default(),
    )?);
    let app = console::router_with_pepper(
        pool.clone(),
        MasterKey::from_bytes(MASTER, None),
        Some(gateway),
        None,
    )?;
    let (cookie, csrf) = login(&app, "root").await;
    let (viewer_cookie, viewer_csrf) = login(&app, "viewer").await;
    let path = "/api/admin/catalog/siliconflow";

    // Viewer is rejected before any upstream call.
    let response = call(&app, "GET", path, &viewer_cookie, &viewer_csrf, Value::Null).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(mock.hits.load(Ordering::SeqCst), 0);

    // Without a configured credential the built-in fallback is returned.
    let response = call(&app, "GET", path, &cookie, &csrf, Value::Null).await;
    assert_eq!(response.status(), StatusCode::OK);
    let catalog = body(response).await;
    assert_eq!(catalog["source"], "fallback");
    assert_eq!(catalog["currency"], "CNY");
    assert_eq!(catalog["default_currency"], "CNY");
    assert_eq!(catalog["group_key"], "siliconflow");
    let error = catalog["error"].as_str().expect("fallback error");
    assert!(!error.is_empty());
    let models = catalog["models"].as_array().unwrap();
    assert_eq!(models.len(), 11);
    assert!(models.iter().all(|m| m["currency"] == "CNY"
        && !m["public_model_id"].as_str().unwrap().contains('/')
        && m["pricing_known"] == json!(true)
        && m["cost_cny_per_1m"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_i64().unwrap() > 0)
        && m["context_window"].as_i64().unwrap() > 0
        && m["max_output_tokens"].as_i64().unwrap() > 0));
    let families: Vec<&str> = catalog["families"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["family"].as_str().unwrap())
        .collect();
    assert_eq!(families, vec!["deepseek", "qwen", "glm", "kimi", "minimax"]);
    let ds = models
        .iter()
        .find(|m| m["public_model_id"] == "pro-deepseek-v3.2")
        .expect("pro deepseek fallback");
    assert_eq!(ds["upstream_model_id"], "Pro/deepseek-ai/DeepSeek-V3.2");
    assert_eq!(ds["display_name"], "DeepSeek V3.2");
    assert_eq!(ds["family"], "deepseek");
    assert_eq!(ds["is_pro"], json!(true));
    assert_eq!(ds["supports_thinking"], json!(true));
    assert_eq!(ds["context_window"], 163840);
    assert_eq!(ds["max_output_tokens"], 8192);
    assert_eq!(
        ds["cost_cny_per_1m"],
        json!([4_000_000, 400_000, 0, 6_000_000])
    );
    let std_ds = models
        .iter()
        .find(|m| m["public_model_id"] == "deepseek-v3.2")
        .expect("standard deepseek fallback");
    assert_eq!(std_ds["upstream_model_id"], "deepseek-ai/DeepSeek-V3.2");
    assert_eq!(std_ds["is_pro"], json!(false));
    assert_eq!(mock.hits.load(Ordering::SeqCst), 0);

    // Configure a SiliconFlow credential; live catalog splits clean public ids
    // from the real upstream provider ids.
    let endpoint = Uuid::new_v4();
    let credential = Uuid::new_v4();
    let key = MasterKey::from_bytes(MASTER, None);
    let sealed = key.seal_route(
        credential,
        endpoint,
        "https://api.siliconflow.cn",
        "sk-test-sf-secret",
    )?;
    sqlx::query(
        "INSERT INTO llm_endpoints(id,vendor,base_url,region,compliance,enabled)
         VALUES($1,'siliconflow','https://api.siliconflow.cn','cn','approved',true)",
    )
    .bind(endpoint)
    .execute(db.pool())
    .await?;
    sqlx::query(
        "INSERT INTO llm_credentials(id,endpoint_id,key_version,key_nonce,encrypted_api_key,enabled)
         VALUES($1,$2,$3,$4,$5,true)",
    )
    .bind(credential)
    .bind(endpoint)
    .bind(sealed.key_version)
    .bind(sealed.nonce.as_slice())
    .bind(sealed.ciphertext)
    .execute(db.pool())
    .await?;
    sqlx::query(
        "INSERT INTO llm_routes(id,endpoint_id,credential_id,group_key,enabled)
         VALUES($1,$2,$3,'siliconflow',true)",
    )
    .bind(Uuid::new_v4())
    .bind(endpoint)
    .bind(credential)
    .execute(db.pool())
    .await?;

    *mock.body.lock().unwrap() = json!({
        "data": [
            {
                "id": "Pro/deepseek-ai/DeepSeek-V3.2",
                "display_name": "DeepSeek V3.2",
                "supports_thinking": true,
                "context_length": 128000,
                "max_tokens": 8192
            },
            {
                "id": "deepseek-ai/DeepSeek-V3.2",
                "display_name": "DeepSeek V3.2"
            },
            {
                "id": "deepseek-ai/DeepSeek-OCR"
            },
            {
                "id": "Qwen/Qwen3-235B-A22B-Instruct-2507",
                "capabilities": {"reasoning": true}
            },
            {"id": "zai-org/GLM-4.6", "reasoning": true},
            {"id": "moonshotai/Kimi-K2-Instruct"},
            {"id": "acme/Future-Mystery-9B"},
            {"id": "Pro/deepseek-ai/DeepSeek-V3.2"}
        ]
    })
    .to_string();
    let response = call(&app, "GET", path, &cookie, &csrf, Value::Null).await;
    assert_eq!(response.status(), StatusCode::OK);
    let catalog = body(response).await;
    assert_eq!(catalog["source"], "live");
    assert!(catalog["error"].is_null());
    assert_eq!(catalog["group_key"], "siliconflow");
    let models = catalog["models"].as_array().unwrap();
    assert_eq!(
        models.len(),
        6,
        "duplicate upstream id and OCR model are skipped"
    );
    assert!(models
        .iter()
        .all(|m| m["upstream_model_id"] != "deepseek-ai/DeepSeek-OCR"));
    let families: Vec<&str> = catalog["families"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["family"].as_str().unwrap())
        .collect();
    assert_eq!(families, vec!["deepseek", "qwen", "glm", "kimi", "other"]);
    let ds = models
        .iter()
        .find(|m| m["upstream_model_id"] == "Pro/deepseek-ai/DeepSeek-V3.2")
        .expect("deepseek live");
    assert_eq!(ds["public_model_id"], "pro-deepseek-v3.2");
    assert_eq!(ds["is_pro"], json!(true));
    assert_eq!(ds["family"], "deepseek");
    assert_eq!(ds["currency"], "CNY");
    assert_eq!(ds["supports_thinking"], json!(true));
    assert_eq!(ds["context_window"], 128000);
    assert_eq!(ds["max_output_tokens"], 8192);
    assert_eq!(ds["pricing_known"], json!(true));
    assert_eq!(
        ds["cost_cny_per_1m"],
        json!([4_000_000, 400_000, 0, 6_000_000])
    );
    let std_ds = models
        .iter()
        .find(|m| m["upstream_model_id"] == "deepseek-ai/DeepSeek-V3.2")
        .expect("standard deepseek live");
    assert_eq!(std_ds["public_model_id"], "deepseek-v3.2");
    assert_eq!(std_ds["is_pro"], json!(false));
    assert_eq!(std_ds["context_window"], 163840);
    assert_eq!(
        std_ds["cost_cny_per_1m"],
        json!([4_000_000, 400_000, 0, 6_000_000])
    );
    let qwen = models
        .iter()
        .find(|m| m["family"] == "qwen")
        .expect("qwen live");
    assert_eq!(qwen["public_model_id"], "qwen3-235b-a22b-instruct-2507");
    assert_eq!(
        qwen["upstream_model_id"],
        "Qwen/Qwen3-235B-A22B-Instruct-2507"
    );
    assert_eq!(qwen["supports_thinking"], json!(true));
    assert_eq!(qwen["context_window"], 262144);
    assert_eq!(qwen["pricing_known"], json!(true));
    assert_eq!(
        qwen["cost_cny_per_1m"],
        json!([2_500_000, 0, 0, 10_000_000])
    );
    let kimi = models
        .iter()
        .find(|m| m["family"] == "kimi")
        .expect("kimi live");
    assert_eq!(kimi["public_model_id"], "kimi-k2-instruct");
    assert_eq!(kimi["supports_thinking"], json!(false));
    assert_eq!(kimi["pricing_known"], json!(true));
    assert_eq!(kimi["context_window"], 131072);
    // Models outside the official metadata table report unknown pricing and
    // never fabricate a zero price or zero context.
    let unknown = models
        .iter()
        .find(|m| m["upstream_model_id"] == "acme/Future-Mystery-9B")
        .expect("unknown live");
    assert_eq!(unknown["pricing_known"], json!(false));
    assert_eq!(unknown["cost_cny_per_1m"], json!([0, 0, 0, 0]));
    assert_eq!(unknown["context_window"], 0);
    assert_eq!(unknown["max_output_tokens"], 0);
    assert_eq!(mock.hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        mock.seen_auth.lock().unwrap().as_slice(),
        &["Bearer sk-test-sf-secret".to_string()]
    );

    // Upstream failure degrades to the fallback catalog with a clear error.
    mock.status.store(500, Ordering::SeqCst);
    let response = call(&app, "GET", path, &cookie, &csrf, Value::Null).await;
    assert_eq!(response.status(), StatusCode::OK);
    let catalog = body(response).await;
    assert_eq!(catalog["source"], "fallback");
    let error = catalog["error"].as_str().expect("error on failure");
    assert!(error.contains("500"), "{error}");
    assert_eq!(catalog["models"].as_array().unwrap().len(), 11);
    assert_eq!(mock.hits.load(Ordering::SeqCst), 2);

    // Authentication failures explain the likely causes without echoing the key.
    mock.status.store(401, Ordering::SeqCst);
    let response = call(&app, "GET", path, &cookie, &csrf, Value::Null).await;
    assert_eq!(response.status(), StatusCode::OK);
    let catalog = body(response).await;
    assert_eq!(catalog["source"], "fallback");
    let error = catalog["error"].as_str().expect("error on 401");
    assert!(error.contains("HTTP 401"), "{error}");
    assert!(error.contains("请检查 API Key"), "{error}");
    assert!(!error.contains("sk-test-sf-secret"), "{error}");
    assert_eq!(catalog["models"].as_array().unwrap().len(), 11);
    assert_eq!(mock.hits.load(Ordering::SeqCst), 3);

    // Explicit `?route_id=` selects that route's credential (supports multi-route
    // switching in the console), and an unknown route_id degrades cleanly.
    let cred2 = Uuid::new_v4();
    let route2 = Uuid::new_v4();
    let sealed2 = key.seal_route(
        cred2,
        endpoint,
        "https://api.siliconflow.cn",
        "sk-test-sf-route2-secret",
    )?;
    sqlx::query(
        "INSERT INTO llm_credentials(id,endpoint_id,key_version,key_nonce,encrypted_api_key,enabled)
         VALUES($1,$2,$3,$4,$5,true)",
    )
    .bind(cred2)
    .bind(endpoint)
    .bind(sealed2.key_version)
    .bind(sealed2.nonce.as_slice())
    .bind(sealed2.ciphertext)
    .execute(db.pool())
    .await?;
    sqlx::query(
        "INSERT INTO llm_routes(id,endpoint_id,credential_id,group_key,enabled)
         VALUES($1,$2,$3,'siliconflow',true)",
    )
    .bind(route2)
    .bind(endpoint)
    .bind(cred2)
    .execute(db.pool())
    .await?;
    mock.status.store(200, Ordering::SeqCst);
    let route2_path = format!("{path}?route_id={route2}");
    let response = call(&app, "GET", &route2_path, &cookie, &csrf, Value::Null).await;
    assert_eq!(response.status(), StatusCode::OK);
    let catalog = body(response).await;
    assert_eq!(catalog["source"], "live");
    assert!(catalog["endpoint_hint"]
        .as_str()
        .is_some_and(|s| s.starts_with("http://")));
    assert_eq!(
        mock.seen_auth.lock().unwrap().last().map(String::as_str),
        Some("Bearer sk-test-sf-route2-secret")
    );

    // Negative test (P1-1): a route belonging to a non-SiliconFlow vendor
    // (even under domestic_default) MUST be rejected with 400 and never hit
    // any upstream endpoint with its credential.
    let non_sf_ep = Uuid::new_v4();
    let non_sf_cred = Uuid::new_v4();
    let non_sf_route = Uuid::new_v4();
    let non_sf_sealed = key.seal_route(
        non_sf_cred,
        non_sf_ep,
        "https://api.anthropic.com",
        "sk-ant-must-not-be-probed",
    )?;
    sqlx::query(
        "INSERT INTO llm_endpoints(id,vendor,base_url,region,compliance,enabled)
         VALUES($1,'anthropic','https://api.anthropic.com','global','approved',true)",
    )
    .bind(non_sf_ep)
    .execute(db.pool())
    .await?;
    sqlx::query(
        "INSERT INTO llm_credentials(id,endpoint_id,key_version,key_nonce,encrypted_api_key,enabled)
         VALUES($1,$2,$3,$4,$5,true)",
    )
    .bind(non_sf_cred)
    .bind(non_sf_ep)
    .bind(non_sf_sealed.key_version)
    .bind(non_sf_sealed.nonce.as_slice())
    .bind(non_sf_sealed.ciphertext)
    .execute(db.pool())
    .await?;
    sqlx::query(
        "INSERT INTO llm_routes(id,endpoint_id,credential_id,group_key,enabled)
         VALUES($1,$2,$3,'domestic_default',true)",
    )
    .bind(non_sf_route)
    .bind(non_sf_ep)
    .bind(non_sf_cred)
    .execute(db.pool())
    .await?;
    let hits_before_reject = mock.hits.load(Ordering::SeqCst);
    let non_sf_path = format!("{path}?route_id={non_sf_route}");
    let response = call(&app, "GET", &non_sf_path, &cookie, &csrf, Value::Null).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(mock.hits.load(Ordering::SeqCst), hits_before_reject);
    assert!(mock
        .seen_auth
        .lock()
        .unwrap()
        .iter()
        .all(|h| !h.contains("sk-ant-must-not-be-probed")));

    let missing_route_path = format!("{path}?route_id={}", Uuid::new_v4());
    let response = call(
        &app,
        "GET",
        &missing_route_path,
        &cookie,
        &csrf,
        Value::Null,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(mock.hits.load(Ordering::SeqCst), hits_before_reject);

    drop_schema(&root, &schema).await;
    Ok(())
}

// ----------------------------------------------------- mock model upstreams

#[derive(Clone)]
enum MockResponse {
    Json(String),
    SseBroken,
    Reject(StatusCode),
}

#[derive(Clone)]
struct MockState {
    response: Arc<Mutex<MockResponse>>,
    bodies: Arc<Mutex<Vec<Value>>>,
    auth: Arc<Mutex<Vec<String>>>,
    hits: Arc<AtomicUsize>,
}

struct MockUpstream {
    base_url: String,
    state: MockState,
}

impl MockUpstream {
    async fn start(response: MockResponse) -> Self {
        let state = MockState {
            response: Arc::new(Mutex::new(response)),
            bodies: Arc::new(Mutex::new(Vec::new())),
            auth: Arc::new(Mutex::new(Vec::new())),
            hits: Arc::new(AtomicUsize::new(0)),
        };
        let app = Router::new()
            .route("/v1/messages", post(mock_handle))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        MockUpstream {
            base_url: format!("http://{addr}"),
            state,
        }
    }

    fn set(&self, response: MockResponse) {
        *self.state.response.lock().unwrap() = response;
    }

    fn hits(&self) -> usize {
        self.state.hits.load(Ordering::SeqCst)
    }

    fn last_body(&self) -> Value {
        self.state
            .bodies
            .lock()
            .unwrap()
            .last()
            .cloned()
            .expect("upstream received a request body")
    }

    fn seen_auth(&self) -> Vec<String> {
        self.state.auth.lock().unwrap().clone()
    }
}

async fn mock_handle(State(state): State<MockState>, headers: HeaderMap, body: Bytes) -> Response {
    state.hits.fetch_add(1, Ordering::SeqCst);
    state.auth.lock().unwrap().push(
        headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string(),
    );
    if let Ok(parsed) = serde_json::from_slice::<Value>(&body) {
        state.bodies.lock().unwrap().push(parsed);
    }
    let response = state.response.lock().unwrap().clone();
    match response {
        MockResponse::Json(text) => {
            (StatusCode::OK, [("content-type", "application/json")], text).into_response()
        }
        MockResponse::SseBroken => {
            let chunks = stream::unfold(0u8, |step| async move {
                match step {
                    0 => Some((
                        Ok::<Bytes, io::Error>(Bytes::from_static(START_FRAME.as_bytes())),
                        1u8,
                    )),
                    1 => {
                        // Give the server time to flush the first frame so the
                        // gateway has already started streaming to the client.
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        Some((
                            Err(io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                "stream reset",
                            )),
                            2u8,
                        ))
                    }
                    _ => None,
                }
            });
            (
                StatusCode::OK,
                [("content-type", "text/event-stream")],
                Body::from_stream(chunks),
            )
                .into_response()
        }
        MockResponse::Reject(status) => (status, "private provider detail").into_response(),
    }
}

// ------------------------------------------------------------ gateway harness

struct GatewayEnv {
    h: Harness,
    team: Uuid,
    user: Uuid,
    access: String,
    signing: SigningKey,
    slug: &'static str,
}

async fn gateway_env(db: &Arc<PgStore>, slug: &'static str) -> anyhow::Result<GatewayEnv> {
    let clock = Arc::new(ManualClock::new(epoch()));
    let gateway = Arc::new(LlmGateway::new(
        db.clone(),
        clock.clone(),
        MasterKey::from_bytes(MASTER, None),
        LlmSettings::default(),
    )?);
    let h = Harness::with_llm(db.clone(), gateway);
    h.invite("doc@eent.cn").await;
    let grant = h.email_login("doc@eent.cn").await;
    let user = Uuid::parse_str(grant["user"]["id"].as_str().expect("user id")).expect("uuid");
    let now = epoch();
    let team = db
        .create_team(slug, "Test Org", 0, 0, now)
        .await?
        .expect("team is new")
        .id;
    let _ = db
        .add_team_member(team, user, TeamRole::Member, now)
        .await?;
    let signing = SigningKey::from_bytes(&[9u8; 32]);
    let device = db
        .create_device_with_pubkey(
            user,
            "Test Mac",
            Platform::Macos,
            None,
            Some(signing.verifying_key().as_bytes().as_slice()),
            now,
        )
        .await?;
    let access = format!("at_{}", "t".repeat(40));
    db.insert_session(
        user,
        device.id,
        NewTokens {
            session_id: Uuid::new_v4(),
            access_hash: token_digest(&access),
            access_expires_at: now + ChronoDuration::hours(1),
            refresh_hash: vec![1u8; 32],
            refresh_expires_at: now + ChronoDuration::days(1),
            created_at: now,
        },
    )
    .await?;
    Ok(GatewayEnv {
        h,
        team,
        user,
        access,
        signing,
        slug,
    })
}

impl GatewayEnv {
    fn messages_path(&self) -> String {
        format!("/v1/orgs/{}/llm/anthropic/v1/messages", self.slug)
    }

    fn signed(&self, raw: &str, nonce: &str) -> Request<Body> {
        let timestamp = epoch().timestamp();
        let digest = pop::body_sha256(raw.as_bytes());
        let path = self.messages_path();
        let canonical =
            pop::canonical_string("POST", &path, &timestamp.to_string(), nonce, &digest);
        let signature = URL_SAFE_NO_PAD.encode(self.signing.sign(canonical.as_bytes()).to_bytes());
        Request::builder()
            .method(Method::POST)
            .uri(path)
            .header("authorization", format!("Bearer {}", self.access))
            .header("content-type", "application/json")
            .header("x-hub-timestamp", timestamp.to_string())
            .header("x-hub-nonce", nonce)
            .header("x-hub-body-sha256", digest)
            .header("x-hub-device-sig", signature)
            .body(Body::from(raw.to_owned()))
            .unwrap()
    }

    async fn post(&self, payload: &Value, nonce: &str) -> Resp {
        let raw = payload.to_string();
        self.h.raw(self.signed(&raw, nonce), IP).await
    }
}

fn messages(model: &str, stream: bool) -> Value {
    json!({"model": model, "max_tokens": 512, "stream": stream, "messages": []})
}

async fn settle_wait() {
    tokio::time::sleep(Duration::from_millis(100)).await;
}

// --------------------------------------- test 3: effort policy + catalog leaks

#[tokio::test]
async fn gateway_enforces_effort_policy_and_catalog_leaks_nothing() -> anyhow::Result<()> {
    let Ok(url) = std::env::var("HUB_TEST_DATABASE_URL") else {
        return Ok(());
    };
    let (root, db, schema) = schema_db(&url).await?;
    allow_loopback_upstreams(&db).await?;
    seed_usd_fx(&db).await?;

    let sf_mock = MockUpstream::start(MockResponse::Json(OK_BODY.to_string())).await;
    let zm_mock = MockUpstream::start(MockResponse::Json(OK_BODY.to_string())).await;
    let route_sf = add_route(
        &db,
        &sf_mock.base_url,
        "siliconflow",
        "siliconflow",
        "sk-test-siliconflow",
    )
    .await?;
    let route_zm = add_route(
        &db,
        &zm_mock.base_url,
        "zenmux",
        "overseas_premium",
        "sk-test-zenmux",
    )
    .await?;
    let m_ds = Uuid::new_v4();
    let m_qwen = Uuid::new_v4();
    let m_claude = Uuid::new_v4();
    add_model(
        &db,
        m_ds,
        "deepseek-v3.2",
        "Pro/deepseek-ai/DeepSeek-V3.2",
        "DeepSeek V3.2",
        "siliconflow",
        "CNY",
        [1_000_000, 0, 0, 2_000_000],
        [1_000_000, 0, 0, 2_000_000],
    )
    .await?;
    add_model(
        &db,
        m_qwen,
        "qwen3-235b",
        "Qwen/Qwen3-235B-A22B-Instruct-2507",
        "Qwen3 235B A22B",
        "siliconflow",
        "CNY",
        [500_000, 0, 0, 1_500_000],
        [500_000, 0, 0, 1_500_000],
    )
    .await?;
    let usd = [3_000_000, 300_000, 3_750_000, 15_000_000];
    add_model(
        &db,
        m_claude,
        "claude-sonnet-4.5",
        "anthropic/claude-sonnet-4.5",
        "Claude Sonnet 4.5",
        "overseas_premium",
        "USD",
        usd,
        usd,
    )
    .await?;
    let or_mock = MockUpstream::start(MockResponse::Json(OK_BODY.to_string())).await;
    let route_or = add_route(
        &db,
        &or_mock.base_url,
        "openrouter",
        "openrouter",
        "sk-test-openrouter",
    )
    .await?;
    let m_gemini = Uuid::new_v4();
    add_model(
        &db,
        m_gemini,
        "gemini-3-pro",
        "google/gemini-3-pro-preview",
        "Gemini 3 Pro",
        "openrouter",
        "USD",
        usd,
        usd,
    )
    .await?;

    let env = gateway_env(&db, "effortorg").await?;
    sqlx::query(
        "INSERT INTO team_llm_policies
         (team_id,hide_reasoning_effort,allowed_reasoning_efforts,default_reasoning_effort,hybrid_failover_mode)
         VALUES($1,false,ARRAY['low','medium'],NULL,'strict_single')",
    )
    .bind(env.team)
    .execute(db.pool())
    .await?;
    grant(&db, env.team, route_sf).await?;
    grant(&db, env.team, route_zm).await?;
    grant(&db, env.team, route_or).await?;
    bind(
        &db,
        env.team,
        route_or,
        m_gemini,
        "openrouter",
        1,
        None,
        None,
        None,
    )
    .await?;
    bind(
        &db,
        env.team,
        route_sf,
        m_ds,
        "siliconflow",
        1,
        None,
        None,
        None,
    )
    .await?;
    bind(
        &db,
        env.team,
        route_sf,
        m_qwen,
        "siliconflow",
        1,
        None,
        Some(vec!["xhigh", "high"]),
        Some("xhigh"),
    )
    .await?;
    bind(
        &db,
        env.team,
        route_zm,
        m_claude,
        "overseas_premium",
        1,
        Some(true),
        None,
        Some("max"),
    )
    .await?;

    // Catalog exposes effort policy and family-derived vendors, never routes.
    let resp = env.h.get("/v1/me/llm-catalog", &env.access).await;
    assert_eq!(resp.status, StatusCode::OK, "{:?}", resp.body);
    let org = &resp.body["orgs"][0];
    let models = org["models"].as_array().unwrap();
    assert_eq!(models.len(), 4);
    let catalog_model = |id: &str| {
        models
            .iter()
            .find(|m| m["model_id"] == id)
            .unwrap_or_else(|| panic!("missing {id}"))
    };
    let ds = catalog_model("deepseek-v3.2");
    assert_eq!(ds["hide_reasoning_effort"], json!(false));
    assert_eq!(ds["supported_reasoning_efforts"], json!(["low", "medium"]));
    assert!(ds["default_reasoning_effort"].is_null());
    assert_eq!(ds["vendor"], "deepseek");
    assert_eq!(ds["protocol"], "anthropic");
    let qwen = catalog_model("qwen3-235b");
    assert_eq!(qwen["hide_reasoning_effort"], json!(false));
    assert_eq!(
        qwen["supported_reasoning_efforts"],
        json!(["high", "xhigh"])
    );
    assert_eq!(qwen["default_reasoning_effort"], "xhigh");
    assert_eq!(qwen["vendor"], "qwen");
    let claude = catalog_model("claude-sonnet-4.5");
    assert_eq!(claude["hide_reasoning_effort"], json!(true));
    assert_eq!(claude["supported_reasoning_efforts"], json!([]));
    assert_eq!(claude["default_reasoning_effort"], "max");
    assert_eq!(claude["vendor"], "anthropic");
    let gemini = catalog_model("gemini-3-pro");
    assert_eq!(gemini["vendor"], "google");
    assert_eq!(gemini["protocol"], "anthropic");
    for model in models {
        assert_ne!(model["vendor"], "zenmux");
        assert_ne!(model["vendor"], "openrouter");
        assert_ne!(model["vendor"], "siliconflow");
    }
    let serialized = resp.body.to_string();
    for forbidden in [
        "zenmux",
        "openrouter",
        "siliconflow",
        "upstream_model_id",
        "route_id",
        "Pro/deepseek-ai",
        "Qwen/Qwen3-235B",
        "anthropic/claude-sonnet",
        "google/gemini-3-pro",
        "127.0.0.1",
        "sk-test",
    ] {
        assert!(
            !serialized
                .to_lowercase()
                .contains(&forbidden.to_lowercase()),
            "catalog leaked {forbidden}: {serialized}"
        );
    }

    // Policy clamp #1: deepseek inherits allowed [low, medium]; max clamps down.
    let mut payload = messages("deepseek-v3.2", false);
    payload["output_config"] = json!({"effort": "max"});
    let resp = env.post(&payload, "nonce-0000000000000001").await;
    assert_eq!(resp.status, StatusCode::OK, "{:?}", resp.body);
    let sent = sf_mock.last_body();
    assert_eq!(sent["output_config"]["effort"], "medium");
    assert_eq!(sent["model"], "Pro/deepseek-ai/DeepSeek-V3.2");

    // Policy clamp #2: absent client effort stays absent when not hidden.
    let payload = messages("deepseek-v3.2", false);
    let resp = env.post(&payload, "nonce-0000000000000002").await;
    assert_eq!(resp.status, StatusCode::OK, "{:?}", resp.body);
    assert!(sf_mock.last_body().get("output_config").is_none());

    // Hidden model forces its own default even when the org policy differs.
    let mut payload = messages("claude-sonnet-4.5", false);
    payload["output_config"] = json!({"effort": "low", "format": "json"});
    let resp = env.post(&payload, "nonce-0000000000000003").await;
    assert_eq!(resp.status, StatusCode::OK, "{:?}", resp.body);
    let sent = zm_mock.last_body();
    assert_eq!(sent["output_config"]["effort"], "max");
    assert_eq!(sent["output_config"]["format"], "json");
    assert_eq!(sent["model"], "anthropic/claude-sonnet-4.5");

    // Per-model allowed list overrides the org policy and never escalates.
    for (nonce, requested, expected) in [
        ("nonce-0000000000000004", "max", "xhigh"),
        ("nonce-0000000000000005", "low", "high"),
        ("nonce-0000000000000006", "high", "high"),
    ] {
        let mut payload = messages("qwen3-235b", false);
        payload["output_config"] = json!({"effort": requested});
        let resp = env.post(&payload, nonce).await;
        assert_eq!(resp.status, StatusCode::OK, "{:?}", resp.body);
        assert_eq!(sf_mock.last_body()["output_config"]["effort"], expected);
    }

    // Org-wide hide with no default strips client effort; empty
    // output_config is removed while sibling fields are kept.
    sqlx::query(
        "UPDATE team_llm_policies
         SET hide_reasoning_effort=true, allowed_reasoning_efforts=NULL,
             default_reasoning_effort=NULL
         WHERE team_id=$1",
    )
    .bind(env.team)
    .execute(db.pool())
    .await?;
    let mut payload = messages("deepseek-v3.2", false);
    payload["output_config"] = json!({"effort": "high", "format": "json"});
    let resp = env.post(&payload, "nonce-0000000000000007").await;
    assert_eq!(resp.status, StatusCode::OK, "{:?}", resp.body);
    let sent = sf_mock.last_body();
    assert!(sent["output_config"].get("effort").is_none());
    assert_eq!(sent["output_config"]["format"], "json");

    let mut payload = messages("deepseek-v3.2", false);
    payload["output_config"] = json!({"effort": "high"});
    let resp = env.post(&payload, "nonce-0000000000000008").await;
    assert_eq!(resp.status, StatusCode::OK, "{:?}", resp.body);
    assert!(sf_mock.last_body().get("output_config").is_none());

    // Org-wide hide + default forces the configured default.
    sqlx::query("UPDATE team_llm_policies SET default_reasoning_effort='medium' WHERE team_id=$1")
        .bind(env.team)
        .execute(db.pool())
        .await?;
    let mut payload = messages("deepseek-v3.2", false);
    payload["output_config"] = json!({"effort": "max"});
    let resp = env.post(&payload, "nonce-0000000000000009").await;
    assert_eq!(resp.status, StatusCode::OK, "{:?}", resp.body);
    assert_eq!(sf_mock.last_body()["output_config"]["effort"], "medium");

    // Per-model override still wins over the org-wide hide + default.
    let mut payload = messages("claude-sonnet-4.5", false);
    payload["output_config"] = json!({"effort": "low"});
    let resp = env.post(&payload, "nonce-0000000000000010").await;
    assert_eq!(resp.status, StatusCode::OK, "{:?}", resp.body);
    assert_eq!(zm_mock.last_body()["output_config"]["effort"], "max");

    settle_wait().await;
    drop_schema(&root, &schema).await;
    Ok(())
}

// ------------------------------ test 4: strict single vs failover + billing

#[tokio::test]
async fn gateway_strict_single_never_fails_over() -> anyhow::Result<()> {
    let Ok(url) = std::env::var("HUB_TEST_DATABASE_URL") else {
        return Ok(());
    };
    let (root, db, schema) = schema_db(&url).await?;
    allow_loopback_upstreams(&db).await?;

    let sf_mock = MockUpstream::start(MockResponse::Reject(StatusCode::SERVICE_UNAVAILABLE)).await;
    let zm_mock = MockUpstream::start(MockResponse::Json(OK_BODY.to_string())).await;
    let route_sf = add_route(
        &db,
        &sf_mock.base_url,
        "siliconflow",
        "siliconflow",
        "sk-test-siliconflow",
    )
    .await?;
    let route_zm = add_route(
        &db,
        &zm_mock.base_url,
        "zenmux",
        "overseas_premium",
        "sk-test-zenmux",
    )
    .await?;
    let m_sf = Uuid::new_v4();
    let m_zm = Uuid::new_v4();
    add_model(
        &db,
        m_sf,
        "deepseek-v3.2",
        "Pro/deepseek-ai/DeepSeek-V3.2",
        "DeepSeek V3.2",
        "siliconflow",
        "CNY",
        [1_000_000, 0, 0, 2_000_000],
        [1_000_000, 0, 0, 2_000_000],
    )
    .await?;
    add_model(
        &db,
        m_zm,
        "deepseek-v3.2",
        "deepseek/deepseek-v3.2",
        "DeepSeek V3.2",
        "overseas_premium",
        "USD",
        [500_000, 0, 0, 1_500_000],
        [3_500_000, 0, 0, 10_500_000],
    )
    .await?;

    let env = gateway_env(&db, "strictorg").await?;
    sqlx::query(
        "INSERT INTO team_llm_policies(team_id,hybrid_failover_mode)
         VALUES($1,'strict_single')",
    )
    .bind(env.team)
    .execute(db.pool())
    .await?;
    grant(&db, env.team, route_sf).await?;
    grant(&db, env.team, route_zm).await?;
    bind(
        &db,
        env.team,
        route_sf,
        m_sf,
        "siliconflow",
        1,
        None,
        None,
        None,
    )
    .await?;
    bind(
        &db,
        env.team,
        route_zm,
        m_zm,
        "overseas_premium",
        2,
        None,
        None,
        None,
    )
    .await?;

    let resp = env
        .post(&messages("deepseek-v3.2", false), "nonce-0000000000000101")
        .await;
    assert_eq!(resp.status, StatusCode::BAD_GATEWAY, "{:?}", resp.body);
    assert_eq!(resp.code(), "upstream_unavailable");
    assert_eq!(sf_mock.hits(), 1);
    assert_eq!(zm_mock.hits(), 0, "strict_single must not try the backup");
    assert!(zm_mock.seen_auth().is_empty());
    assert!(sf_mock.last_body().is_object());
    settle_wait().await;
    let (events, cost): (i64, i64) = sqlx::query_as(
        "SELECT count(*)::bigint, COALESCE(sum(cost_micro_cny),0)::bigint
         FROM llm_usage_events WHERE team_id=$1",
    )
    .bind(env.team)
    .fetch_one(db.pool())
    .await?;
    assert_eq!(events, 1);
    assert_eq!(cost, 0);
    let kinds: Vec<(String, i64)> = sqlx::query_as(
        "SELECT settlement_kind, count(*)::bigint FROM llm_usage_events
         WHERE team_id=$1 GROUP BY settlement_kind ORDER BY settlement_kind",
    )
    .bind(env.team)
    .fetch_all(db.pool())
    .await?;
    assert_eq!(kinds, vec![("upstream_error".to_string(), 1)]);

    drop_schema(&root, &schema).await;
    Ok(())
}

#[tokio::test]
async fn gateway_failover_bills_backup_once_and_never_after_stream_starts() -> anyhow::Result<()> {
    let Ok(url) = std::env::var("HUB_TEST_DATABASE_URL") else {
        return Ok(());
    };
    let (root, db, schema) = schema_db(&url).await?;
    allow_loopback_upstreams(&db).await?;

    let sf_mock = MockUpstream::start(MockResponse::Reject(StatusCode::SERVICE_UNAVAILABLE)).await;
    let zm_mock = MockUpstream::start(MockResponse::Json(OK_BODY.to_string())).await;
    let route_sf = add_route(
        &db,
        &sf_mock.base_url,
        "siliconflow",
        "siliconflow",
        "sk-test-siliconflow",
    )
    .await?;
    let route_zm = add_route(
        &db,
        &zm_mock.base_url,
        "zenmux",
        "overseas_premium",
        "sk-test-zenmux",
    )
    .await?;
    let m_sf = Uuid::new_v4();
    let m_zm = Uuid::new_v4();
    add_model(
        &db,
        m_sf,
        "deepseek-v3.2",
        "Pro/deepseek-ai/DeepSeek-V3.2",
        "DeepSeek V3.2",
        "siliconflow",
        "CNY",
        [1_000_000, 0, 0, 2_000_000],
        [1_000_000, 0, 0, 2_000_000],
    )
    .await?;
    add_model(
        &db,
        m_zm,
        "deepseek-v3.2",
        "deepseek/deepseek-v3.2",
        "DeepSeek V3.2",
        "overseas_premium",
        "USD",
        [500_000, 0, 0, 1_500_000],
        [3_500_000, 0, 0, 10_500_000],
    )
    .await?;

    // Sealed monthly fx for the usage month (2027-01-01).
    seed_usd_fx(&db).await?;

    let env = gateway_env(&db, "failoverorg").await?;
    sqlx::query(
        "INSERT INTO team_llm_policies(team_id,hybrid_failover_mode)
         VALUES($1,'strict_single')",
    )
    .bind(env.team)
    .execute(db.pool())
    .await?;
    grant(&db, env.team, route_sf).await?;
    grant(&db, env.team, route_zm).await?;
    bind(
        &db,
        env.team,
        route_sf,
        m_sf,
        "siliconflow",
        1,
        None,
        None,
        None,
    )
    .await?;
    bind(
        &db,
        env.team,
        route_zm,
        m_zm,
        "overseas_premium",
        2,
        None,
        None,
        None,
    )
    .await?;

    // First in strict mode: 503 on primary must not touch the backup.
    let resp = env
        .post(&messages("deepseek-v3.2", false), "nonce-0000000000000201")
        .await;
    assert_eq!(resp.status, StatusCode::BAD_GATEWAY, "{:?}", resp.body);
    assert_eq!(resp.code(), "upstream_unavailable");
    assert_eq!((sf_mock.hits(), zm_mock.hits()), (1, 0));

    // Switch to failover: 503 before any bytes falls back to ZenMux once.
    sqlx::query(
        "UPDATE team_llm_policies SET hybrid_failover_mode='failover_to_backup' WHERE team_id=$1",
    )
    .bind(env.team)
    .execute(db.pool())
    .await?;
    let resp = env
        .post(&messages("deepseek-v3.2", false), "nonce-0000000000000202")
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{:?}", resp.body);
    assert_eq!(resp.body["content"][0]["text"], "ok");
    assert_eq!((sf_mock.hits(), zm_mock.hits()), (2, 1));
    assert_eq!(
        sf_mock.last_body()["model"],
        "Pro/deepseek-ai/DeepSeek-V3.2"
    );
    assert_eq!(zm_mock.last_body()["model"], "deepseek/deepseek-v3.2");
    assert_eq!(
        sf_mock.seen_auth(),
        vec![
            "Bearer sk-test-siliconflow".to_string(),
            "Bearer sk-test-siliconflow".to_string()
        ]
    );
    assert_eq!(
        zm_mock.seen_auth(),
        vec!["Bearer sk-test-zenmux".to_string()]
    );

    settle_wait().await;
    // Only the successful backup is billed, at the backup's actual USD rate.
    let exact: (i64, i64, i64, String, i64, i64) = sqlx::query_as(
        "SELECT count(*)::bigint, COALESCE(sum(cost_micro_cny),0)::bigint,
                COALESCE(sum(input_tokens),0)::bigint,
                COALESCE(max(cost_currency),'')::text,
                COALESCE(max(cost_original_micro),0)::bigint,
                COALESCE(max(procurement_micro_cny),0)::bigint
         FROM llm_usage_events
         WHERE team_id=$1 AND settlement_kind='exact'",
    )
    .bind(env.team)
    .fetch_one(db.pool())
    .await?;
    assert_eq!(exact, (1, 4550, 1000, "USD".into(), 650, 4631));
    let upstream_errors: (i64, i64) = sqlx::query_as(
        "SELECT count(*)::bigint, COALESCE(sum(cost_micro_cny),0)::bigint
         FROM llm_usage_events
         WHERE team_id=$1 AND settlement_kind='upstream_error'",
    )
    .bind(env.team)
    .fetch_one(db.pool())
    .await?;
    assert_eq!(upstream_errors, (2, 0));
    let total_cost: i64 = sqlx::query_scalar(
        "SELECT COALESCE(sum(cost_micro_cny),0)::bigint FROM llm_usage_events WHERE team_id=$1",
    )
    .bind(env.team)
    .fetch_one(db.pool())
    .await?;
    assert_eq!(total_cost, 4550);
    let intents: (i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT count(*)::bigint,
                count(*) FILTER (WHERE status='settled')::bigint,
                COALESCE(sum(billing_micro),0)::bigint,
                COALESCE(sum(cost_original_micro),0)::bigint,
                COALESCE(sum(cost_cny_micro),0)::bigint
         FROM llm_intents WHERE team_id=$1",
    )
    .bind(env.team)
    .fetch_one(db.pool())
    .await?;
    assert_eq!(intents, (3, 3, 4550, 650, 4631));
    let procurement: Option<(i64, i64, i64)> = sqlx::query_as(
        "SELECT original_micro, cny_micro, billing_micro FROM llm_procurement_daily
         WHERE team_id=$1 AND user_id=$2 AND model_id='deepseek-v3.2' AND currency='USD'",
    )
    .bind(env.team)
    .bind(env.user)
    .fetch_optional(db.pool())
    .await?;
    assert_eq!(procurement, Some((650, 4631, 4550)));
    let procurement_billing: i64 = sqlx::query_scalar(
        "SELECT COALESCE(sum(billing_micro),0)::bigint FROM llm_procurement_daily WHERE team_id=$1",
    )
    .bind(env.team)
    .fetch_one(db.pool())
    .await?;
    assert_eq!(procurement_billing, 4550, "billed once at backup rate");
    let daily_cost: i64 = sqlx::query_scalar(
        "SELECT COALESCE(sum(cost_micro_cny),0)::bigint FROM llm_usage_daily WHERE team_id=$1",
    )
    .bind(env.team)
    .fetch_one(db.pool())
    .await?;
    assert_eq!(daily_cost, 4550);

    // Non-recoverable 400 must not fail over either.
    sf_mock.set(MockResponse::Reject(StatusCode::BAD_REQUEST));
    zm_mock.set(MockResponse::Json(OK_BODY.to_string()));
    let resp = env
        .post(&messages("deepseek-v3.2", false), "nonce-0000000000000203")
        .await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{:?}", resp.body);
    assert_eq!(resp.code(), "invalid_request");
    assert_eq!((sf_mock.hits(), zm_mock.hits()), (3, 1));
    settle_wait().await;
    let exact_count: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM llm_usage_events
         WHERE team_id=$1 AND settlement_kind='exact'",
    )
    .bind(env.team)
    .fetch_one(db.pool())
    .await?;
    assert_eq!(exact_count, 1);
    let total_cost: i64 = sqlx::query_scalar(
        "SELECT COALESCE(sum(cost_micro_cny),0)::bigint FROM llm_usage_events WHERE team_id=$1",
    )
    .bind(env.team)
    .fetch_one(db.pool())
    .await?;
    assert_eq!(total_cost, 4550);

    // Once streaming has started, a mid-stream failure must not fail over.
    sf_mock.set(MockResponse::SseBroken);
    zm_mock.set(MockResponse::Json(OK_BODY.to_string()));
    let raw = messages("deepseek-v3.2", true).to_string();
    let request = env.signed(&raw, "nonce-0000000000000204");
    let response = env.h.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/event-stream")
    );
    let mut body = response.into_body();
    let mut text = String::new();
    loop {
        match body.frame().await {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    text.push_str(&String::from_utf8_lossy(&data));
                }
            }
            Some(Err(_)) => break,
            None => break,
        }
    }
    assert!(
        text.contains("message_start"),
        "first frame forwarded: {text}"
    );
    assert_eq!(
        zm_mock.hits(),
        1,
        "backup must never be called after SSE starts"
    );
    assert_eq!(sf_mock.hits(), 4);
    settle_wait().await;
    let aborted: Vec<(String, i64)> = sqlx::query_as(
        "SELECT COALESCE(cost_currency,''), cost_micro_cny FROM llm_usage_events
         WHERE team_id=$1 AND settlement_kind='aborted_estimated'",
    )
    .bind(env.team)
    .fetch_all(db.pool())
    .await?;
    assert_eq!(aborted.len(), 1, "primary attempt settled as aborted");
    assert_eq!(
        aborted[0].0, "CNY",
        "no backup currency charged after stream start"
    );
    let exact_count: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM llm_usage_events
         WHERE team_id=$1 AND settlement_kind='exact'",
    )
    .bind(env.team)
    .fetch_one(db.pool())
    .await?;
    assert_eq!(exact_count, 1);
    let usd_billing: i64 = sqlx::query_scalar(
        "SELECT COALESCE(sum(billing_micro),0)::bigint FROM llm_procurement_daily
         WHERE team_id=$1 AND currency='USD'",
    )
    .bind(env.team)
    .fetch_one(db.pool())
    .await?;
    assert_eq!(usd_billing, 4550, "backup charged exactly once");

    drop_schema(&root, &schema).await;
    Ok(())
}
