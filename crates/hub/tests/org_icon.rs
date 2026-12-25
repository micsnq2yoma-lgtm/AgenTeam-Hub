//! PostgreSQL integration coverage for the built-in `agenteam` organization
//! icon preset: migration 0019 replaces the legacy auto-named CHECK with a
//! named constraint that whitelists `agenteam`, the console persists the
//! preset, and `/v1/me` plus `/v1/me/llm-catalog` pass the icon metadata
//! through. Invalid presets remain rejected by the database constraint.

mod common;

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::response::Response;
use axum::Router;
use chrono::{DateTime, Utc};
use hub::clock::ManualClock;
use hub::console;
use hub::llm::{LlmGateway, LlmSettings, MasterKey};
use hub::store::{PgStore, Store};
use hub::teams::TeamRole;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

const PW: &str = "A-very-test-only-4747!";
const MASTER: [u8; 32] = [77u8; 32];

fn epoch() -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000, 0).expect("valid epoch")
}

async fn create_schema(url: &str) -> anyhow::Result<(PgStore, String)> {
    let root = PgStore::connect(url, 2).await?;
    let schema = format!("orgicon_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(root.pool())
        .await?;
    Ok((root, schema))
}

fn scoped_url(url: &str, schema: &str) -> String {
    let sep = if url.contains('?') { '&' } else { '?' };
    format!("{url}{sep}options=-c%20search_path%3D{schema}")
}

async fn drop_schema(root: &PgStore, schema: &str) {
    let _ = sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(root.pool())
        .await;
}

async fn call(
    app: &Router,
    method: &str,
    path: &str,
    cookie: &str,
    csrf: &str,
    value: Value,
) -> Response {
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

async fn body(response: Response) -> Value {
    serde_json::from_slice(&to_bytes(response.into_body(), 1 << 20).await.unwrap()).unwrap()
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
    let set_cookie = response.headers()["set-cookie"].to_str().unwrap();
    let cookie = set_cookie.split(';').next().unwrap().to_owned();
    let response = call(app, "GET", "/api/session", &cookie, "", Value::Null).await;
    assert_eq!(response.status(), StatusCode::OK);
    let csrf = body(response).await["csrf"].as_str().unwrap().to_owned();
    (cookie, csrf)
}

#[tokio::test]
async fn migration_replaces_legacy_icon_constraint() -> anyhow::Result<()> {
    let url = std::env::var("HUB_TEST_DATABASE_URL")?;
    let (root, schema) = create_schema(&url).await?;
    let db = PgStore::connect(&scoped_url(&url, &schema), 4).await?;
    let pool = db.pool();

    // Migrate through 0018 only, then verify the legacy auto-named icon CHECK
    // exists before 0019 replaces it.
    let mut before_0019 = sqlx::migrate!("./migrations");
    before_0019.migrations.to_mut().retain(|m| m.version <= 18);
    before_0019.run(pool).await?;
    let legacy = "SELECT count(*) FROM pg_constraint
                  WHERE conrelid = 'teams'::regclass AND contype = 'c'
                    AND pg_get_constraintdef(oid) ILIKE '%icon_preset%'";
    assert_eq!(
        sqlx::query_scalar::<_, i64>(legacy).fetch_one(pool).await?,
        1
    );
    assert!(
        !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM pg_constraint
                            WHERE conrelid = 'teams'::regclass
                              AND conname = 'teams_icon_mode_preset_check')"
        )
        .fetch_one(pool)
        .await?
    );

    db.migrate().await?;

    let names: Vec<String> = sqlx::query_scalar(
        "SELECT conname FROM pg_constraint
         WHERE conrelid = 'teams'::regclass AND contype = 'c'
           AND pg_get_constraintdef(oid) ILIKE '%icon_preset%'",
    )
    .fetch_all(pool)
    .await?;
    assert_eq!(names, vec!["teams_icon_mode_preset_check"]);
    let definition: String = sqlx::query_scalar(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint
         WHERE conrelid = 'teams'::regclass
           AND conname = 'teams_icon_mode_preset_check'",
    )
    .fetch_one(pool)
    .await?;
    for needle in [
        "'agenteam'",
        "'building'",
        "'hospital'",
        "'sparkles'",
        "'none'",
        "'preset'",
        "'uploaded'",
        "'image/png'",
        "'image/webp'",
    ] {
        assert!(
            definition.contains(needle),
            "constraint missing {needle}: {definition}"
        );
    }

    // The refreshed whitelist accepts `agenteam` and still rejects unknown
    // presets at the database boundary.
    sqlx::query(
        "INSERT INTO teams(id,slug,name,speech_daily_minutes,speech_monthly_minutes,
                           icon_mode,icon_preset)
         VALUES($1,'migration-ok','Migration OK',0,0,'preset','agenteam')",
    )
    .bind(Uuid::new_v4())
    .execute(pool)
    .await?;
    let bad = sqlx::query(
        "INSERT INTO teams(id,slug,name,speech_daily_minutes,speech_monthly_minutes,
                           icon_mode,icon_preset)
         VALUES($1,'migration-bad','Migration Bad',0,0,'preset','not-a-preset')",
    )
    .bind(Uuid::new_v4())
    .execute(pool)
    .await;
    assert!(bad.is_err(), "invalid preset must violate the CHECK");

    drop_schema(&root, &schema).await;
    Ok(())
}

#[tokio::test]
async fn agenteam_preset_round_trip_and_catalog_passthrough() -> anyhow::Result<()> {
    let url = std::env::var("HUB_TEST_DATABASE_URL")?;
    let (root, schema) = create_schema(&url).await?;
    let db = Arc::new(PgStore::connect(&scoped_url(&url, &schema), 8).await?);
    db.migrate().await?;
    let pool = db.pool();

    let now = epoch();
    let team = db
        .create_team("agenteam-org", "AgenTeam Org", 0, 0, now)
        .await?
        .expect("team is new")
        .id;

    // Seed a legacy team LLM upstream/model so `/v1/me/llm-catalog` has a row
    // to join against the team's icon metadata.
    let upstream = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO team_llm_upstreams
         (id,team_id,vendor,protocol,base_url,key_version,key_nonce,
          encrypted_api_key,key_hint,enabled)
         VALUES($1,$2,'siliconflow','anthropic','https://api.siliconflow.cn',
                1,$3,$4,'test',true)",
    )
    .bind(upstream)
    .bind(team)
    .bind([1u8; 12].as_slice())
    .bind([2u8; 16].as_slice())
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO team_llm_models
         (team_id,model_id,upstream_id,display_name,vendor,is_default,enabled)
         VALUES($1,'deepseek-v3.2',$2,'DeepSeek V3.2','siliconflow',true,true)",
    )
    .bind(team)
    .bind(upstream)
    .execute(pool)
    .await?;
    sqlx::query("INSERT INTO team_llm_policies(team_id) VALUES($1)")
        .bind(team)
        .execute(pool)
        .await?;

    console::create(pool, "root", None, PW).await?;
    let clock = Arc::new(ManualClock::new(now));
    let gateway = Arc::new(LlmGateway::new(
        db.clone(),
        clock,
        MasterKey::from_bytes(MASTER, None),
        LlmSettings::default(),
    )?);
    let console_app = console::router_with_pepper(
        pool.clone(),
        MasterKey::from_bytes([92; 32], None),
        Some(gateway.clone()),
        Some(vec![14; 32]),
    )?;
    let (cookie, csrf) = login(&console_app, "root").await;
    let icon_path = format!("/api/admin/icons/{team}");

    // Console write/read round trip for the built-in preset.
    let response = call(
        &console_app,
        "PUT",
        &icon_path,
        &cookie,
        &csrf,
        json!({"icon_mode": "preset", "icon_preset": "agenteam"}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let stored: (String, Option<String>, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT icon_mode,icon_preset,icon_sha256,icon_content_type
         FROM teams WHERE id=$1",
    )
    .bind(team)
    .fetch_one(pool)
    .await?;
    assert_eq!(
        stored,
        ("preset".into(), Some("agenteam".into()), None, None)
    );

    let response = call(
        &console_app,
        "GET",
        "/api/admin/teams",
        &cookie,
        &csrf,
        Value::Null,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let teams = body(response).await;
    let listed = teams
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == json!(team))
        .expect("team listed");
    assert_eq!(listed["icon_mode"], json!("preset"));
    assert_eq!(listed["icon_preset"], json!("agenteam"));

    // Invalid preset is rejected through the API and leaves the stored icon
    // untouched.
    let response = call(
        &console_app,
        "PUT",
        &icon_path,
        &cookie,
        &csrf,
        json!({"icon_mode": "preset", "icon_preset": "not-a-preset"}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let stored: (String, Option<String>) =
        sqlx::query_as("SELECT icon_mode,icon_preset FROM teams WHERE id=$1")
            .bind(team)
            .fetch_one(pool)
            .await?;
    assert_eq!(stored, ("preset".into(), Some("agenteam".into())));

    // Authenticated desktop APIs pass the icon metadata through.
    let h = common::Harness::with_llm(db.clone(), gateway);
    h.invite("owner@example.com").await;
    let grant = h.email_login("owner@example.com").await;
    let user = Uuid::parse_str(grant["user"]["id"].as_str().unwrap())?;
    db.add_team_member(team, user, TeamRole::Member, now)
        .await?;
    let access = grant["access_token"].as_str().unwrap();

    let me = h.get("/v1/me", access).await;
    assert_eq!(me.status, StatusCode::OK, "{:?}", me.body);
    let membership = me.body["teams"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == json!(team))
        .expect("team membership");
    assert_eq!(membership["icon_mode"], json!("preset"));
    assert_eq!(membership["icon_preset"], json!("agenteam"));

    let catalog = h.get("/v1/me/llm-catalog", access).await;
    assert_eq!(catalog.status, StatusCode::OK, "{:?}", catalog.body);
    let org = &catalog.body["orgs"][0];
    assert_eq!(org["team_id"], json!(team));
    assert_eq!(org["icon_mode"], json!("preset"));
    assert_eq!(org["icon_preset"], json!("agenteam"));
    assert_eq!(org["models"][0]["model_id"], json!("deepseek-v3.2"));

    // Other whitelisted presets keep working, and switching back to the
    // default returns to `agenteam`.
    for preset in ["hospital", "agenteam"] {
        let response = call(
            &console_app,
            "PUT",
            &icon_path,
            &cookie,
            &csrf,
            json!({"icon_mode": "preset", "icon_preset": preset}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let catalog = h.get("/v1/me/llm-catalog", access).await;
        assert_eq!(catalog.status, StatusCode::OK);
        assert_eq!(catalog.body["orgs"][0]["icon_preset"], json!(preset));
    }

    drop_schema(&root, &schema).await;
    Ok(())
}
