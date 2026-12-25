//! Integration tests for live USD→CNY FX: admin endpoints, registry sync,
//! admission rate priority, intent snapshot consistency and immutable monthly rates.
//! The online rate source is a local loopback mock (no external network).

use axum::{
    body::{to_bytes, Body},
    extract::{Path, State},
    http::{Request, StatusCode},
    response::IntoResponse,
    routing::get,
    Router,
};
use chrono::{Duration as ChronoDuration, NaiveDate};
use hub::{
    console, fx,
    llm::{vault::MasterKey as VaultKey, MasterKey},
    store::{gateway::Admission, llm::*, PgStore},
};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use tower::ServiceExt;
use uuid::Uuid;

const PW: &str = "A-very-test-only-4747!";
const PRIMARY_RATE: f64 = 7.123456;
const FALLBACK_RATE: f64 = 6.5;

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Ok(f64),
    BadRange,
    Fail,
}

#[derive(Clone)]
struct Mock {
    hits: Arc<AtomicUsize>,
    primary: Arc<Mutex<Mode>>,
    fallback: Arc<Mutex<Mode>>,
}

async fn start_mock() -> (String, Mock) {
    let state = Mock {
        hits: Arc::new(AtomicUsize::new(0)),
        primary: Arc::new(Mutex::new(Mode::Ok(PRIMARY_RATE))),
        fallback: Arc::new(Mutex::new(Mode::Ok(FALLBACK_RATE))),
    };
    let app = Router::new()
        .route(
            "/{which}",
            get(
                |State(s): State<Mock>, Path(which): Path<String>| async move {
                    s.hits.fetch_add(1, Ordering::SeqCst);
                    let mode = if which == "fallback" {
                        *s.fallback.lock().unwrap()
                    } else {
                        *s.primary.lock().unwrap()
                    };
                    match mode {
                        Mode::Ok(rate) => (
                            StatusCode::OK,
                            [("content-type", "application/json")],
                            json!({"result": "success", "rates": {"CNY": rate}}).to_string(),
                        )
                            .into_response(),
                        Mode::BadRange => (
                            StatusCode::OK,
                            [("content-type", "application/json")],
                            json!({"result": "success", "rates": {"CNY": 0.5}}).to_string(),
                        )
                            .into_response(),
                        Mode::Fail => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    }
                },
            ),
        )
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state)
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
    let cookie = r.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let r = call(app, "GET", "/api/session", &cookie, "", Value::Null).await;
    (cookie, body(r).await["csrf"].as_str().unwrap().into())
}

#[tokio::test]
async fn live_fx_endpoints_admission_and_settlement_contract() -> anyhow::Result<()> {
    let url = std::env::var("HUB_TEST_DATABASE_URL")?;
    let root = PgStore::connect(&url, 2).await?;
    let schema = format!("livefx_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(root.pool())
        .await?;
    let sep = if url.contains('?') { '&' } else { '?' };
    let db = PgStore::connect(&format!("{url}{sep}options=-c%20search_path%3D{schema}"), 8).await?;
    db.migrate().await?;
    let pool = db.pool().clone();

    let (mock_base, mock) = start_mock().await;
    std::env::set_var("HUB_FX_URL", format!("{mock_base}/primary"));
    std::env::set_var("HUB_FX_FALLBACK_URL", format!("{mock_base}/fallback"));
    std::env::remove_var("HUB_FX_DISABLED");
    std::env::remove_var("HUB_FX_OFFLINE");

    console::create(&pool, "root", None, PW).await?;
    let app = console::router_with_pepper(
        pool.clone(),
        MasterKey::from_bytes([55; 32], None),
        None,
        None,
    )?;
    let (cookie, csrf) = login(&app, "root").await;
    let today = fx::shanghai_today();

    // --- GET live with no stored rates yet -----------------------------------
    let r = call(
        &app,
        "GET",
        "/api/admin/fx/live",
        &cookie,
        &csrf,
        Value::Null,
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let v = body(r).await;
    assert_eq!(v["origin"], json!("none"));
    assert_eq!(v["currency"], json!("USD"));
    assert!(v["cny_micro_per_unit"].is_null());

    // --- POST refresh requires CSRF and persists today's row -----------------
    let no_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/fx/refresh")
                .header("content-type", "application/json")
                .header("cookie", &cookie)
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await?;
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    let r = call(
        &app,
        "POST",
        "/api/admin/fx/refresh",
        &cookie,
        &csrf,
        json!({}),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let v = body(r).await;
    assert_eq!(v["origin"], json!("daily"));
    assert_eq!(v["stale"], json!(false));
    assert_eq!(v["cny_micro_per_unit"], json!(7_123_456));
    assert_eq!(v["fx_date"], json!(today.to_string()));
    assert_eq!(v["source"], json!("127.0.0.1"));
    assert!(v["fetched_at"].as_str().is_some());
    let stored: i64 = sqlx::query_scalar(
        "SELECT cny_micro_per_unit FROM llm_daily_fx WHERE fx_date=$1 AND currency='USD'",
    )
    .bind(today)
    .fetch_one(&pool)
    .await?;
    assert_eq!(stored, 7_123_456);
    let audit_refresh: i64 =
        sqlx::query_scalar("SELECT count(*) FROM console_audit_log WHERE action='fx.refresh'")
            .fetch_one(&pool)
            .await?;
    assert_eq!(audit_refresh, 1);

    let r = call(
        &app,
        "GET",
        "/api/admin/fx/live",
        &cookie,
        &csrf,
        Value::Null,
    )
    .await;
    let v = body(r).await;
    assert_eq!(v["origin"], json!("daily"));
    assert_eq!(v["stale"], json!(false));
    assert_eq!(v["cny_micro_per_unit"], json!(7_123_456));

    // --- Explicit registry sync updates USD models only -----------------------
    let usd_model = Uuid::new_v4();
    let cny_model = Uuid::new_v4();
    sqlx::raw_sql(&format!(
        "INSERT INTO llm_model_registry VALUES
 ('{usd_model}','claude-sonnet','anthropic/claude-sonnet-4.5','Claude Sonnet',true,'overseas_premium',200000,64000,1,5,'USD',
  ARRAY[1000000,250000,1250000,2000000]::bigint[],ARRAY[999,0,0,999]::bigint[],true);
 INSERT INTO llm_model_registry VALUES
 ('{cny_model}','qwen-max','qwen/qwen-max','Qwen Max',false,'domestic_default',128000,8192,1,3,'CNY',
  ARRAY[1000000,500000,1000000,2000000]::bigint[],ARRAY[1000000,500000,1000000,2000000]::bigint[],true);",
        usd_model = usd_model,
        cny_model = cny_model
    ))
    .execute(&pool)
    .await?;
    let r = call(
        &app,
        "POST",
        "/api/admin/fx/sync-models",
        &cookie,
        &csrf,
        json!({}),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let v = body(r).await;
    assert_eq!(v["updated"], json!(1));
    assert_eq!(v["cny_micro_per_unit"], json!(7_123_456));
    let (usd_rates, usd_version): (Vec<i64>, i64) = sqlx::query_as(
        "SELECT billing_rates::bigint[],billing_version FROM llm_model_registry WHERE id=$1",
    )
    .bind(usd_model)
    .fetch_one(&pool)
    .await?;
    assert_eq!(
        usd_rates,
        fx::convert_rates(&[1_000_000, 250_000, 1_250_000, 2_000_000], 7_123_456)?
    );
    assert_eq!(usd_version, 6);
    let (cny_rates, cny_version): (Vec<i64>, i64) = sqlx::query_as(
        "SELECT billing_rates::bigint[],billing_version FROM llm_model_registry WHERE id=$1",
    )
    .bind(cny_model)
    .fetch_one(&pool)
    .await?;
    assert_eq!(cny_rates, vec![1_000_000, 500_000, 1_000_000, 2_000_000]);
    assert_eq!(cny_version, 3);
    let audit_sync: i64 =
        sqlx::query_scalar("SELECT count(*) FROM console_audit_log WHERE action='fx.sync_models'")
            .fetch_one(&pool)
            .await?;
    assert_eq!(audit_sync, 1);

    // --- Primary failure falls back to the second source ----------------------
    *mock.primary.lock().unwrap() = Mode::Fail;
    let r = call(
        &app,
        "POST",
        "/api/admin/fx/refresh",
        &cookie,
        &csrf,
        json!({}),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(body(r).await["cny_micro_per_unit"], json!(6_500_000));
    *mock.primary.lock().unwrap() = Mode::Ok(PRIMARY_RATE);
    let r = call(
        &app,
        "POST",
        "/api/admin/fx/refresh",
        &cookie,
        &csrf,
        json!({}),
    )
    .await;
    assert_eq!(body(r).await["cny_micro_per_unit"], json!(7_123_456));

    // --- Out-of-range / failing upstreams never overwrite stored data ---------
    *mock.primary.lock().unwrap() = Mode::BadRange;
    *mock.fallback.lock().unwrap() = Mode::Fail;
    let r = call(
        &app,
        "POST",
        "/api/admin/fx/refresh",
        &cookie,
        &csrf,
        json!({}),
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    let stored: i64 = sqlx::query_scalar(
        "SELECT cny_micro_per_unit FROM llm_daily_fx WHERE fx_date=$1 AND currency='USD'",
    )
    .bind(today)
    .fetch_one(&pool)
    .await?;
    assert_eq!(stored, 7_123_456);
    *mock.primary.lock().unwrap() = Mode::Ok(PRIMARY_RATE);
    *mock.fallback.lock().unwrap() = Mode::Ok(FALLBACK_RATE);

    // --- Admission resolution priority ---------------------------------------
    let d = |y, m, day| NaiveDate::from_ymd_opt(y, m, day).unwrap();
    sqlx::raw_sql("INSERT INTO llm_pricing_fx VALUES('2042-03-01','USD',7000000);")
        .execute(&pool)
        .await?;
    // No daily rows: monthly fallback.
    assert_eq!(
        fx::resolve_admission_fx(&pool, d(2042, 3, 15), "USD").await?,
        7_000_000
    );
    // Daily row 5 days earlier wins over the monthly row.
    sqlx::raw_sql("INSERT INTO llm_daily_fx VALUES('2042-03-10','USD',7100000,'test',now());")
        .execute(&pool)
        .await?;
    assert_eq!(
        fx::resolve_admission_fx(&pool, d(2042, 3, 15), "USD").await?,
        7_100_000
    );
    // 6 days earlier is still inside the 7-day stale window.
    assert_eq!(
        fx::resolve_admission_fx(&pool, d(2042, 3, 16), "USD").await?,
        7_100_000
    );
    // 9 days earlier falls back to the sealed monthly rate.
    assert_eq!(
        fx::resolve_admission_fx(&pool, d(2042, 3, 19), "USD").await?,
        7_000_000
    );
    // Exact day row beats everything.
    sqlx::raw_sql("INSERT INTO llm_daily_fx VALUES('2042-03-15','USD',7200000,'test',now());")
        .execute(&pool)
        .await?;
    assert_eq!(
        fx::resolve_admission_fx(&pool, d(2042, 3, 15), "USD").await?,
        7_200_000
    );
    // CNY never needs an FX lookup.
    assert_eq!(
        fx::resolve_admission_fx(&pool, d(2042, 3, 15), "CNY").await?,
        1_000_000
    );
    // Unknown currency without a monthly rate fails clearly.
    assert!(fx::resolve_admission_fx(&pool, d(2042, 4, 15), "EUR")
        .await
        .is_err());
    // DB range guard rejects absurd daily rates.
    assert!(sqlx::raw_sql(
        "INSERT INTO llm_daily_fx VALUES('2042-04-01','USD',3000000,'test',now());"
    )
    .execute(&pool)
    .await
    .is_err());
    assert!(sqlx::raw_sql(
        "INSERT INTO llm_daily_fx VALUES('2042-04-01','USD',13000000,'test',now());"
    )
    .execute(&pool)
    .await
    .is_err());

    // --- Today missing: one online refresh; failure opens the circuit breaker --
    sqlx::query("DELETE FROM llm_daily_fx WHERE fx_date=$1 AND currency='USD'")
        .bind(today)
        .execute(&pool)
        .await?;
    let before = mock.hits.load(Ordering::SeqCst);
    assert_eq!(
        fx::resolve_admission_fx(&pool, today, "USD").await?,
        7_123_456
    );
    assert!(mock.hits.load(Ordering::SeqCst) > before);
    assert!(fx::daily_exact(&pool, today, "USD").await?.is_some());

    // Remove today again and make upstream fail; recent daily row (yesterday) is used.
    sqlx::query("DELETE FROM llm_daily_fx WHERE fx_date=$1 AND currency='USD'")
        .bind(today)
        .execute(&pool)
        .await?;
    let yesterday = today - ChronoDuration::days(1);
    sqlx::query(
        "INSERT INTO llm_daily_fx VALUES($1,'USD',6900000,'test',now())
 ON CONFLICT(fx_date,currency) DO UPDATE SET cny_micro_per_unit=excluded.cny_micro_per_unit",
    )
    .bind(yesterday)
    .execute(&pool)
    .await?;
    *mock.primary.lock().unwrap() = Mode::Fail;
    *mock.fallback.lock().unwrap() = Mode::Fail;
    assert_eq!(
        fx::resolve_admission_fx(&pool, today, "USD").await?,
        6_900_000
    );
    let hits_after_failure = mock.hits.load(Ordering::SeqCst);
    // Breaker is open now: even with a healthy upstream no new attempt is made.
    *mock.primary.lock().unwrap() = Mode::Ok(PRIMARY_RATE);
    *mock.fallback.lock().unwrap() = Mode::Ok(FALLBACK_RATE);
    assert_eq!(
        fx::resolve_admission_fx(&pool, today, "USD").await?,
        6_900_000
    );
    assert_eq!(mock.hits.load(Ordering::SeqCst), hits_after_failure);
    sqlx::query("DELETE FROM llm_daily_fx WHERE fx_date=$1 AND currency='USD'")
        .bind(yesterday)
        .execute(&pool)
        .await?;

    // --- Reserve snapshots fx; settle uses the snapshot even after rate changes
    let team = Uuid::new_v4();
    let user = Uuid::new_v4();
    let endpoint = Uuid::new_v4();
    let cred = Uuid::new_v4();
    let route = Uuid::new_v4();
    let model = Uuid::new_v4();
    let base = "https://zenmux.ai/api/anthropic";
    let vault = VaultKey::from_bytes([91; 32], None);
    let sealed = vault.seal_route(cred, endpoint, base, "test-secret")?;
    sqlx::raw_sql(&format!(
        "INSERT INTO teams(id,slug,name) VALUES('{team}','fxteam','FX Team');
 INSERT INTO users(id,created_at) VALUES('{user}',now());
 INSERT INTO team_memberships(team_id,user_id,role) VALUES('{team}','{user}','member');
 INSERT INTO llm_endpoints(id,vendor,base_url,region,compliance,enabled) VALUES('{endpoint}','zenmux','{base}','global','approved',true);
 INSERT INTO llm_model_registry VALUES('{model}','public','vendor/remote','Model',true,'overseas_premium',1000,8192,1,1,'USD',ARRAY[1000000,0,0,1000000]::bigint[],ARRAY[2000000,0,0,2000000]::bigint[],true);
 INSERT INTO llm_pricing_fx VALUES('2043-05-01','USD',7000000);
 INSERT INTO llm_daily_fx VALUES('2043-05-10','USD',7500000,'test',now());",
    ))
    .execute(&pool)
    .await?;
    sqlx::query("INSERT INTO llm_credentials(id,endpoint_id,key_version,key_nonce,encrypted_api_key,enabled) VALUES($1,$2,$3,$4,$5,true)")
        .bind(cred)
        .bind(endpoint)
        .bind(sealed.key_version)
        .bind(sealed.nonce.as_slice())
        .bind(sealed.ciphertext)
        .execute(&pool)
        .await?;
    sqlx::raw_sql(&format!(
        "INSERT INTO llm_routes VALUES('{route}','{endpoint}','{cred}','overseas_premium',true);
 INSERT INTO llm_model_bindings(team_id,route_id,model,group_key,enabled) VALUES('{team}','{route}','{model}','overseas_premium',true);
 INSERT INTO llm_team_route_grants VALUES('{team}','{route}',false,true);"
    ))
    .execute(&pool)
    .await?;
    let resolved = db.llm_route(team, "public").await?.unwrap();
    let day = d(2043, 5, 10);
    let req = Admission {
        route: &resolved,
        user,
        day,
        policy: Default::default(),
        requested: 1024,
        body_bytes: 300,
    };
    let hold = db.llm_reserve(&req).await?.unwrap();
    let intent_fx: i64 = sqlx::query_scalar("SELECT fx FROM llm_intents WHERE id=$1")
        .bind(hold.id)
        .fetch_one(&pool)
        .await?;
    assert_eq!(intent_fx, 7_500_000);
    // Move the daily rate after reservation; settlement must still use 7_500_000.
    sqlx::raw_sql("UPDATE llm_daily_fx SET cny_micro_per_unit=9000000 WHERE fx_date='2043-05-10' AND currency='USD';")
        .execute(&pool)
        .await?;
    let record = LlmUsageRecord {
        intent_id: Some(hold.id),
        team_id: team,
        user_id: user,
        device_id: Uuid::new_v4(),
        model_id: "public".into(),
        usage_day: day,
        settlement: SettlementKind::Exact,
        status_code: 200,
        totals: LlmUsageTotals {
            input_tokens: 10,
            cost_micro_cny: 20,
            ..Default::default()
        },
        latency_ms: 3,
        stream: false,
    };
    db.llm_record_usage(&record).await?;
    let (fx_snapshot, cost_cny): (i64, i64) =
        sqlx::query_as("SELECT fx,cost_cny_micro FROM llm_intents WHERE id=$1")
            .bind(hold.id)
            .fetch_one(&pool)
            .await?;
    assert_eq!(fx_snapshot, 7_500_000);
    assert_eq!(cost_cny, 75); // ceil(10 micro-USD * 7.5) — snapshot, not the updated 9.0 rate
    let totals: (i64, i64, i64) = sqlx::query_as(
        "SELECT cost_original_micro,procurement_micro_cny,cost_micro_cny FROM llm_usage_events WHERE intent_id=$1",
    )
    .bind(hold.id)
    .fetch_one(&pool)
    .await?;
    assert_eq!(totals, (10, 75, 20));

    // --- Sealed monthly rates stay immutable ----------------------------------
    assert!(sqlx::raw_sql(
        "UPDATE llm_pricing_fx SET cny_micro_per_unit=1 WHERE month_start='2043-05-01' AND currency='USD';"
    )
    .execute(&pool)
    .await
    .is_err());
    assert!(sqlx::raw_sql(
        "DELETE FROM llm_pricing_fx WHERE month_start='2043-05-01' AND currency='USD';"
    )
    .execute(&pool)
    .await
    .is_err());
    let sealed_rate: i64 = sqlx::query_scalar(
        "SELECT cny_micro_per_unit FROM llm_pricing_fx WHERE month_start='2043-05-01' AND currency='USD'",
    )
    .fetch_one(&pool)
    .await?;
    assert_eq!(sealed_rate, 7_000_000);

    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(root.pool())
        .await?;
    Ok(())
}
