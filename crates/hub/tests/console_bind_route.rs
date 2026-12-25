//! Integration tests for `POST /api/admin/teams/{team}/bind-route`: atomic
//! one-click route grant + model bindings for a fresh organization.

use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use hub::{
    console,
    llm::{vault::MasterKey as VaultKey, MasterKey},
    store::{PgStore, Store},
};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

const PW: &str = "A-very-test-only-4747!";

async fn call(
    app: &Router,
    m: &str,
    p: &str,
    cookie: &str,
    csrf: Option<&str>,
    v: Value,
) -> axum::response::Response {
    let mut req = Request::builder()
        .method(m)
        .uri(p)
        .header("content-type", "application/json")
        .header("cookie", cookie);
    if let Some(csrf) = csrf {
        req = req.header("x-console-csrf", csrf);
    }
    app.clone()
        .oneshot(req.body(Body::from(v.to_string())).unwrap())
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
        Some("login"),
        json!({"username": name, "password": PW}),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let h = r.headers()["set-cookie"].to_str().unwrap();
    let cookie = h.split(';').next().unwrap().to_owned();
    let r = call(app, "GET", "/api/session", &cookie, None, Value::Null).await;
    assert_eq!(r.status(), StatusCode::OK);
    (cookie, body(r).await["csrf"].as_str().unwrap().into())
}

#[tokio::test]
async fn bind_route_is_atomic_idempotent_and_guarded() -> anyhow::Result<()> {
    let url = std::env::var("HUB_TEST_DATABASE_URL")?;
    let root = PgStore::connect(&url, 2).await?;
    let schema = format!("bindroute_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(root.pool())
        .await?;
    let sep = if url.contains('?') { '&' } else { '?' };
    let db = PgStore::connect(&format!("{url}{sep}options=-c%20search_path%3D{schema}"), 8).await?;
    db.migrate().await?;
    let pool = db.pool().clone();

    console::create(&pool, "root", None, PW).await?;
    let viewer_team = db
        .create_team("viewer", "Viewer", 0, 0, chrono::Utc::now())
        .await?
        .unwrap()
        .id;
    console::create(&pool, "viewer", Some(viewer_team), PW).await?;
    let fresh_team = db
        .create_team("fresh", "Fresh Org", 0, 0, chrono::Utc::now())
        .await?
        .unwrap()
        .id;
    let partial_team = db
        .create_team("partial", "Partial Org", 0, 0, chrono::Utc::now())
        .await?
        .unwrap()
        .id;
    let archived_team = db
        .create_team("archived", "Archived Org", 0, 0, chrono::Utc::now())
        .await?
        .unwrap()
        .id;
    sqlx::query("UPDATE teams SET archived_at=now() WHERE id=$1")
        .bind(archived_team)
        .execute(&pool)
        .await?;

    let endpoint = Uuid::new_v4();
    let cred = Uuid::new_v4();
    let route_z = Uuid::new_v4();
    let route_disabled = Uuid::new_v4();
    let route_dom = Uuid::new_v4();
    let (m_z1, m_z2, m_z_off, m_dom) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    let base = "https://zenmux.ai/api/anthropic";
    let vault = VaultKey::from_bytes([83; 32], None);
    let sealed = vault.seal_route(cred, endpoint, base, "test-secret")?;
    sqlx::raw_sql(&format!(
        "INSERT INTO llm_endpoints(id,vendor,base_url,region,compliance,enabled)
 VALUES('{endpoint}','zenmux','{base}','global','approved',true);"
    ))
    .execute(&pool)
    .await?;
    sqlx::query(
        "INSERT INTO llm_credentials(id,endpoint_id,key_version,key_nonce,encrypted_api_key,enabled)
 VALUES($1,$2,$3,$4,$5,true)",
    )
    .bind(cred)
    .bind(endpoint)
    .bind(sealed.key_version)
    .bind(sealed.nonce.as_slice())
    .bind(sealed.ciphertext)
    .execute(&pool)
    .await?;
    sqlx::raw_sql(&format!(
        "INSERT INTO llm_routes VALUES('{route_z}','{endpoint}','{cred}','overseas_premium',true);
 INSERT INTO llm_routes VALUES('{route_disabled}','{endpoint}','{cred}','overseas_premium',false);
 INSERT INTO llm_routes VALUES('{route_dom}','{endpoint}','{cred}','domestic_default',true);
 INSERT INTO llm_model_registry VALUES
  ('{m_z1}','public-z1','zenmux/z1','Zen One',true,'overseas_premium',200000,64000,1,1,'USD',ARRAY[1000000,0,0,2000000]::bigint[],ARRAY[7000000,0,0,14000000]::bigint[],true),
  ('{m_z2}','public-z2','zenmux/z2','Zen Two',false,'overseas_premium',128000,8192,1,1,'USD',ARRAY[500000,0,0,1000000]::bigint[],ARRAY[3500000,0,0,7000000]::bigint[],true),
  ('{m_z_off}','public-zoff','zenmux/zoff','Zen Off',false,'overseas_premium',128000,8192,1,1,'USD',ARRAY[500000,0,0,1000000]::bigint[],ARRAY[3500000,0,0,7000000]::bigint[],false),
  ('{m_dom}','public-dom','dom/d1','Domestic One',false,'domestic_default',128000,8192,1,1,'CNY',ARRAY[1000000,0,0,1000000]::bigint[],ARRAY[2000000,0,0,2000000]::bigint[],true);"
    ))
    .execute(&pool)
    .await?;

    let app = console::router_with_pepper(
        pool.clone(),
        MasterKey::from_bytes([56; 32], None),
        None,
        None,
    )?;
    let (cookie, csrf) = login(&app, "root").await;
    let (viewer_cookie, viewer_csrf) = login(&app, "viewer").await;

    // --- Guard: org_viewer gets 404 and no writes; missing CSRF gets 403 -----
    let path = format!("/api/admin/teams/{viewer_team}/bind-route");
    let r = call(
        &app,
        "POST",
        &path,
        &viewer_cookie,
        Some(&viewer_csrf),
        json!({"route_id": route_z}),
    )
    .await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let r = call(
        &app,
        "POST",
        &path,
        &cookie,
        None,
        json!({"route_id": route_z}),
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let (grants, bindings): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM llm_team_route_grants WHERE team_id=$1),
                (SELECT count(*) FROM llm_model_bindings WHERE team_id=$1)",
    )
    .bind(viewer_team)
    .fetch_one(&pool)
    .await?;
    assert_eq!((grants, bindings), (0, 0));

    // --- Fresh zero-config org: one call grants and binds all enabled models -
    let bind_url = format!("/api/admin/teams/{fresh_team}/bind-route");
    let r = call(
        &app,
        "POST",
        &bind_url,
        &cookie,
        Some(&csrf),
        json!({"route_id": route_z}),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let v = body(r).await;
    assert_eq!(
        v,
        json!({
            "team_id": fresh_team,
            "route_id": route_z,
            "group_key": "overseas_premium",
            "grant_enabled": true,
            "bound_models_count": 2
        })
    );
    let grant: (bool, bool) = sqlx::query_as(
        "SELECT enabled,is_exclusive_override FROM llm_team_route_grants
 WHERE team_id=$1 AND route_id=$2",
    )
    .bind(fresh_team)
    .bind(route_z)
    .fetch_one(&pool)
    .await?;
    assert_eq!(grant, (true, false));
    let bound: Vec<Uuid> = sqlx::query_scalar(
        "SELECT model FROM llm_model_bindings
 WHERE team_id=$1 AND route_id=$2 AND enabled ORDER BY model",
    )
    .bind(fresh_team)
    .bind(route_z)
    .fetch_all(&pool)
    .await?;
    let mut expected = vec![m_z1, m_z2];
    expected.sort();
    assert_eq!(bound, expected);
    // Disabled registry models are never auto-bound.
    let off: i64 =
        sqlx::query_scalar("SELECT count(*) FROM llm_model_bindings WHERE team_id=$1 AND model=$2")
            .bind(fresh_team)
            .bind(m_z_off)
            .fetch_one(&pool)
            .await?;
    assert_eq!(off, 0);
    // Models are visible and active in llm_effective.
    let effective: Vec<(String, String)> = sqlx::query_as(
        "SELECT model_id,group_key FROM llm_effective WHERE team_id=$1 ORDER BY model_id",
    )
    .bind(fresh_team)
    .fetch_all(&pool)
    .await?;
    assert_eq!(
        effective,
        vec![
            ("public-z1".to_string(), "overseas_premium".to_string()),
            ("public-z2".to_string(), "overseas_premium".to_string()),
        ]
    );
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM console_audit_log
 WHERE action='bind_route' AND target->>'team_id'=$1 AND target->>'route_id'=$2",
    )
    .bind(fresh_team.to_string())
    .bind(route_z.to_string())
    .fetch_one(&pool)
    .await?;
    assert_eq!(audits, 1);

    // --- Idempotent repeat + exclusive override preserved when omitted -------
    let r = call(
        &app,
        "POST",
        &bind_url,
        &cookie,
        Some(&csrf),
        json!({"route_id": route_z, "is_exclusive_override": true}),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(body(r).await["bound_models_count"], json!(2));
    let r = call(
        &app,
        "POST",
        &bind_url,
        &cookie,
        Some(&csrf),
        json!({"route_id": route_z, "bind_all_enabled_models": true}),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(body(r).await["bound_models_count"], json!(2));
    let rows: (i64, bool, i64) = sqlx::query_as(
        "SELECT
   (SELECT count(*) FROM llm_team_route_grants WHERE team_id=$1),
   (SELECT is_exclusive_override FROM llm_team_route_grants WHERE team_id=$1 AND route_id=$2),
   (SELECT count(*) FROM llm_model_bindings WHERE team_id=$1 AND route_id=$2 AND enabled)",
    )
    .bind(fresh_team)
    .bind(route_z)
    .fetch_one(&pool)
    .await?;
    assert_eq!(rows, (1, true, 2));

    // Binding another route must not disturb existing grants/bindings.
    sqlx::query("INSERT INTO llm_team_route_grants VALUES($1,$2,true,true)")
        .bind(fresh_team)
        .bind(route_dom)
        .execute(&pool)
        .await?;
    sqlx::query("INSERT INTO llm_model_bindings(team_id,route_id,model,group_key,enabled) VALUES($1,$2,$3,'domestic_default',true)")
        .bind(fresh_team)
        .bind(route_dom)
        .bind(m_dom)
        .execute(&pool)
        .await?;
    let r = call(
        &app,
        "POST",
        &bind_url,
        &cookie,
        Some(&csrf),
        json!({"route_id": route_z, "is_exclusive_override": false}),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let other: (bool, bool, i64) = sqlx::query_as(
        "SELECT g.enabled,g.is_exclusive_override,
   (SELECT count(*) FROM llm_model_bindings WHERE team_id=$1 AND route_id=$2 AND enabled)
 FROM llm_team_route_grants g WHERE g.team_id=$1 AND g.route_id=$2",
    )
    .bind(fresh_team)
    .bind(route_dom)
    .fetch_one(&pool)
    .await?;
    assert_eq!(other, (true, true, 1));
    let z_exclusive: bool = sqlx::query_scalar(
        "SELECT is_exclusive_override FROM llm_team_route_grants
 WHERE team_id=$1 AND route_id=$2",
    )
    .bind(fresh_team)
    .bind(route_z)
    .fetch_one(&pool)
    .await?;
    // Explicit false overrides the earlier true.
    assert!(!z_exclusive);

    // --- Explicit subset ------------------------------------------------------
    let partial_url = format!("/api/admin/teams/{partial_team}/bind-route");
    let r = call(
        &app,
        "POST",
        &partial_url,
        &cookie,
        Some(&csrf),
        json!({"route_id": route_z, "model_ids": [m_z1], "bind_all_enabled_models": false}),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(body(r).await["bound_models_count"], json!(1));
    let bound: Vec<Uuid> = sqlx::query_scalar(
        "SELECT model FROM llm_model_bindings WHERE team_id=$1 AND route_id=$2 AND enabled",
    )
    .bind(partial_team)
    .bind(route_z)
    .fetch_all(&pool)
    .await?;
    assert_eq!(bound, vec![m_z1]);

    // --- Cross-group / unknown model IDs are 400 and roll back everything ----
    for bad in [
        json!({"route_id": route_z, "model_ids": [m_z1, m_dom]}),
        json!({"route_id": route_z, "model_ids": [m_z1, Uuid::new_v4()]}),
        json!({"route_id": route_z, "model_ids": ["not-a-uuid"]}),
        json!({"route_id": "not-a-uuid"}),
    ] {
        let bad_team = db
            .create_team(
                &format!("b{}", &Uuid::new_v4().simple().to_string()[..12]),
                "Bad Org",
                0,
                0,
                chrono::Utc::now(),
            )
            .await?
            .unwrap()
            .id;
        let url = format!("/api/admin/teams/{bad_team}/bind-route");
        let before: i64 = sqlx::query_scalar("SELECT count(*) FROM console_audit_log")
            .fetch_one(&pool)
            .await?;
        let r = call(&app, "POST", &url, &cookie, Some(&csrf), bad).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let counts: (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM llm_team_route_grants WHERE team_id=$1),
                    (SELECT count(*) FROM llm_model_bindings WHERE team_id=$1)",
        )
        .bind(bad_team)
        .fetch_one(&pool)
        .await?;
        assert_eq!(counts, (0, 0), "invalid request must roll back all writes");
        let after: i64 = sqlx::query_scalar("SELECT count(*) FROM console_audit_log")
            .fetch_one(&pool)
            .await?;
        assert_eq!(before, after);
    }

    // --- Disabled route / archived team / unknown ids are 404 ----------------
    for (team, route) in [
        (fresh_team, route_disabled),
        (archived_team, route_z),
        (Uuid::new_v4(), route_z),
        (fresh_team, Uuid::new_v4()),
    ] {
        let r = call(
            &app,
            "POST",
            &format!("/api/admin/teams/{team}/bind-route"),
            &cookie,
            Some(&csrf),
            json!({"route_id": route}),
        )
        .await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(root.pool())
        .await?;
    Ok(())
}
