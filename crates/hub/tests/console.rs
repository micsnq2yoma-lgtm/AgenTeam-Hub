mod common;
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode as S},
    response::Response,
    Router,
};
use hub::{
    console,
    llm::MasterKey,
    store::{PgStore, Store},
    teams::TeamRole,
};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;
const SEED: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const PW: &str = "A-very-test-only-4747!";
fn image(w: u32) -> Vec<u8> {
    let mut b = std::io::Cursor::new(vec![]);
    let mut img = image::RgbaImage::new(w, 320);
    for p in img.pixels_mut() {
        *p = image::Rgba(rand::random());
    }
    img.write_to(&mut b, image::ImageFormat::Png).unwrap();
    b.into_inner()
}
#[test]
fn raster_limits() {
    assert!(hub::icons::normalize(b"<svg></svg>").is_err());
    assert!(hub::icons::normalize(&image(2049)).is_err());
    let data = hub::icons::normalize(&image(320)).unwrap();
    assert!(data.len() <= 65536);
    let img = image::load_from_memory(&data).unwrap();
    assert!(img.width() <= 256 && img.height() <= 256);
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
async fn body(r: Response) -> Value {
    serde_json::from_slice(&to_bytes(r.into_body(), 1 << 20).await.unwrap()).unwrap()
}
async fn login(app: &Router, name: &str) -> (String, String) {
    let otp = totp_rs::TOTP::new(
        totp_rs::Algorithm::SHA1,
        6,
        0,
        30,
        totp_rs::Secret::Encoded(SEED.into()).to_bytes().unwrap(),
    )
    .unwrap();
    if chrono::Utc::now().timestamp() % 30 >= 28 {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
    let v = json!({"username":name,"password":PW,"totp":otp.generate_current().unwrap()});
    let r = call(app, "POST", "/api/login", "", "login", v.clone()).await;
    assert_eq!(r.status(), S::OK);
    let h = r.headers()["set-cookie"].to_str().unwrap();
    for s in ["Secure", "SameSite=Strict", "HttpOnly", "__Host-"] {
        assert!(h.contains(s))
    }
    let cookie = h.split(';').next().unwrap().to_owned();
    assert_eq!(
        call(app, "POST", "/api/login", "", "login", v)
            .await
            .status(),
        S::UNAUTHORIZED
    );
    let session = body(call(app, "GET", "/api/session", &cookie, "", Value::Null).await).await;
    (cookie, session["csrf"].as_str().unwrap().into())
}
#[tokio::test]
async fn postgres_console_and_private_icon() -> anyhow::Result<()> {
    let Ok(url) = std::env::var("HUB_TEST_DATABASE_URL") else {
        return Ok(());
    };
    let root = PgStore::connect(&url, 2).await?;
    let schema = format!("console_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(root.pool())
        .await?;
    let sep = if url.contains('?') { "&" } else { "?" };
    let pg = Arc::new(
        PgStore::connect(&format!("{url}{sep}options=-c%20search_path%3D{schema}"), 5).await?,
    );
    pg.migrate().await?;
    let p = pg.pool();
    let h = common::Harness::with(pg.clone(), Default::default());
    h.invite("demo@example.com").await;
    let g = h.email_login("demo@example.com").await;
    let uid = g["user"]["id"].as_str().unwrap().parse()?;
    let t = pg
        .create_team("demo", "Demo", 0, 0, chrono::Utc::now())
        .await?
        .unwrap()
        .id;
    let key = MasterKey::from_bytes([91; 32], None);
    console::create(p, &key, "operator", None, PW, SEED).await?;
    console::create(p, &key, "viewer", Some(t), PW, SEED).await?;
    let app = console::router(p.clone(), key, None)?;
    let (admin, csrf) = login(&app, "operator").await;
    let (viewer, vc) = login(&app, "viewer").await;
    let icon = format!("/api/admin/icons/{t}");
    let preset = json!({"icon_mode":"preset","icon_preset":"hospital"});
    assert_eq!(
        call(&app, "PUT", &icon, &admin, "wrong", preset.clone())
            .await
            .status(),
        S::FORBIDDEN
    );
    assert_eq!(
        call(&app, "PUT", &icon, &viewer, &vc, preset.clone())
            .await
            .status(),
        S::NOT_FOUND
    );
    assert_eq!(
        call(&app, "PUT", &icon, &admin, &csrf, preset)
            .await
            .status(),
        S::NO_CONTENT
    );
    assert_eq!(
        call(
            &app,
            "GET",
            "/api/admin/credentials",
            &viewer,
            &vc,
            Value::Null
        )
        .await
        .status(),
        S::NOT_FOUND
    );
    assert_eq!(call(&app,"PUT","/api/admin/endpoints",&admin,&csrf,json!({"vendor":"example","base_url":"https://example.com","protocol":"anthropic_messages","region":"cn","compliance":"approved","enabled":false})).await.status(),S::OK);
    let r = app
        .clone()
        .oneshot(
            Request::put(icon)
                .header("cookie", &admin)
                .header("x-console-csrf", &csrf)
                .header("content-type", "image/png")
                .body(Body::from(image(64)))?,
        )
        .await?;
    assert_eq!(r.status(), S::NO_CONTENT);
    let path = format!("/v1/teams/{t}/icon");
    let token = g["access_token"].as_str().unwrap();
    let fetch = |tag: &str| {
        h.app.clone().oneshot(
            Request::get(&path)
                .header("authorization", format!("Bearer {token}"))
                .header("if-none-match", tag)
                .body(Body::empty())
                .unwrap(),
        )
    };
    assert_eq!(fetch("").await?.status(), S::NOT_FOUND);
    pg.add_team_member(t, uid, TeamRole::Member, chrono::Utc::now())
        .await?;
    let r = fetch("").await?;
    assert_eq!(r.status(), S::OK);
    let tag = r.headers()["etag"].to_str()?;
    let cached = fetch(tag).await?;
    assert_eq!(cached.status(), S::NOT_MODIFIED);
    for r in [&r, &cached] {
        assert_eq!(r.headers()["content-type"], "image/png");
        assert_eq!(r.headers()["cache-control"], "private, max-age=86400");
        assert_eq!(r.headers()["x-content-type-options"], "nosniff");
    }
    assert_eq!(
        call(
            &app,
            "PUT",
            "/api/admin/members",
            &admin,
            &csrf,
            json!({"team_id":t,"user_id":uid,"member_note":"Alice"})
        )
        .await
        .status(),
        S::OK
    );
    sqlx::query("INSERT INTO llm_usage_daily(team_id,user_id,usage_day,model_id,cost_micro_cny) VALUES($1,$2,'2026-12-01','model',123)").bind(t).bind(uid).execute(p).await?;
    let bills = |team| format!("/api/bills/{team}?month=2026-12&period=month");
    assert_eq!(
        call(
            &app,
            "GET",
            &bills(Uuid::new_v4()),
            &viewer,
            &vc,
            Value::Null
        )
        .await
        .status(),
        S::NOT_FOUND
    );
    let data = body(call(&app, "GET", &bills(t), &viewer, &vc, Value::Null).await).await;
    assert_eq!(
        data[0],
        json!({"period":"2026-12","model":"model","member_note":"Alice","requests":0,"billing_micro_cny":123})
    );
    for fmt in ["csv", "xlsx"] {
        assert_eq!(
            call(
                &app,
                "GET",
                &format!("{}&format={fmt}", bills(t)),
                &viewer,
                &vc,
                Value::Null
            )
            .await
            .status(),
            S::OK
        );
    }
    let who = json!({"team_id":t,"user_id":uid});
    assert_eq!(
        call(
            &app,
            "DELETE",
            "/api/admin/members",
            &admin,
            &csrf,
            who.clone()
        )
        .await
        .status(),
        S::NO_CONTENT
    );
    assert_eq!(fetch(tag).await?.status(), S::NOT_FOUND);
    assert_eq!(
        call(
            &app,
            "PUT",
            "/api/admin/members",
            &admin,
            &csrf,
            json!({"team_id":t,"user_id":uid,"restore":true})
        )
        .await
        .status(),
        S::OK
    );
    assert_eq!(fetch(tag).await?.status(), S::NOT_MODIFIED);
    for sql in [
        "UPDATE console_audit_log SET action='x'",
        "DELETE FROM console_audit_log",
    ] {
        assert!(sqlx::query(sql).execute(p).await.is_err());
    }
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(root.pool())
        .await?;
    Ok(())
}
