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
    let v = json!({"username":name,"password":PW});
    let r = call(app, "POST", "/api/login", "", "login", v).await;
    assert_eq!(r.status(), S::OK);
    let h = r.headers()["set-cookie"].to_str().unwrap();
    for s in ["Secure", "SameSite=Strict", "HttpOnly", "__Host-"] {
        assert!(h.contains(s))
    }
    let cookie = h.split(';').next().unwrap().to_owned();
    assert_eq!(
        call(
            app,
            "POST",
            "/api/login",
            "",
            "login",
            json!({"username":name,"password":"incorrect"})
        )
        .await
        .status(),
        S::UNAUTHORIZED
    );
    let r = call(app, "GET", "/api/session", &cookie, "", Value::Null).await;
    assert_eq!(r.status(), S::OK);
    let session = body(r).await;
    assert_eq!(
        call(
            app,
            "POST",
            "/api/login",
            "",
            "login",
            json!({"username":name,"password":PW,"totp":""})
        )
        .await
        .status(),
        S::OK
    );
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
    // Provision through the real binary without a seed, in this test's isolated schema.
    let created = std::process::Command::new(env!("CARGO_BIN_EXE_hub-admin"))
        .args(["console-create", "operator"])
        .env_remove("HUB_CONFIG")
        .env_remove("HUB_CONSOLE_TOTP")
        .env_remove("HUB_CONSOLE_KEY_PREV")
        .env("HUB_CONSOLE_PASSWORD", PW)
        .env(
            "HUB_CONSOLE_KEY",
            "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
        )
        .env(
            "HUB_DATABASE_URL",
            format!("{url}{sep}options=-c%20search_path%3D{schema}"),
        )
        .status()?;
    assert!(created.success());
    console::create(p, "viewer", Some(t), PW).await?;
    let gateway = Arc::new(hub::llm::LlmGateway::new(
        pg.clone(),
        h.clock.clone(),
        MasterKey::from_bytes([93; 32], None),
        Default::default(),
    )?);
    let app = console::router_with_pepper(
        p.clone(),
        MasterKey::from_bytes([92; 32], None),
        Some(gateway.clone()),
        Some(vec![14; 32]),
    )?;
    let (admin, csrf) = login(&app, "operator").await;
    // Simulate an existing admin whose last OTP step would reject a replay.
    let id =
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM console_accounts WHERE username='operator'")
            .fetch_one(p)
            .await?;
    let sealed = key.encrypt(id, "console-totp", SEED)?;
    sqlx::query("UPDATE console_accounts SET totp_secret_enc=$1,key_version=$2,nonce=$3,last_step=9223372036854775807 WHERE id=$4")
        .bind(sealed.ciphertext).bind(sealed.key_version).bind(sealed.nonce.as_slice()).bind(id).execute(p).await?;
    login(&app, "operator").await;
    let (viewer, vc) = login(&app, "viewer").await;
    management(&app, &admin, &csrf, (&viewer, &vc), p, uid, (&h, &gateway)).await?;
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
    for _ in 0..5 {
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/login",
                "",
                "login",
                json!({"username":"viewer","password":"bad"})
            )
            .await
            .status(),
            S::UNAUTHORIZED
        );
    }
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/login",
            "",
            "login",
            json!({"username":"viewer","password":PW})
        )
        .await
        .status(),
        S::TOO_MANY_REQUESTS
    );
    assert_eq!(
        call(&app, "GET", "/api/session", &admin, "", Value::Null)
            .await
            .status(),
        S::OK
    );
    assert!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM console_audit_log WHERE action='login.denied'"
        )
        .fetch_one(p)
        .await?
            >= 5
    );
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

async fn management(
    app: &Router,
    admin: &str,
    csrf: &str,
    (viewer, vc): (&str, &str),
    p: &sqlx::PgPool,
    uid: Uuid,
    (h, gateway): (&common::Harness, &hub::llm::LlmGateway),
) -> anyhow::Result<()> {
    macro_rules! req {
        ($method:literal,$path:expr,$data:tt,$expected:literal) => {{
            let path = format!("/api/admin/{}", $path);
            let r = call(app, $method, &path, admin, csrf, json!($data)).await;
            assert_eq!(r.status().as_u16(), $expected, "{} {}", $method, path);
            if $expected == 200 {
                body(r).await
            } else {
                Value::Null
            }
        }};
    }
    for path in [
        "teams",
        "console-accounts",
        "publisher-tokens",
        "audit-logs",
        "skills",
        "invites",
        "members",
    ] {
        assert_eq!(
            call(
                app,
                "GET",
                &format!("/api/admin/{path}"),
                viewer,
                vc,
                Value::Null
            )
            .await
            .status(),
            S::NOT_FOUND
        );
    }
    let create = json!({"slug":"clinic","name":"Clinic","speech_daily_minutes":20});
    assert_eq!(
        call(
            app,
            "POST",
            "/api/admin/teams",
            admin,
            "bad",
            create.clone()
        )
        .await
        .status(),
        S::FORBIDDEN
    );
    let team = req!("POST", "teams", create, 200);
    let t = team["id"].as_str().unwrap();
    let base = format!("teams/{t}");
    req!("PATCH",&base,{"archived":true,"name":"Hospital","speech_monthly_minutes":300},200);
    assert!(!req!("GET", "teams", null, 200).to_string().contains(t));
    assert!(req!("GET", "teams?include_archived=true", null, 200)
        .to_string()
        .contains("Hospital"));
    req!("PATCH",&base,{"archived":false},200);
    let endpoint = req!("PUT","endpoints",{"vendor":"demo","base_url":"https://demo.example.org","protocol":"anthropic_messages","region":"local","compliance":"test","enabled":true},200);
    let cred = req!("PUT","credentials",{"endpoint_id":endpoint["id"],"key":"sk-synthetic-test-secret","enabled":true},200);
    let route = req!("PUT","routes",{"endpoint_id":endpoint["id"],"credential_id":cred["id"],"group_key":"domestic_default","enabled":true},200);
    req!("PUT","grants",{"team_id":t,"route_id":route["id"],"enabled":true,"is_exclusive_override":false},200);
    for name in ["model1", "model2"] {
        let model = req!("PUT","models",{"public_model_id":name,"upstream_model_id":name,"display_name":name,"supports_thinking":false,"group_key":"domestic_default","context_window":1000,"max_output_tokens":500,"cost_version":1,"billing_version":1,"currency":"CNY","cost_rates":[1,1,1,1],"billing_rates":[1,1,1,1],"enabled":true},200);
        req!("PUT","bindings",{"team_id":t,"route_id":route["id"],"model":model["id"],"group_key":"domestic_default","enabled":true},200);
    }
    assert_eq!(
        req!("GET", "bindings", null, 200).as_array().unwrap().len(),
        2
    );
    assert!(!req!("GET", "credentials", null, 200)
        .to_string()
        .contains("synthetic"));
    let codes = format!("{base}/codes");
    let first = req!("POST",&codes,{"max_uses":2,"expires_in_hours":2},200);
    let second = req!("POST",&codes,{"rotate":true},200);
    let list = req!("GET", &codes, null, 200);
    assert!(!list.to_string().contains(first["code"].as_str().unwrap()));
    assert!(!list.to_string().contains("code_hash"));
    assert!(list
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x["id"] == first["id"] && !x["revoked_at"].is_null()));
    req!(
        "DELETE",
        format!("{codes}/{}", second["id"].as_str().unwrap()),
        null,
        204
    );
    let members = format!("{base}/members");
    assert_eq!(
        req!("POST",&members,{"identifier":"new@example.com"},200)["status"],
        "invited"
    );
    assert!(req!("GET", "invites", null, 200)
        .to_string()
        .contains("new@example.com"));
    req!("DELETE","invites",{"identifier":"new@example.com"},204);
    assert_eq!(
        req!("POST",&members,{"identifier":"demo@example.com","role":"owner"},200)["status"],
        "added"
    );
    let user = format!("{members}/{uid}");
    let team_id = t.parse::<Uuid>()?;
    let stream = gateway
        .runtime()
        .admit(team_id, uid, 4, 10, std::time::Instant::now())
        .unwrap();
    req!("PATCH",&user,{"gateway_disabled":true,"member_note":"test"},200);
    assert!(stream.token().is_cancelled());
    assert!(req!("GET", "members", null, 200)
        .to_string()
        .contains("demo@example.com"));
    req!("PATCH",&user,{"role":"admin"},409);
    req!("POST",&members,{"identifier":"demo@example.com","role":"member"},409);
    req!("DELETE", &user, null, 409);
    req!("POST",&members,{"identifier":"tmp@example.com","invite_if_unregistered":false},404);
    req!("POST",&members,{"identifier":"tmp@example.com"},200);
    let g = h.email_login("tmp@example.com").await;
    let other = g["user"]["id"].as_str().unwrap().parse::<Uuid>()?;
    let stream = gateway
        .runtime()
        .admit(team_id, other, 4, 10, std::time::Instant::now())
        .unwrap();
    sqlx::query("INSERT INTO llm_usage_daily(team_id,user_id,usage_day,model_id,cost_micro_cny) VALUES($1,$2,current_date,'demo',42)").bind(team_id).bind(other).execute(p).await?;
    req!("DELETE", format!("{members}/{other}"), null, 204);
    assert!(stream.token().is_cancelled());
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT cost_micro_cny FROM llm_usage_daily WHERE team_id=$1 AND user_id=$2"
        )
        .bind(team_id)
        .bind(other)
        .fetch_one(p)
        .await?,
        42
    );
    req!("POST","console-accounts",{"username":"root2","password":PW,"team_id":t,"role":"super_admin"},403);
    let account =
        req!("POST","console-accounts",{"username":"tenant","password":PW,"team_id":t},200);
    let (old_cookie, _) = login(app, "tenant").await;
    req!("PATCH",&base,{"archived":true},200);
    let old_status = call(app, "GET", "/api/session", &old_cookie, "", Value::Null)
        .await
        .status();
    let denied = call(
        app,
        "POST",
        "/api/login",
        "",
        "login",
        json!({"username":"tenant","password":PW}),
    )
    .await;
    req!("PATCH",&base,{"archived":false},200);
    let restored = call(app, "GET", "/api/session", &old_cookie, "", Value::Null)
        .await
        .status();
    assert_eq!(
        [old_status, denied.status(), restored],
        [S::UNAUTHORIZED; 3]
    );
    assert!(denied.headers().get("set-cookie").is_none());
    let (cookie, _) = login(app, "tenant").await;
    let accounts = req!("GET", "console-accounts", null, 200);
    assert!(!accounts.to_string().contains("password"));
    let root = accounts
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["role"] == "super_admin")
        .unwrap();
    req!("PATCH",format!("console-accounts/{}",root["id"].as_str().unwrap()),{"status":"disabled"},403);
    let a = format!("console-accounts/{}", account["id"].as_str().unwrap());
    req!("PATCH",&a,{"password":"weak"},400);
    req!("PATCH",&a,{"password":"Other-pass-123456789!","unlock":true},200);
    assert_eq!(
        call(app, "GET", "/api/session", &cookie, "", Value::Null)
            .await
            .status(),
        S::UNAUTHORIZED
    );
    req!("PATCH",&a,{"password":PW},200);
    let (cookie, _) = login(app, "tenant").await;
    req!("PATCH",&a,{"status":"disabled"},200);
    assert_eq!(
        call(app, "GET", "/api/session", &cookie, "", Value::Null)
            .await
            .status(),
        S::UNAUTHORIZED
    );
    let token = req!("POST","publisher-tokens",{"team_slug":"clinic","note":"ci"},200);
    let tokens = req!("GET", "publisher-tokens", null, 200).to_string();
    assert!(!tokens.contains(token["token"].as_str().unwrap()) && !tokens.contains("hash"));
    req!(
        "DELETE",
        format!("publisher-tokens/{}", token["id"].as_str().unwrap()),
        null,
        204
    );
    sqlx::query(
        "INSERT INTO skills(name,description,created_at,team_id) VALUES('example','demo',now(),$1)",
    )
    .bind(t.parse::<Uuid>()?)
    .execute(p)
    .await?;
    sqlx::query("INSERT INTO skill_versions(skill_name,version,sha256,size,signature,key_id,source_commit,bundle,published_at) VALUES('example','1','sha',1,'sig','key','commit','x',now())").execute(p).await?;
    req!("PATCH","skills/example",{"policy":"required","version":"1","yank":true,"reason":"old"},200);
    let skills = req!("GET", "skills", null, 200);
    assert_eq!(skills[0]["policy"], "required");
    assert_eq!(skills[0]["versions"][0]["yanked"], true);
    req!("PATCH","skills/example",{"version":"1","yank":false},200);
    let logs = req!("GET", "audit-logs?limit=100", null, 200).to_string();
    assert!(
        logs.contains("operator")
            && !logs.contains(PW)
            && !logs.contains(token["token"].as_str().unwrap())
    );
    Ok(())
}
