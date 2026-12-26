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
    let url = std::env::var("HUB_TEST_DATABASE_URL")?;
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
    sqlx::query(
        "UPDATE devices SET app_version='0.8.30',last_seen_at='2026-12-01T00:00Z' WHERE user_id=$1",
    )
    .bind(uid)
    .execute(p)
    .await?;
    sqlx::query("INSERT INTO devices(id,user_id,name,platform,created_at,last_seen_at,revoked_at,app_version) VALUES
        (gen_random_uuid(),$1,'older','windows',now(),'2026-11-01',NULL,'0.8.27'),
        (gen_random_uuid(),$1,'revoked','windows',now(),'2026-12-02',now(),'9.9.9')").bind(uid).execute(p).await?;
    let personal = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,created_at,disabled_at) VALUES($1,now(),now())")
        .bind(personal)
        .execute(p)
        .await?;
    sqlx::query("INSERT INTO devices(id,user_id,name,platform,created_at,last_seen_at,revoked_at,app_version)
        VALUES(gen_random_uuid(),$1,'retired','windows',now(),now(),now(),'9.9.9')").bind(personal).execute(p).await?;
    let members = body(
        call(
            &app,
            "GET",
            "/api/admin/members",
            &admin,
            &csrf,
            Value::Null,
        )
        .await,
    )
    .await;
    let m = members
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["team_id"] == json!(t))
        .unwrap();
    assert_eq!(m["app_version"], "0.8.30");
    assert_eq!(m["active_device_count"], 2);
    assert_eq!(
        m["last_seen_at"]
            .as_str()
            .unwrap()
            .parse::<chrono::DateTime<chrono::Utc>>()?
            .timestamp(),
        1796083200
    );
    let path = "/api/admin/users";
    assert_eq!(
        call(&app, "GET", path, &viewer, &vc, Value::Null)
            .await
            .status(),
        S::FORBIDDEN
    );
    let result = body(call(&app, "GET", path, &admin, &csrf, Value::Null).await).await;
    let users = result["users"].as_array().unwrap();
    let find = |id| users.iter().find(|u| u["user_id"] == json!(id)).unwrap();
    let orgs = find(uid)["organizations"].as_array().unwrap();
    assert!(orgs.contains(&json!("Demo")) && orgs.contains(&json!("Hospital")));
    assert_eq!(find(uid)["devices"].as_array().unwrap().len(), 2);
    assert_eq!(find(uid)["app_version"], "0.8.30");
    assert_eq!(find(personal)["organizations"], json!([]));
    assert_eq!(find(personal)["devices"], json!([]));
    assert_eq!(find(personal)["status"], "disabled");
    assert_eq!(find(personal)["app_version"], Value::Null);
    let summary = result["version_summary"].as_array().unwrap();
    assert!(summary.contains(&json!({"app_version":"0.8.30","count":1})));
    assert!(summary
        .iter()
        .any(|v| v["app_version"].is_null() && v["count"].as_u64().unwrap() > 0));
    for key in ["device_pubkey", "client_id", "token", "hash", "9.9.9"] {
        assert!(!result.to_string().contains(key) && !members.to_string().contains(key));
    }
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
    let path = format!("/api/admin/teams/{t}");
    let del = format!("{path}/delete");
    let confirm = json!({"confirm_slug":"demo"});
    for (cookie, token, slug, status) in [
        ("", "", "demo", S::UNAUTHORIZED),
        (viewer.as_str(), vc.as_str(), "demo", S::FORBIDDEN),
        (&admin, "bad", "demo", S::FORBIDDEN),
        (&admin, &csrf, "Demo", S::UNPROCESSABLE_ENTITY),
    ] {
        assert_eq!(
            call(
                &app,
                "POST",
                &del,
                cookie,
                token,
                json!({"confirm_slug":slug})
            )
            .await
            .status(),
            status
        );
    }
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/admin/teams/00000000-0000-4000-8000-000000000001/delete",
            &admin,
            &csrf,
            json!({"confirm_slug":"founders"})
        )
        .await
        .status(),
        S::CONFLICT
    );
    use hub::{skills::SkillStore, store::team_bundles::TeamBundleStore};
    let now = chrono::Utc::now();
    let other = pg
        .create_team("survivor", "Other", 0, 0, now)
        .await?
        .unwrap()
        .id;
    assert!(
        pg.add_team_member(other, uid, TeamRole::Member, now)
            .await?
    );
    let stream = gateway
        .runtime()
        .admit(t, uid, 5, 20, std::time::Instant::now())
        .unwrap();
    let unaffected = gateway
        .runtime()
        .admit(other, uid, 5, 20, std::time::Instant::now())
        .unwrap();
    pg.create_team_join_code(t, "abc", &[11; 32], None, None, None, now)
        .await?;
    pg.create_publisher_token_scoped(&[12; 32], "test", Some(t), true, now)
        .await?;
    sqlx::query("INSERT INTO invites(kind,value,created_at,team_id) VALUES('email','unused@example.org',now(),$1)").bind(t).execute(p).await?;
    sqlx::query("INSERT INTO skills(name,description,created_at,team_id) VALUES('private','private',now(),$1)").bind(t).execute(p).await?;
    sqlx::query("INSERT INTO org_team_bundles(team_id,slug,title,owner_user_id,owner_grant_id,status,current_version) SELECT team_id,'private','private',user_id,grant_id,'active',1 FROM team_memberships WHERE team_id=$1").bind(t).execute(p).await?;
    let pending = Uuid::new_v4();
    sqlx::query("INSERT INTO llm_intents(id,team_id,user_id,usage_day,model_id,group_key,route_id,cost_version,billing_version,currency,cost_rates,billing_rates,fx,reserved_micro,max_tokens,status) VALUES($1,$2,$3,current_date,'model','group',gen_random_uuid(),1,1,'CNY','{1,1,1,1}','{1,1,1,1}',1000000,123,10,'pending_reconcile')").bind(pending).bind(t).bind(uid).execute(p).await?;
    assert_eq!(pg.list_team_bundles(t, 10, 0).await?.1, 1);
    let preview = body(
        call(
            &app,
            "GET",
            &format!("{path}/deletion-preview"),
            &admin,
            "",
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(preview["slug"], "demo");
    assert_eq!(preview["member_count"], 1);
    assert_eq!(
        call(
            &app,
            "PATCH",
            &path,
            &admin,
            &csrf,
            json!({"archived":true})
        )
        .await
        .status(),
        S::OK
    );
    assert_eq!(
        call(
            &app,
            "POST",
            &del,
            &admin,
            &csrf,
            json!({"confirm_slug":"demo","expected_preview":preview})
        )
        .await
        .status(),
        S::CONFLICT
    );
    assert!(!stream.token().is_cancelled());
    let first = call(&app, "POST", &del, &admin, &csrf, confirm.clone()).await;
    assert_eq!(first.status(), S::OK);
    assert!(stream.token().is_cancelled());
    assert!(!unaffected.token().is_cancelled());
    assert!(pg.is_team_member(uid, other).await?);
    assert!(!pg.is_team_member(uid, t).await?);
    assert!(matches!(
        pg.join_team_by_code(uid, &[11; 32], now).await?,
        hub::store::JoinTeamOutcome::InvalidCode
    ));
    assert!(!pg.publisher_token_active(&[12; 32]).await?);
    assert!(pg.get_skill("private").await?.is_none());
    assert_eq!(pg.list_team_bundles(t, 10, 0).await?.1, 0);
    assert!(pg
        .create_team_join_code(t, "abc", &[13; 32], None, None, None, now)
        .await
        .is_err());
    for sql in ["SELECT gateway_disabled FROM team_memberships WHERE team_id=$1","SELECT status='disabled' FROM console_accounts WHERE team_id=$1","SELECT revoked_at IS NOT NULL FROM invites WHERE team_id=$1 AND value='unused@example.org'","SELECT icon_mode='none' AND NOT EXISTS(SELECT FROM team_icon_assets WHERE team_id=$1) FROM teams WHERE id=$1"]{assert!(sqlx::query_scalar::<_,bool>(sql).bind(t).fetch_one(p).await?);}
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
        S::NOT_FOUND
    );
    for query in ["", "?include_archived=true", "?include_deleted=true"] {
        let teams = body(
            call(
                &app,
                "GET",
                &format!("/api/admin/teams{query}"),
                &admin,
                "",
                Value::Null,
            )
            .await,
        )
        .await;
        assert_eq!(
            teams
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["id"] == t.to_string()),
            query.contains("deleted")
        );
    }
    for status in [S::OK, S::CONFLICT] {
        assert_eq!(
            call(
                &app,
                "PUT",
                "/api/admin/pending",
                &admin,
                &csrf,
                json!({"id":pending,"release":true})
            )
            .await
            .status(),
            status
        );
    }
    for fmt in ["csv", "xlsx"] {
        assert_eq!(
            call(
                &app,
                "GET",
                &format!("{}&format={fmt}", bills(t)),
                &admin,
                "",
                Value::Null
            )
            .await
            .status(),
            S::OK
        );
    }

    assert_eq!(
        body(first).await,
        body(call(&app, "POST", &del, &admin, &csrf, confirm).await).await
    );
    assert_eq!(
        call(
            &app,
            "PATCH",
            &path,
            &admin,
            &csrf,
            json!({"archived":false})
        )
        .await
        .status(),
        S::NOT_FOUND
    );
    assert_eq!(
        body(call(&app, "GET", &bills(t), &admin, "", Value::Null).await).await,
        data
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM console_audit_log WHERE action='team.delete'"
        )
        .fetch_one(p)
        .await?,
        1
    );
    for sql in [
        "UPDATE teams SET deleted_at=NULL,deleted_by=NULL WHERE id=$1",
        "DELETE FROM teams WHERE id=$1",
    ] {
        assert!(sqlx::query(sql).bind(t).execute(p).await.is_err());
    }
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
    // Expiry selection: explicit expires_at, validation, permanent codes, and redemption.
    let future = chrono::Utc::now() + chrono::Duration::hours(24);
    req!("POST",&codes,{"expires_in_hours":1,"expires_at":future.to_rfc3339()},400);
    req!("POST",&codes,{"expires_at":"2001-01-01T00:00:00Z"},400);
    let timed =
        req!("POST",&codes,{"max_uses":1,"expires_at":future.to_rfc3339(),"note":"timed"},200);
    let stored: chrono::DateTime<chrono::Utc> = timed["expires_at"].as_str().unwrap().parse()?;
    assert!((stored - future).num_seconds().abs() <= 1);
    let permanent = req!("POST",&codes,{"max_uses":null,"note":"forever"},200);
    assert!(permanent["expires_at"].is_null());
    let hash_of = |code: &str| {
        let normalized = hub::teams::normalize_team_code(code).unwrap();
        hub::teams::hash_team_code(&[14; 32], &normalized)
    };
    h.invite("join-timed@example.com").await;
    let jg = h.email_login("join-timed@example.com").await;
    let joiner = jg["user"]["id"].as_str().unwrap().parse::<Uuid>()?;
    assert!(matches!(
        h.store
            .join_team_by_code(
                joiner,
                &hash_of(timed["code"].as_str().unwrap()),
                chrono::Utc::now()
            )
            .await?,
        hub::store::JoinTeamOutcome::Joined(_)
    ));
    h.invite("join-permanent@example.com").await;
    let pg2 = h.email_login("join-permanent@example.com").await;
    let joiner2 = pg2["user"]["id"].as_str().unwrap().parse::<Uuid>()?;
    assert!(matches!(
        h.store
            .join_team_by_code(
                joiner2,
                &hash_of(permanent["code"].as_str().unwrap()),
                chrono::Utc::now()
            )
            .await?,
        hub::store::JoinTeamOutcome::Joined(_)
    ));
    let expired = req!("POST",&codes,{"expires_in_hours":1,"note":"expires"},200);
    let expired_id: Uuid = expired["id"].as_str().unwrap().parse()?;
    sqlx::query("UPDATE team_join_codes SET expires_at=now()-interval '1 minute' WHERE id=$1")
        .bind(expired_id)
        .execute(p)
        .await?;
    h.invite("join-expired@example.com").await;
    let eg = h.email_login("join-expired@example.com").await;
    let expired_user = eg["user"]["id"].as_str().unwrap().parse::<Uuid>()?;
    assert!(matches!(
        h.store
            .join_team_by_code(
                expired_user,
                &hash_of(expired["code"].as_str().unwrap()),
                chrono::Utc::now()
            )
            .await?,
        hub::store::JoinTeamOutcome::InvalidCode
    ));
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

// Use a private schema so fault injection cannot affect concurrent suites.
async fn deletion_db() -> anyhow::Result<(PgStore, PgStore, String)> {
    let url = std::env::var("HUB_TEST_DATABASE_URL")?;
    let root = PgStore::connect(&url, 2).await?;
    let schema = format!("deletion_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(root.pool())
        .await?;
    let sep = if url.contains('?') { "&" } else { "?" };
    let db = PgStore::connect(&format!("{url}{sep}options=-c%20search_path%3D{schema}"), 8).await?;
    Ok((root, db, schema))
}

#[tokio::test]
async fn upgrade_preserves_existing_finance_and_restricts_both_keys() -> anyhow::Result<()> {
    let (root, db, schema) = deletion_db().await?;
    let p = db.pool();
    let mut old = sqlx::migrate!("./migrations");
    old.migrations.to_mut().retain(|m| m.version <= 15);
    old.run(p).await?;
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO teams(id,slug,name,speech_daily_minutes,speech_monthly_minutes) VALUES($1,'existing','Existing',0,0)").bind(id).execute(p).await?;
    sqlx::query("INSERT INTO llm_usage_daily(team_id,user_id,usage_day,model_id,cost_micro_cny) VALUES($1,gen_random_uuid(),current_date,'test',777)").bind(id).execute(p).await?;
    db.migrate().await?;
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM pg_constraint WHERE conrelid IN ('llm_intents'::regclass,'llm_usage_daily'::regclass) AND confrelid='teams'::regclass AND confdeltype='r' AND convalidated").fetch_one(p).await?,2);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT cost_micro_cny FROM llm_usage_daily WHERE team_id=$1")
            .bind(id)
            .fetch_one(p)
            .await?,
        777
    );
    assert!(sqlx::query("TRUNCATE teams CASCADE")
        .execute(p)
        .await
        .is_err());
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(root.pool())
        .await?;
    Ok(())
}

#[tokio::test]
async fn delete_rolls_back_on_audit_failure_and_serializes_login_and_issue() -> anyhow::Result<()> {
    let (root, db, schema) = deletion_db().await?;
    db.migrate().await?;
    let p = db.pool();
    let t = db
        .create_team("unused", "Unused", 0, 0, chrono::Utc::now())
        .await?
        .unwrap()
        .id;
    console::create(p, "root", None, PW).await?;
    console::create(p, "reader", Some(t), PW).await?;
    let app = console::router_with_pepper(
        p.clone(),
        MasterKey::from_bytes([33; 32], None),
        None,
        Some(vec![44; 32]),
    )?;
    let (admin, csrf) = login(&app, "root").await;
    let path = format!("/api/admin/teams/{t}/delete");
    let delete = || {
        call(
            &app,
            "POST",
            &path,
            &admin,
            &csrf,
            json!({"confirm_slug":"unused"}),
        )
    };
    sqlx::query(
        "ALTER TABLE console_audit_log ADD CONSTRAINT fail_delete CHECK(action<>'team.delete')",
    )
    .execute(p)
    .await?;
    assert!(delete().await.status().is_server_error());
    assert!(db.get_team(t).await?.is_some());
    sqlx::query("ALTER TABLE console_audit_log DROP CONSTRAINT fail_delete")
        .execute(p)
        .await?;
    let (reader, _) = login(&app, "reader").await;
    let codes = format!("/api/admin/teams/{t}/codes");
    let (deleted, again, issued, logged) = tokio::join!(
        delete(),
        delete(),
        call(&app, "POST", &codes, &admin, &csrf, json!({})),
        call(
            &app,
            "POST",
            "/api/login",
            "",
            "login",
            json!({"username":"reader","password":PW})
        )
    );
    assert_eq!(deleted.status(), S::OK);
    assert_eq!(again.status(), S::OK);
    assert!(matches!(issued.status(), S::OK | S::NOT_FOUND));
    assert!(matches!(logged.status(), S::OK | S::UNAUTHORIZED));
    assert_eq!(
        call(&app, "GET", "/api/session", &reader, "", Value::Null)
            .await
            .status(),
        S::UNAUTHORIZED
    );
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM console_sessions s JOIN console_accounts a ON a.id=s.account_id WHERE team_id=$1").bind(t).fetch_one(p).await?,0);
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM team_join_codes WHERE team_id=$1 AND revoked_at IS NULL"
        )
        .bind(t)
        .fetch_one(p)
        .await?,
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM console_audit_log WHERE action='team.delete'"
        )
        .fetch_one(p)
        .await?,
        1
    );
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(root.pool())
        .await?;
    Ok(())
}
