mod common;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use common::{device, Harness, IP};
use hub::clock::Clock;
use hub::identity::Identifier;
use serde_json::{json, Value};
use uuid::Uuid;

async fn call_with_ua(
    h: &Harness,
    method: Method,
    path: &str,
    body: Option<Value>,
    bearer: Option<&str>,
    user_agent: Option<&str>,
) -> common::Resp {
    let mut b = Request::builder().method(method).uri(path);
    if let Some(t) = bearer {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    if let Some(ua) = user_agent {
        b = b.header(header::USER_AGENT, ua);
    }
    let req = match body {
        Some(v) => b
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    h.raw(req, IP).await
}

#[tokio::test]
async fn tracks_throttles_and_protects_device_app_version_across_routes() {
    let h = Harness::new();
    h.invite("ver@example.com").await;

    // 1. Login without User-Agent leaves app_version as None.
    let grant = h.email_login("ver@example.com").await;
    let access = grant["tokens"]["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let refresh = grant["tokens"]["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();
    let device_id = Uuid::parse_str(grant["device"]["id"].as_str().unwrap()).unwrap();

    let dev = h.store.get_device(device_id).await.unwrap().unwrap();
    assert_eq!(dev.app_version, None);
    assert_eq!(dev.app_version_updated_at, None);

    // 2. First authenticated request with valid AgenTeam UA records version immediately.
    let t_first = h.clock.now();
    let resp = call_with_ua(
        &h,
        Method::GET,
        "/v1/me/llm-catalog",
        None,
        Some(&access),
        Some("AgenTeam/0.8.19 (windows-x86_64)"),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK, "{:?}", resp.body);
    let dev = h.store.get_device(device_id).await.unwrap().unwrap();
    assert_eq!(dev.app_version.as_deref(), Some("0.8.19"));
    assert_eq!(dev.app_version_updated_at, Some(t_first));

    // 3. Same version within the 6-hour refresh interval does not rewrite app_version_updated_at.
    h.advance(10 * 60);
    let resp = call_with_ua(
        &h,
        Method::GET,
        "/v1/me",
        None,
        Some(&access),
        Some("AgenTeam/0.8.19 (windows-x86_64)"),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK, "{:?}", resp.body);
    let dev = h.store.get_device(device_id).await.unwrap().unwrap();
    assert_eq!(dev.app_version.as_deref(), Some("0.8.19"));
    assert_eq!(dev.app_version_updated_at, Some(t_first));

    // 4. Malformed / non-AgenTeam / missing User-Agent never fails requests and never overwrites.
    for bad_ua in [
        None,
        Some("curl/8.7.1"),
        Some("AgenTeam/0.8"),
        Some("AgenTeam/0.8.19;DROP"),
        Some("AgenTeam/0.8.19-abcdefghijklmnopqrstuvwxyz"),
    ] {
        let resp = call_with_ua(&h, Method::GET, "/v1/me", None, Some(&access), bad_ua).await;
        assert_eq!(
            resp.status,
            StatusCode::OK,
            "ua={bad_ua:?} body={:?}",
            resp.body
        );
    }
    let dev = h.store.get_device(device_id).await.unwrap().unwrap();
    assert_eq!(dev.app_version.as_deref(), Some("0.8.19"));
    assert_eq!(dev.app_version_updated_at, Some(t_first));

    // 5. Version upgrade updates immediately even within the refresh interval.
    h.advance(5);
    let t_upgrade = h.clock.now();
    let resp = call_with_ua(
        &h,
        Method::GET,
        "/v1/me",
        None,
        Some(&access),
        Some("AgenTeam/0.8.20-beta.1 (windows-x86_64)"),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK, "{:?}", resp.body);
    let dev = h.store.get_device(device_id).await.unwrap().unwrap();
    assert_eq!(dev.app_version.as_deref(), Some("0.8.20-beta.1"));
    assert_eq!(dev.app_version_updated_at, Some(t_upgrade));

    // 6. After exceeding the 6-hour interval, refresh updates app_version_updated_at for same version,
    //    and a subsequent refresh with a newer version updates app_version as well.
    h.advance(6 * 3600);
    let t_refreshed = h.clock.now();
    let resp = call_with_ua(
        &h,
        Method::POST,
        "/v1/auth/refresh",
        Some(json!({ "refresh_token": refresh })),
        None,
        Some("AgenTeam/0.8.20-beta.1 (windows-x86_64)"),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK, "{:?}", resp.body);
    let refresh2 = resp.body["refresh_token"].as_str().unwrap().to_string();
    let dev = h.store.get_device(device_id).await.unwrap().unwrap();
    assert_eq!(dev.app_version.as_deref(), Some("0.8.20-beta.1"));
    assert_eq!(dev.app_version_updated_at, Some(t_refreshed));

    h.advance(30);
    let t_refresh_upgrade = h.clock.now();
    let resp = call_with_ua(
        &h,
        Method::POST,
        "/v1/auth/refresh",
        Some(json!({ "refresh_token": refresh2 })),
        None,
        Some("AgenTeam/0.8.21 (macos-aarch64)"),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK, "{:?}", resp.body);
    let dev = h.store.get_device(device_id).await.unwrap().unwrap();
    assert_eq!(dev.app_version.as_deref(), Some("0.8.21"));
    assert_eq!(dev.app_version_updated_at, Some(t_refresh_upgrade));
}

#[tokio::test]
async fn login_with_valid_user_agent_records_initial_app_version() {
    let h = Harness::new();
    h.invite("login-ua@example.com").await;

    let r = h.email_send("login-ua@example.com").await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.body);
    let normalized = Identifier::email("login-ua@example.com").unwrap();
    let code = h.mail.last_code(normalized.value()).expect("code sent");

    let t_login = h.clock.now();
    let resp = call_with_ua(
        &h,
        Method::POST,
        "/v1/auth/email/verify",
        Some(json!({
            "email": "login-ua@example.com",
            "code": code,
            "device": device("Desktop-UA"),
        })),
        None,
        Some("AgenTeam/0.8.19 (windows-x86_64)"),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK, "{:?}", resp.body);
    let device_id = Uuid::parse_str(resp.body["device"]["id"].as_str().unwrap()).unwrap();

    let dev = h.store.get_device(device_id).await.unwrap().unwrap();
    assert_eq!(dev.app_version.as_deref(), Some("0.8.19"));
    assert_eq!(dev.app_version_updated_at, Some(t_login));
}
