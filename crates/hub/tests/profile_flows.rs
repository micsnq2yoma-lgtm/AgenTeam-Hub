//! Profile (display name, avatar) and stable client ids, end to end with the
//! in-memory store. No network, database or credentials.

mod common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::{Harness, Resp, IP};
use serde_json::{json, Value};

const EMAIL: &str = "alice@example.com";
const CLIENT: &str = "6f1c2b9e-3d4a-4f5b-8c7d-0e1f2a3b4c5d";

/// Smallest valid-looking WebP header (Hub checks the magic, not the image).
fn webp(len: usize) -> Vec<u8> {
    let mut v = b"RIFF\0\0\0\0WEBPVP8 ".to_vec();
    v.resize(len.max(v.len()), 0);
    v
}

async fn login_with_client(h: &Harness, client_id: Option<&str>) -> Value {
    let r = h.email_send(EMAIL).await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    let code = h.mail.last_code(EMAIL).unwrap();
    let mut device = json!({ "name": "Laptop", "platform": "windows" });
    if let Some(id) = client_id {
        device["client_id"] = json!(id);
    }
    let r = h
        .post(
            "/v1/auth/email/verify",
            json!({ "email": EMAIL, "code": code, "device": device }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    h.advance(61);
    r.body
}

async fn put_avatar(h: &Harness, token: &str, content_type: &str, bytes: Vec<u8>) -> Resp {
    let req = Request::builder()
        .method(Method::PUT)
        .uri("/v1/me/avatar")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", content_type)
        .body(Body::from(bytes))
        .unwrap();
    h.raw(req, IP).await
}

#[tokio::test]
async fn grant_and_me_always_carry_profile_fields() {
    let h = Harness::new();
    h.invite(EMAIL).await;
    let g = h.email_login(EMAIL).await;
    assert_eq!(g["user"]["display_name"], Value::Null);
    assert_eq!(g["user"]["avatar"], Value::Null);
    let me = h.get("/v1/me", g["access_token"].as_str().unwrap()).await;
    assert!(me.body["user"]
        .as_object()
        .unwrap()
        .contains_key("display_name"));
    assert!(me.body["user"].as_object().unwrap().contains_key("avatar"));
}

#[tokio::test]
async fn display_name_is_trimmed_validated_and_clearable() {
    let h = Harness::new();
    h.invite(EMAIL).await;
    let g = h.email_login(EMAIL).await;
    let token = g["access_token"].as_str().unwrap();
    let patch = |body: Value| h.call(Method::PATCH, "/v1/me", Some(body), Some(token), IP);

    let r = patch(json!({ "display_name": "  爱丽丝  " })).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["user"]["display_name"], "爱丽丝");

    let r = patch(json!({ "display_name": "x".repeat(33) })).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.code(), "invalid_profile");
    let r = patch(json!({ "display_name": "a\u{0007}b" })).await;
    assert_eq!(r.code(), "invalid_profile");
    let r = patch(json!({ "display_name": "ok", "avatar": null })).await;
    assert_eq!(r.code(), "invalid_request");
    let r = patch(json!({})).await;
    assert_eq!(r.code(), "invalid_request", "display_name key is required");

    let r = patch(json!({ "display_name": "   " })).await;
    assert_eq!(r.body["user"]["display_name"], Value::Null);
    let r = patch(json!({ "display_name": "Bob" })).await;
    assert_eq!(r.body["user"]["display_name"], "Bob");
    let r = patch(json!({ "display_name": null })).await;
    assert_eq!(r.body["user"]["display_name"], Value::Null);

    let r = h
        .call(
            Method::PATCH,
            "/v1/me",
            Some(json!({ "display_name": "x" })),
            None,
            IP,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn avatar_round_trip_type_checks_and_size_limit() {
    let h = Harness::new();
    h.invite(EMAIL).await;
    let g = h.email_login(EMAIL).await;
    let token = g["access_token"].as_str().unwrap();

    let r = h.get("/v1/me/avatar", token).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    let bytes = webp(1024);
    let r = put_avatar(&h, token, "image/webp", bytes.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let sha = r.body["user"]["avatar"]["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(sha.len(), 64);
    assert!(sha
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

    let req = Request::builder()
        .method(Method::GET)
        .uri("/v1/me/avatar")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let r = h.raw(req, IP).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["content-type"], "image/webp");

    // Bytes must match the declared type.
    let r = put_avatar(&h, token, "image/png", webp(64)).await;
    assert_eq!(r.code(), "invalid_avatar");
    let r = put_avatar(&h, token, "image/gif", b"GIF89a".to_vec()).await;
    assert_eq!(r.code(), "invalid_avatar");
    let png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0].to_vec();
    let r = put_avatar(&h, token, "image/png", png).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_ne!(
        r.body["user"]["avatar"]["sha256"], sha,
        "new bytes, new hash"
    );

    // 256 KiB is accepted; one byte more is not.
    let r = put_avatar(&h, token, "image/webp", webp(256 * 1024)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let r = put_avatar(&h, token, "image/webp", webp(256 * 1024 + 1)).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(r.code(), "payload_too_large");

    let r = h
        .call(Method::DELETE, "/v1/me/avatar", None, Some(token), IP)
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["user"]["avatar"], Value::Null);
    let r = h
        .call(Method::DELETE, "/v1/me/avatar", None, Some(token), IP)
        .await;
    assert_eq!(r.status, StatusCode::OK, "idempotent");
}

#[tokio::test]
async fn same_client_id_keeps_one_active_device_and_signs_out_the_old_one() {
    let h = Harness::new();
    h.invite(EMAIL).await;
    let first = login_with_client(&h, Some(CLIENT)).await;
    let second = login_with_client(&h, Some(CLIENT)).await;
    assert_ne!(
        first["device"]["id"], second["device"]["id"],
        "ids are never reused"
    );

    let old = h
        .get("/v1/me", first["access_token"].as_str().unwrap())
        .await;
    assert_eq!(
        old.status,
        StatusCode::UNAUTHORIZED,
        "superseded device is signed out"
    );
    let r = h
        .post(
            "/v1/auth/refresh",
            json!({ "refresh_token": first["refresh_token"] }),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    let token = second["access_token"].as_str().unwrap();
    let devices = h.get("/v1/devices", token).await.body["devices"].clone();
    let active: Vec<_> = devices
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["revoked"] == false)
        .collect();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0]["id"], second["device"]["id"]);
}

#[tokio::test]
async fn other_clients_and_legacy_logins_are_untouched() {
    let h = Harness::new();
    h.invite(EMAIL).await;
    let legacy = login_with_client(&h, None).await;
    let other = login_with_client(&h, Some("11111111-2222-4333-8444-555555555555")).await;
    let mine = login_with_client(&h, Some(CLIENT)).await;
    let again = login_with_client(&h, None).await;
    for g in [&legacy, &other, &mine, &again] {
        let r = h.get("/v1/me", g["access_token"].as_str().unwrap()).await;
        assert_eq!(r.status, StatusCode::OK);
    }
}

#[tokio::test]
async fn malformed_client_id_is_an_invalid_device() {
    let h = Harness::new();
    h.invite(EMAIL).await;
    let r = h.email_send(EMAIL).await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    let code = h.mail.last_code(EMAIL).unwrap();
    let r = h
        .post(
            "/v1/auth/email/verify",
            json!({ "email": EMAIL, "code": code,
                    "device": { "name": "Laptop", "platform": "windows", "client_id": "nope" } }),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.code(), "invalid_device");
}
