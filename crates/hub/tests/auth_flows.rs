//! End-to-end API behaviour with the in-memory store, fake SMS/mail and a manual
//! clock. No network, database or credentials.

mod common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::{device, wrong_code, Harness, IP};
use hub::identity::Identifier;
use hub::service::AuthPolicy;
use hub::store::{MemoryStore, Store};
use serde_json::json;
use std::sync::Arc;

const EMAIL: &str = "alice@example.com";
const PHONE: &str = "13812345678";

// ------------------------------------------------------------- invite gating

#[tokio::test]
async fn email_first_login_creates_account_only_from_invite() {
    let h = Harness::new();
    h.invite(EMAIL).await;

    let g = h.email_login("Alice@Example.com").await; // normalized
    assert_eq!(g["new_account"], true);
    assert_eq!(g["token_type"], "Bearer");
    assert!(g["access_token"].as_str().unwrap().starts_with("at_"));
    assert!(g["refresh_token"].as_str().unwrap().starts_with("rt_"));
    assert_eq!(g["access_expires_in"], 3600);
    assert_eq!(g["refresh_expires_in"], 2_592_000);
    assert_eq!(g["device"]["name"], "Laptop");
    assert_eq!(g["device"]["current"], true);
    let user_id = g["user"]["id"].clone();

    // Invite is consumed; a second login reuses the account.
    let invites = h.store.list_invites().await.unwrap();
    assert!(invites[0].used_at.is_some());
    let g2 = h.email_login(EMAIL).await;
    assert_eq!(g2["new_account"], false);
    assert_eq!(g2["user"]["id"], user_id);
    assert_ne!(g2["device"]["id"], g["device"]["id"]);

    let me = h.get("/v1/me", g2["access_token"].as_str().unwrap()).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body["user"]["id"], user_id);
    assert_eq!(me.body["device_id"], g2["device"]["id"]);
    assert_eq!(
        me.body["identities"],
        json!([{ "kind": "email", "value": EMAIL, "verified": true }])
    );
}

#[tokio::test]
async fn email_to_uninvited_address_is_not_sent_and_cannot_verify() {
    let h = Harness::new();
    let r = h.email_send("bob@example.com").await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    assert!(
        h.mail.last_code("bob@example.com").is_none(),
        "no login mail to strangers"
    );
    let r = h.email_verify("bob@example.com", "123456").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.code(), "invalid_code");
    let id = Identifier::email("bob@example.com").unwrap();
    assert!(h.store.find_identity(&id).await.unwrap().is_none());
}

#[tokio::test]
async fn ungated_email_rejects_uninvited_only_after_proving_ownership() {
    let h = Harness::with_policy(AuthPolicy {
        email_require_eligible_before_send: false,
        ..AuthPolicy::default()
    });
    let r = h.email_send("bob@example.com").await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    let code = h.mail.last_code("bob@example.com").unwrap();
    let r = h.email_verify("bob@example.com", &code).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.code(), "not_invited");
    let id = Identifier::email("bob@example.com").unwrap();
    assert!(h.store.find_identity(&id).await.unwrap().is_none());
}

#[tokio::test]
async fn revoked_invite_no_longer_admits() {
    let h = Harness::new();
    h.invite(EMAIL).await;
    h.email_send(EMAIL).await;
    let code = h.mail.last_code(EMAIL).unwrap();
    // Revoked after the code was delivered: proof of ownership still cannot admit.
    let id = Identifier::email(EMAIL).unwrap();
    assert!(h
        .store
        .revoke_invite(&id, chrono::Utc::now())
        .await
        .unwrap());
    assert_eq!(h.email_verify(EMAIL, &code).await.code(), "not_invited");
    // And a revoked invite no longer receives new codes.
    h.advance(61);
    h.email_send(EMAIL).await;
    assert_eq!(h.mail.sent_count(), 1);
}

#[tokio::test]
async fn send_responses_do_not_reveal_invite_status() {
    let h = Harness::new();
    h.invite(EMAIL).await;
    h.invite(PHONE).await;
    let a = h.email_send(EMAIL).await;
    let b = h.email_send("stranger@example.com").await;
    assert_eq!((a.status, &a.body), (b.status, &b.body));
    let a = h.sms_send(PHONE).await;
    let b = h.sms_send("13900000000").await;
    assert_eq!((a.status, &a.body), (b.status, &b.body));
    assert_eq!(
        a.body,
        json!({ "cooldown_seconds": 60, "expires_in_seconds": 300 })
    );
    // Same cooldown for both, too.
    let a = h.sms_send(PHONE).await;
    let b = h.sms_send("13900000000").await;
    assert_eq!(a.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!((a.status, a.code()), (b.status, b.code()));
}

// ------------------------------------------------------------------- SMS

#[tokio::test]
async fn sms_happy_path_with_normalization() {
    let h = Harness::new();
    h.invite("+86 138-1234-5678").await;
    let r = h.sms_send("8613812345678").await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    assert_eq!(h.sms.sent(), vec!["+8613812345678".to_string()]);
    let phone = Identifier::phone(PHONE).unwrap();
    let code = h.sms.code_for(&phone).unwrap();
    let r = h.sms_verify("+8613812345678", &code).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["new_account"], true);
    let me = h
        .get("/v1/me", r.body["access_token"].as_str().unwrap())
        .await;
    assert_eq!(me.body["identities"][0]["value"], "+8613812345678");
    assert_eq!(me.body["identities"][0]["kind"], "phone");
}

#[tokio::test]
async fn sms_to_uninvited_number_is_not_sent_and_cannot_verify() {
    let h = Harness::new();
    let r = h.sms_send(PHONE).await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    assert!(h.sms.sent().is_empty(), "no paid SMS for unknown numbers");
    let r = h.sms_verify(PHONE, "123456").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.code(), "invalid_code");
}

#[tokio::test]
async fn sms_rejects_non_mainland_and_malformed_numbers() {
    let h = Harness::new();
    let r = h.sms_send("+14155552671").await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_REQUEST, "unsupported_phone_region")
    );
    let r = h.sms_send("12345").await;
    assert_eq!(r.code(), "invalid_phone");
}

#[tokio::test]
async fn sms_provider_outage_on_check_is_upstream_error_and_never_locks_out() {
    let h = Harness::new();
    h.invite(PHONE).await;
    h.sms_send(PHONE).await;
    let code = h.sms.code_for(&Identifier::phone(PHONE).unwrap()).unwrap();
    // An account problem (arrears, throttling) must not look like user error, and
    // more attempts than the lockout limit must not lock the member out.
    h.sms.set_fail_checks(true);
    for _ in 0..7 {
        let r = h.sms_verify(PHONE, &code).await;
        assert_eq!(r.code(), "upstream_unavailable");
    }
    h.sms.set_fail_checks(false);
    let r = h.sms_verify(PHONE, &code).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

#[tokio::test]
async fn sms_wrong_code_then_lockout_then_recovery() {
    let h = Harness::new();
    h.invite(PHONE).await;
    h.sms_send(PHONE).await;
    let code = h.sms.code_for(&Identifier::phone(PHONE).unwrap()).unwrap();
    for _ in 0..5 {
        let r = h.sms_verify(PHONE, &wrong_code(&code)).await;
        assert_eq!(r.code(), "invalid_code");
    }
    // Locked: even the right code is refused without reaching the provider.
    let r = h.sms_verify(PHONE, &code).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.code(), "too_many_attempts");
    let retry: u64 = r.headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!(retry > 0 && retry <= 900);
    assert_eq!(r.body["error"]["retry_after_seconds"], retry);
    h.advance(901);
    let r = h.sms_verify(PHONE, &code).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

#[tokio::test]
async fn sms_provider_failure_is_upstream_error() {
    let h = Harness::new();
    h.invite(PHONE).await;
    h.sms.set_fail_sends(true);
    let r = h.sms_send(PHONE).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_GATEWAY, "upstream_unavailable")
    );
}

#[tokio::test]
async fn global_sms_budget_caps_real_sends() {
    let h = Harness::with_policy(AuthPolicy {
        sms_global_daily_cap: 2,
        ..AuthPolicy::default()
    });
    for p in ["13800000001", "13800000002", "13800000003"] {
        h.invite(p).await;
    }
    assert_eq!(h.sms_send("13800000001").await.status, StatusCode::ACCEPTED);
    assert_eq!(h.sms_send("13800000002").await.status, StatusCode::ACCEPTED);
    let r = h.sms_send("13800000003").await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::TOO_MANY_REQUESTS, "rate_limited")
    );
    assert_eq!(h.sms.sent().len(), 2);
}

// ----------------------------------------------------------------- email

#[tokio::test]
async fn email_code_is_stored_only_as_salted_hash() {
    let mem = Arc::new(MemoryStore::new());
    let h = Harness::with(mem.clone(), AuthPolicy::default());
    h.invite(EMAIL).await;
    h.invite("carol@example.com").await;
    h.email_send(EMAIL).await;
    let code = h.mail.last_code(EMAIL).unwrap();
    let rec = mem.email_code_snapshot(EMAIL).unwrap();
    assert_eq!(rec.salt.len(), 16);
    assert_eq!(rec.code_hash.len(), 32);
    assert!(!rec
        .code_hash
        .windows(code.len())
        .any(|w| w == code.as_bytes()));
    assert_eq!(
        rec.expires_at - rec.created_at,
        chrono::Duration::minutes(10)
    );
    // Same code to another address hashes differently (salt + address bound).
    h.email_send("carol@example.com").await;
    let other = mem.email_code_snapshot("carol@example.com").unwrap();
    assert_ne!(rec.code_hash, other.code_hash);
}

#[tokio::test]
async fn email_code_expires_after_ten_minutes() {
    let h = Harness::new();
    h.invite(EMAIL).await;
    h.email_send(EMAIL).await;
    let code = h.mail.last_code(EMAIL).unwrap();
    h.advance(601);
    let r = h.email_verify(EMAIL, &code).await;
    assert_eq!(r.code(), "invalid_code");
}

#[tokio::test]
async fn email_code_dies_after_five_attempts() {
    // Raise the per-identifier lockout so the per-code limit is what trips.
    let mem = Arc::new(MemoryStore::new());
    let h = Harness::with(
        mem.clone(),
        AuthPolicy {
            verify_fail_limit: 100,
            ..AuthPolicy::default()
        },
    );
    h.invite(EMAIL).await;
    h.email_send(EMAIL).await;
    let code = h.mail.last_code(EMAIL).unwrap();
    for _ in 0..5 {
        assert_eq!(
            h.email_verify(EMAIL, &wrong_code(&code)).await.code(),
            "invalid_code"
        );
    }
    let r = h.email_verify(EMAIL, &code).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::TOO_MANY_REQUESTS, "too_many_attempts")
    );
    assert!(mem.email_code_snapshot(EMAIL).is_none(), "code burned");
    assert_eq!(h.email_verify(EMAIL, &code).await.code(), "invalid_code");
}

#[tokio::test]
async fn email_correct_code_on_fifth_attempt_still_works() {
    let h = Harness::new();
    h.invite(EMAIL).await;
    h.email_send(EMAIL).await;
    let code = h.mail.last_code(EMAIL).unwrap();
    for _ in 0..4 {
        h.email_verify(EMAIL, &wrong_code(&code)).await;
    }
    assert_eq!(h.email_verify(EMAIL, &code).await.status, StatusCode::OK);
    // Single use.
    assert_eq!(h.email_verify(EMAIL, &code).await.code(), "invalid_code");
}

#[tokio::test]
async fn new_email_code_replaces_previous_one() {
    let h = Harness::new();
    h.invite(EMAIL).await;
    h.email_send(EMAIL).await;
    let first = h.mail.last_code(EMAIL).unwrap();
    h.advance(61);
    h.email_send(EMAIL).await;
    let second = h.mail.last_code(EMAIL).unwrap();
    if first != second {
        assert_eq!(h.email_verify(EMAIL, &first).await.code(), "invalid_code");
    }
    assert_eq!(h.email_verify(EMAIL, &second).await.status, StatusCode::OK);
}

#[tokio::test]
async fn mail_failure_is_upstream_error_and_leaves_no_code() {
    let mem = Arc::new(MemoryStore::new());
    let h = Harness::with(mem.clone(), AuthPolicy::default());
    h.invite(EMAIL).await;
    h.mail.set_fail(true);
    let r = h.email_send(EMAIL).await;
    assert_eq!(r.code(), "upstream_unavailable");
    assert!(mem.email_code_snapshot(EMAIL).is_none());
}

// ------------------------------------------------------------ rate limits

#[tokio::test]
async fn same_identifier_cooldown_is_sixty_seconds() {
    let h = Harness::new();
    assert_eq!(h.email_send(EMAIL).await.status, StatusCode::ACCEPTED);
    let r = h.email_send(EMAIL).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::TOO_MANY_REQUESTS, "rate_limited")
    );
    assert_eq!(r.headers["retry-after"], "60");
    h.advance(30);
    assert_eq!(h.email_send(EMAIL).await.headers["retry-after"], "30");
    h.advance(31);
    assert_eq!(h.email_send(EMAIL).await.status, StatusCode::ACCEPTED);
    // Cooldown is per identifier.
    assert_eq!(
        h.email_send("dave@example.com").await.status,
        StatusCode::ACCEPTED
    );
}

#[tokio::test]
async fn same_identifier_daily_cap() {
    let h = Harness::new(); // cap 10 / 24 h
    for i in 0..10 {
        assert_eq!(
            h.email_send(EMAIL).await.status,
            StatusCode::ACCEPTED,
            "send {i}"
        );
        h.advance(61 * 6); // stays under the per-IP hourly cap of 30
    }
    let r = h.email_send(EMAIL).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::TOO_MANY_REQUESTS, "rate_limited")
    );
    h.advance(86_400);
    assert_eq!(h.email_send(EMAIL).await.status, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn per_ip_hourly_send_cap() {
    let h = Harness::with_policy(AuthPolicy {
        ip_send_hourly_cap: 3,
        ..AuthPolicy::default()
    });
    for i in 0..3 {
        let r = h.email_send(&format!("u{i}@example.com")).await;
        assert_eq!(r.status, StatusCode::ACCEPTED);
    }
    let r = h.email_send("u9@example.com").await;
    assert_eq!(r.code(), "rate_limited");
    // Another IP is unaffected.
    let r = h
        .call(
            Method::POST,
            "/v1/auth/email/send",
            Some(json!({ "email": "u9@example.com" })),
            None,
            "198.51.100.1",
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    h.advance(3601);
    assert_eq!(
        h.email_send("u8@example.com").await.status,
        StatusCode::ACCEPTED
    );
}

#[tokio::test]
async fn per_ip_hourly_verify_cap() {
    let h = Harness::with_policy(AuthPolicy {
        ip_verify_hourly_cap: 2,
        ..AuthPolicy::default()
    });
    h.email_verify("a@example.com", "000000").await;
    h.email_verify("b@example.com", "000000").await;
    let r = h.email_verify("c@example.com", "000000").await;
    assert_eq!(r.code(), "rate_limited");
}

// ---------------------------------------------------------------- sessions

#[tokio::test]
async fn refresh_requires_bound_proof_and_same_key_without_family_revocation() {
    let h = Harness::new();
    h.invite(EMAIL).await;
    let g = h.bound_login(EMAIL).await;
    let rt = g["refresh_token"].as_str().unwrap();
    let key = "logical-key-00000001";
    assert_eq!(
        h.post("/v1/auth/refresh", json!({"refresh_token":rt}))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let a = h.signed_refresh(rt, key).await;
    assert_eq!(a.status, StatusCode::OK);
    assert_ne!(a.body["refresh_token"], g["refresh_token"]);
    assert_eq!(
        h.get("/v1/me", g["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        h.signed_refresh(rt, "logical-key-00000002").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        h.post("/v1/auth/refresh", json!({"refresh_token":rt}))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    h.advance(60);
    let b = h.signed_refresh(rt, key).await;
    assert_eq!(b.status, StatusCode::OK);
    assert_ne!(a.body["refresh_token"], b.body["refresh_token"]);
    assert_eq!(b.body["refresh_expires_in"], 30 * 86400 - 121);
    assert_eq!(
        h.get("/v1/me", a.body["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let c = h
        .signed_refresh(
            b.body["refresh_token"].as_str().unwrap(),
            "logical-key-00000003",
        )
        .await;
    assert_eq!(c.status, StatusCode::OK);
    let stale = h.signed_refresh(rt, key).await;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    assert_eq!(stale.code(), "refresh_version_conflict");
    assert_eq!(
        h.get("/v1/me", c.body["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn refresh_window_does_not_slide_or_revoke_other_devices() {
    let h = Harness::new();
    h.invite(EMAIL).await;
    let a = h.bound_login(EMAIL).await;
    let b = h.email_login(EMAIL).await;
    let rt = a["refresh_token"].as_str().unwrap();
    let key = "logical-key-00000001";
    assert_eq!(
        h.signed_refresh(b["refresh_token"].as_str().unwrap(), key)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(h.signed_refresh(rt, key).await.status, StatusCode::OK);
    h.advance(600);
    let recovered = h.signed_refresh(rt, key).await;
    assert_eq!(recovered.status, StatusCode::OK);
    h.advance(1);
    assert_eq!(
        h.signed_refresh(rt, key).await.status,
        StatusCode::UNAUTHORIZED
    );
    for grant in [&b, &recovered.body] {
        assert_eq!(
            h.get("/v1/me", grant["access_token"].as_str().unwrap())
                .await
                .status,
            StatusCode::OK
        );
    }
}

#[tokio::test]
async fn tokens_expire() {
    let h = Harness::new();
    h.invite(EMAIL).await;
    let g = h.email_login(EMAIL).await; // clock already +61 s
    let at = g["access_token"].as_str().unwrap();
    let rt = g["refresh_token"].as_str().unwrap();
    h.advance(3600 - 61 - 1);
    assert_eq!(h.get("/v1/me", at).await.status, StatusCode::OK);
    h.advance(2);
    let r = h.get("/v1/me", at).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::UNAUTHORIZED, "invalid_token")
    );
    h.advance(30 * 86_400);
    let r = h
        .post("/v1/auth/refresh", json!({ "refresh_token": rt }))
        .await;
    assert_eq!(r.code(), "invalid_token");
}

#[tokio::test]
async fn logout_revokes_device_and_all_its_tokens() {
    let h = Harness::new();
    h.invite(EMAIL).await;
    let g = h.email_login(EMAIL).await;
    let at = g["access_token"].as_str().unwrap();
    let r = h
        .call(Method::POST, "/v1/auth/logout", None, Some(at), IP)
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(h.get("/v1/me", at).await.status, StatusCode::UNAUTHORIZED);
    let r = h
        .post(
            "/v1/auth/refresh",
            json!({ "refresh_token": g["refresh_token"] }),
        )
        .await;
    assert_eq!(r.code(), "invalid_token");

    let g2 = h.email_login(EMAIL).await;
    let list = h
        .get("/v1/devices", g2["access_token"].as_str().unwrap())
        .await;
    let devices = list.body["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 2);
    let old = devices
        .iter()
        .find(|d| d["id"] == g["device"]["id"])
        .unwrap();
    assert_eq!(old["revoked"], true);
    assert_eq!(old["current"], false);
}

#[tokio::test]
async fn device_revoke_invalidates_that_device_only() {
    let h = Harness::new();
    h.invite(EMAIL).await;
    let a = h.email_login(EMAIL).await;
    let b = h.email_login(EMAIL).await;
    let at_a = a["access_token"].as_str().unwrap();
    let path = format!("/v1/devices/{}", b["device"]["id"].as_str().unwrap());
    let r = h.call(Method::DELETE, &path, None, Some(at_a), IP).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    // Idempotent.
    assert_eq!(
        h.call(Method::DELETE, &path, None, Some(at_a), IP)
            .await
            .status,
        StatusCode::NO_CONTENT
    );

    assert_eq!(
        h.get("/v1/me", b["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let r = h
        .post(
            "/v1/auth/refresh",
            json!({ "refresh_token": b["refresh_token"] }),
        )
        .await;
    assert_eq!(r.code(), "invalid_token");

    let list = h.get("/v1/devices", at_a).await;
    assert_eq!(list.status, StatusCode::OK);
    let devices = list.body["devices"].as_array().unwrap();
    // Newest first.
    assert_eq!(devices[0]["id"], b["device"]["id"]);
    assert_eq!(devices[0]["revoked"], true);
    assert_eq!(devices[1]["id"], a["device"]["id"]);
    assert_eq!(devices[1]["current"], true);
    assert_eq!(devices[1]["revoked"], false);
}

#[tokio::test]
async fn cannot_revoke_another_users_device() {
    let h = Harness::new();
    h.invite(EMAIL).await;
    h.invite("mallory@example.com").await;
    let a = h.email_login(EMAIL).await;
    let m = h.email_login("mallory@example.com").await;
    let path = format!("/v1/devices/{}", a["device"]["id"].as_str().unwrap());
    let r = h
        .call(Method::DELETE, &path, None, m["access_token"].as_str(), IP)
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::NOT_FOUND, "not_found"));
    let r = h
        .call(
            Method::DELETE,
            "/v1/devices/not-a-uuid",
            None,
            m["access_token"].as_str(),
            IP,
        )
        .await;
    assert_eq!(r.code(), "not_found");
    assert_eq!(
        h.get("/v1/me", a["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::OK
    );
}

// ------------------------------------------------------- request hygiene

#[tokio::test]
async fn malformed_requests_get_structured_errors() {
    let h = Harness::new();
    let r = h
        .post("/v1/auth/email/send", json!({ "email": EMAIL, "extra": 1 }))
        .await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_REQUEST, "invalid_request")
    );
    let r = h.post("/v1/auth/email/send", json!({})).await;
    assert_eq!(r.code(), "invalid_request");
    let r = h
        .post("/v1/auth/email/send", json!({ "email": "nope" }))
        .await;
    assert_eq!(r.code(), "invalid_email");
    let r = h
        .post(
            "/v1/auth/email/verify",
            json!({ "email": EMAIL, "code": "123456", "device": { "name": "x", "platform": "beos" } }),
        )
        .await;
    assert_eq!(r.code(), "invalid_device");
    let r = h
        .post(
            "/v1/auth/email/verify",
            json!({ "email": EMAIL, "code": "123456", "device": { "name": "a\u{0007}b", "platform": "linux" } }),
        )
        .await;
    assert_eq!(r.code(), "invalid_device");
    let r = h
        .post(
            "/v1/auth/sms/verify",
            json!({ "phone": PHONE, "code": "12", "device": device("x") }),
        )
        .await;
    assert_eq!(r.code(), "invalid_code");

    let big = "x".repeat(20 * 1024);
    let r = h.post("/v1/auth/email/send", json!({ "email": big })).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large")
    );

    let r = h.post("/v1/nope", json!({})).await;
    assert_eq!((r.status, r.code()), (StatusCode::NOT_FOUND, "not_found"));
}

#[tokio::test]
async fn bearer_endpoints_require_valid_token() {
    let h = Harness::new();
    let r = h.call(Method::GET, "/v1/me", None, None, IP).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::UNAUTHORIZED, "invalid_token")
    );
    for t in ["garbage", "at_unknown", "rt_wrongkind"] {
        assert_eq!(h.get("/v1/devices", t).await.code(), "invalid_token");
    }
    let r = h
        .post("/v1/auth/refresh", json!({ "refresh_token": "at_nope" }))
        .await;
    assert_eq!(r.code(), "invalid_token");
}

#[tokio::test]
async fn no_cors_headers_are_emitted() {
    let h = Harness::new();
    let req = Request::builder()
        .method(Method::OPTIONS)
        .uri("/v1/auth/email/send")
        .header("origin", "https://evil.example")
        .header("access-control-request-method", "POST")
        .body(Body::empty())
        .unwrap();
    let r = h.raw(req, IP).await;
    assert!(r.headers.get("access-control-allow-origin").is_none());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/email/send")
        .header("origin", "https://evil.example")
        .header("content-type", "application/json")
        .body(Body::from(json!({ "email": EMAIL }).to_string()))
        .unwrap();
    let r = h.raw(req, IP).await;
    assert!(r.headers.get("access-control-allow-origin").is_none());
}

#[tokio::test]
async fn concurrent_first_logins_create_one_account() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let id = Identifier::email(EMAIL).unwrap();
    store
        .add_invite(&id, None, chrono::Utc::now())
        .await
        .unwrap();
    let (a, b) = tokio::join!(
        store.login_identity(&id, chrono::Utc::now()),
        store.login_identity(&id, chrono::Utc::now())
    );
    let created = [a.unwrap(), b.unwrap()]
        .iter()
        .filter(|o| matches!(o, hub::store::LoginOutcome::Created(_)))
        .count();
    assert_eq!(created, 1);
}

#[tokio::test]
async fn device_version_tracks_authenticated_requests_and_refresh() {
    let h = Harness::new();
    h.invite(EMAIL).await;
    let g = h.bound_login(EMAIL).await;
    let id = g["device"]["id"].as_str().unwrap().parse().unwrap();
    let get = |ua: &str| {
        h.raw(
            Request::get("/v1/me")
                .header(
                    "authorization",
                    format!("Bearer {}", g["access_token"].as_str().unwrap()),
                )
                .header("user-agent", ua)
                .body(Body::empty())
                .unwrap(),
            IP,
        )
    };
    assert!(h
        .store
        .get_device(id)
        .await
        .unwrap()
        .unwrap()
        .app_version
        .is_none());
    assert_eq!(
        get("AgenTeam/0.8.19 (windows-x86_64)").await.status,
        StatusCode::OK
    );
    let first = h.store.get_device(id).await.unwrap().unwrap();
    assert_eq!(first.app_version.as_deref(), Some("0.8.19"));
    assert!(first.app_version_updated_at.is_some());
    h.advance(60);
    for ua in ["AgenTeam/0.8.19", "Other/1", "AgenTeam/01.2.3"] {
        assert_eq!(get(ua).await.status, StatusCode::OK);
        let d = h.store.get_device(id).await.unwrap().unwrap();
        assert_eq!(d.app_version, first.app_version);
        assert_eq!(d.app_version_updated_at, first.app_version_updated_at);
    }
    assert_eq!(get("AgenTeam/0.8.20-rc.1").await.status, StatusCode::OK);
    let changed = h.store.get_device(id).await.unwrap().unwrap();
    assert_eq!(changed.app_version.as_deref(), Some("0.8.20-rc.1"));
    assert!(changed.app_version_updated_at > first.app_version_updated_at);
    h.advance(6 * 3600);
    let r = h
        .signed_refresh(g["refresh_token"].as_str().unwrap(), "logical-key-00000004")
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        h.store
            .get_device(id)
            .await
            .unwrap()
            .unwrap()
            .app_version_updated_at
            > changed.app_version_updated_at
    );
}

async fn assert_login_version(h: &Harness, path: &str, payload: serde_json::Value) {
    let request = Request::post(path)
        .header("content-type", "application/json")
        .header("user-agent", "AgenTeam/0.8.19 (windows-x86_64)")
        .body(Body::from(payload.to_string()))
        .unwrap();
    let response = h.raw(request, IP).await;
    assert_eq!(response.status, StatusCode::OK);
    let id = response.body["device"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let saved = h.store.get_device(id).await.unwrap().unwrap();
    assert_eq!(saved.app_version.as_deref(), Some("0.8.19"));
    assert!(saved.app_version_updated_at.is_some());
}

#[tokio::test]
async fn email_login_version_is_saved_before_first_bearer_request() {
    let h = Harness::new();
    h.invite(EMAIL).await;
    h.email_send(EMAIL).await;
    let code = h.mail.last_code(EMAIL).unwrap();
    assert_login_version(
        &h,
        "/v1/auth/email/verify",
        json!({"email":EMAIL,"code":code,"device":device("Laptop")}),
    )
    .await;
}

#[tokio::test]
async fn sms_login_version_is_saved_before_first_bearer_request() {
    let h = Harness::new();
    h.invite(PHONE).await;
    h.sms_send(PHONE).await;
    let code = h.sms.code_for(&Identifier::phone(PHONE).unwrap()).unwrap();
    assert_login_version(
        &h,
        "/v1/auth/sms/verify",
        json!({"phone":PHONE,"code":code,"device":device("Phone")}),
    )
    .await;
}

#[tokio::test]
async fn refresh_rejects_key_substitution_and_signed_replay() {
    use hub::clock::Clock;
    let h = Harness::new();
    h.invite(EMAIL).await;
    let g = h.bound_login(EMAIL).await;
    let rt = g["refresh_token"].as_str().unwrap();
    let (builder, body) = common::refresh_request(rt, "logical-key-00000001", h.clock.now());
    let req = builder.body(Body::from(body.clone())).unwrap();
    let copy = || {
        let mut r = Request::post("/v1/auth/refresh")
            .body(Body::from(body.clone()))
            .unwrap();
        *r.headers_mut() = req.headers().clone();
        r
    };
    let mut tampered = copy();
    tampered
        .headers_mut()
        .insert("idempotency-key", "logical-key-00000002".parse().unwrap());
    assert_eq!(h.raw(tampered, IP).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(h.raw(copy(), IP).await.status, StatusCode::OK);
    assert_eq!(h.raw(req, IP).await.status, StatusCode::UNAUTHORIZED);
}
