//! Red/Blue security & multi-tenant acceptance matrix for ISS-004 (T-01..T-08).
//!
//! Covers:
//! * T-01: Unchallenged legacy stranger -> `426 upgrade_required` (zero upstream cost),
//!   existing/invited legacy account -> `202` compatibility.
//! * T-02: 50-way concurrent PoW+PoP challenge replay -> exactly 1 accepted.
//! * T-03: 20 proxy IPs within one `/24` subnet -> dynamic PoW elevation, subnet
//!   rate limit, and automatic 24h IP ban after repeated invalid challenges.
//! * T-04: Global SMS dual-watermark (no pool splitting) -> strangers throttled
//!   during alert state while known devices keep fast-lane access + base PoW.
//! * T-05: 20-way concurrent open registration for same identifier -> zero 500s,
//!   exactly one `new_account = true`.
//! * T-06: Multi-tenant team codes, brute-force cap, skill visibility isolation
//!   (`404 skill_not_found` on blind probe), publisher token scoping &
//!   ownership lock, code rotation/revocation, and leaving team.
//! * T-07: Public accounts default to 0 speech quota (`403 speech_not_enabled`),
//!   joining a team unlocks quota, global circuit breaker enforces cap.
//! * T-08: Self-service account deletion (`POST /v1/me/delete-code` + `DELETE /v1/me`),
//!   `409 sole_team_owner` guard, PII/token purge, and monthly speech quota
//!   tombstone inheritance on same-month re-registration.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use common::{device, Harness, IP};
use ed25519_dalek::{Signer, SigningKey};
use hub::challenge::{target_sha256_hex, ChallengeKind};
use hub::clock::Clock;
use hub::identity::Identifier;
use hub::service::AuthPolicy;
use hub::skills::{sha256_hex, signed_message, Role, TrustedKeys};
use hub::store::quota::{Limits, QuotaEvent, Reservation};
use hub::store::{LegacyUnchallengedSendPolicy, MemoryStore, RegistrationMode};
use hub::teams::TeamRole;
use serde_json::{json, Value};
use uuid::Uuid;

fn fast_open_policy() -> AuthPolicy {
    AuthPolicy {
        registration_mode: RegistrationMode::Open,
        pow_base_difficulty: 8,
        pow_elevated_difficulty: 12,
        pow_max_difficulty: 14,
        ..AuthPolicy::default()
    }
}

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn signed_skill_body(
    key: &SigningKey,
    key_id: &str,
    name: &str,
    version: &str,
    bundle: &[u8],
    visibility: Option<&str>,
    team_slug: Option<&str>,
) -> Value {
    let sha = sha256_hex(bundle);
    let sig = key.sign(signed_message(name, version, &sha).as_bytes());
    let mut obj = json!({
        "name": name,
        "version": version,
        "description": format!("{name} description"),
        "commit": "a1b2c3d",
        "sha256": sha,
        "key_id": key_id,
        "signature": STANDARD.encode(sig.to_bytes()),
        "bundle_base64": STANDARD.encode(bundle),
    });
    if let Some(vis) = visibility {
        obj["visibility"] = json!(vis);
    }
    if let Some(slug) = team_slug {
        obj["team_slug"] = json!(slug);
    }
    obj
}

#[test]
fn production_defaults_remain_dark_launch_safe() {
    let p = AuthPolicy::default();
    assert_eq!(p.registration_mode, RegistrationMode::InviteOnly);
    assert_eq!(
        p.legacy_unchallenged_send_policy,
        LegacyUnchallengedSendPolicy::ExistingOrInvited
    );
    assert_eq!(p.pow_base_difficulty, 18);
    assert_eq!(p.pow_elevated_difficulty, 22);
    assert_eq!(p.pow_max_difficulty, 24);
    assert_eq!(p.sms_global_soft_cap, 300);
    assert_eq!(p.sms_global_daily_cap, 1000);
}

/// T-01: Unchallenged legacy strangers receive `426 upgrade_required` (zero
/// upstream sends), while existing/invited accounts remain compatible during
/// transition; setting `legacy_unchallenged_send_policy = Deny` blocks all.
#[tokio::test]
async fn t01_unchallenged_legacy_stranger_gets_426_while_existing_works() {
    let h = Harness::with_policy(fast_open_policy());
    h.invite("13800001111").await;

    // Uninvited stranger without challenge -> 426 upgrade_required, zero SMS sent.
    let r = h.sms_send("13900002222").await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::UPGRADE_REQUIRED, "upgrade_required")
    );
    assert_eq!(h.sms.sent().len(), 0);

    // Invited (existing/legacy) user without challenge -> 202 Accepted.
    let r = h.sms_send("13800001111").await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.body);
    assert_eq!(h.sms.sent().len(), 1);

    // Strict mode: even existing/invited user without challenge gets 400 challenge_required.
    let mut strict = fast_open_policy();
    strict.legacy_unchallenged_send_policy = LegacyUnchallengedSendPolicy::Deny;
    let hs = Harness::with_policy(strict);
    hs.invite("13800001111").await;
    let r = hs.sms_send("13800001111").await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_REQUEST, "challenge_required")
    );
    assert_eq!(hs.sms.sent().len(), 0);
}

/// T-02: 50 concurrent requests replaying one solved PoW+PoP challenge result
/// in exactly 1 accepted SMS send and 49 rejections.
#[tokio::test]
async fn t02_fifty_way_challenge_replay_allows_exactly_one_send() {
    let h = Arc::new(Harness::with_policy(fast_open_policy()));
    let phone = Identifier::phone("13800003333").unwrap();
    let sk = signing_key(11);
    let (cid, counter, pk_b64, sig_b64, _) = h
        .solved_send_challenge(ChallengeKind::Sms, &phone, &sk, IP)
        .await;

    let body = json!({
        "phone": "13800003333",
        "challenge_id": cid,
        "counter": counter,
        "device_pubkey": pk_b64,
        "device_sig": sig_b64,
    });

    let resps = futures_util::future::join_all((0..50).map(|_| {
        let h = h.clone();
        let body = body.clone();
        async move { h.post("/v1/auth/sms/send", body).await }
    }))
    .await;

    let accepted = resps
        .iter()
        .filter(|r| r.status == StatusCode::ACCEPTED)
        .count();
    let invalid = resps
        .iter()
        .filter(|r| r.status == StatusCode::BAD_REQUEST && r.code() == "invalid_challenge")
        .count();
    let auto_banned = resps
        .iter()
        .filter(|r| r.status == StatusCode::TOO_MANY_REQUESTS && r.code() == "rate_limited")
        .count();
    assert_eq!(accepted, 1, "exactly one replay may consume the challenge");
    assert_eq!(
        invalid, 10,
        "first 10 replays fail as invalid_challenge before auto-ban kicks in"
    );
    assert_eq!(
        auto_banned, 39,
        "remaining 39 replays are blocked by automatic IP ban"
    );
    assert_eq!(h.sms.sent().len(), 1);
}

/// T-03: 20 proxy IPs within one `/24` subnet trigger dynamic PoW difficulty
/// elevation and subnet-level 429 rate limiting; 10 invalid challenges from one
/// IP trigger an automatic 24-hour IP ban.
#[tokio::test]
async fn t03_subnet_proxy_pool_elevates_pow_limits_and_auto_bans_ip() {
    let mut policy = fast_open_policy();
    policy.subnet_elevate_threshold_hourly = 4;
    policy.subnet_sms_hourly_cap = 6;
    policy.invalid_challenge_ban_threshold = 10;
    let h = Harness::with_policy(policy);

    let mut observed_diffs = Vec::new();
    let mut accepted = 0usize;
    let mut rate_limited = 0usize;

    for i in 1u8..=20 {
        let ip = format!("198.51.100.{i}");
        let raw_phone = format!("1380001{:04}", i);
        let phone = Identifier::phone(&raw_phone).unwrap();
        let sk = signing_key(i.wrapping_add(30));
        let (cid, counter, pk_b64, sig_b64, diff) = h
            .solved_send_challenge(ChallengeKind::Sms, &phone, &sk, &ip)
            .await;
        observed_diffs.push(diff);
        let r = h
            .call(
                Method::POST,
                "/v1/auth/sms/send",
                Some(json!({
                    "phone": raw_phone,
                    "challenge_id": cid,
                    "counter": counter,
                    "device_pubkey": pk_b64,
                    "device_sig": sig_b64,
                })),
                None,
                &ip,
            )
            .await;
        match r.status {
            StatusCode::ACCEPTED => accepted += 1,
            StatusCode::TOO_MANY_REQUESTS => rate_limited += 1,
            other => panic!("unexpected status {other} {:?}", r.body),
        }
    }

    assert_eq!(observed_diffs[0], 8, "initial subnet difficulty is base");
    assert!(
        observed_diffs.iter().any(|&d| d >= 12),
        "expected elevated difficulty in same /24 subnet: {observed_diffs:?}"
    );
    assert_eq!(accepted, 6, "subnet cap stops /24 proxy pool at 6 sends");
    assert_eq!(rate_limited, 14);
    assert_eq!(h.sms.sent().len(), 6);

    // 10 invalid challenges from one IP -> auto-banned for 24h.
    let bad_ip = "203.0.113.99";
    let sk = signing_key(99);
    let pk_b64 = STANDARD.encode(sk.verifying_key().to_bytes());
    for _ in 0..10 {
        let r = h
            .call(
                Method::POST,
                "/v1/auth/sms/send",
                Some(json!({
                    "phone": "13800099999",
                    "challenge_id": Uuid::new_v4(),
                    "counter": 0,
                    "device_pubkey": pk_b64,
                    "device_sig": STANDARD.encode([0u8; 64]),
                })),
                None,
                bad_ip,
            )
            .await;
        assert_eq!(
            (r.status, r.code()),
            (StatusCode::BAD_REQUEST, "invalid_challenge")
        );
    }
    // 11th request (even requesting a new challenge) is immediately banned with 429.
    let r = h
        .call(
            Method::POST,
            "/v1/auth/challenge",
            Some(json!({
                "purpose": "send_code",
                "kind": "sms",
                "target_sha256": target_sha256_hex(&Identifier::phone("13800099999").unwrap()),
            })),
            None,
            bad_ip,
        )
        .await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::TOO_MANY_REQUESTS, "rate_limited")
    );
    let retry: u64 = r.headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!(retry > 3600, "ban should last ~24h, got {retry}s");
}

/// T-04: Global SMS dual-watermark (no pool splitting) — when global volume
/// crosses `sms_global_soft_cap`, unverified strangers are throttled and get
/// elevated PoW, while a returning user with a known device_pubkey stays on
/// the fast lane with base difficulty until `sms_global_daily_cap` hard limit.
#[tokio::test]
async fn t04_global_alert_watermark_protects_known_devices_without_splitting_pool() {
    let mut policy = fast_open_policy();
    policy.sms_global_soft_cap = 2;
    policy.sms_global_daily_cap = 5;
    policy.sms_alert_stranger_hourly_cap = 1;
    let h = Harness::with_policy(policy);

    // 1. Register an existing user with a known Ed25519 device_pubkey.
    let known_sk = signing_key(50);
    let known_pk_b64 = STANDARD.encode(known_sk.verifying_key().to_bytes());
    let known_phone = Identifier::phone("13800050000").unwrap();
    let (cid, cnt, pk, sig, _) = h
        .solved_send_challenge(ChallengeKind::Sms, &known_phone, &known_sk, "198.51.101.1")
        .await;
    let r = h
        .call(
            Method::POST,
            "/v1/auth/sms/send",
            Some(json!({
                "phone": "13800050000",
                "challenge_id": cid,
                "counter": cnt,
                "device_pubkey": pk,
                "device_sig": sig,
            })),
            None,
            "198.51.101.1",
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    let code = h.sms.code_for(&known_phone).unwrap();
    let login = h
        .post(
            "/v1/auth/sms/verify",
            json!({
                "phone": "13800050000",
                "code": code,
                "device": {
                    "name": "Trusted Laptop",
                    "platform": "macos",
                    "device_pubkey": known_pk_b64,
                }
            }),
        )
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.body);
    h.advance(61);

    // 2. Push global SMS counter to soft_cap (2) using a stranger from another subnet.
    let s1 = Identifier::phone("13900050001").unwrap();
    let sk1 = signing_key(51);
    let (cid, cnt, pk, sig, diff1) = h
        .solved_send_challenge(ChallengeKind::Sms, &s1, &sk1, "198.51.102.1")
        .await;
    assert_eq!(diff1, 8);
    let r = h
        .call(
            Method::POST,
            "/v1/auth/sms/send",
            Some(json!({
                "phone": "13900050001",
                "challenge_id": cid,
                "counter": cnt,
                "device_pubkey": pk,
                "device_sig": sig,
            })),
            None,
            "198.51.102.1",
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    assert_eq!(h.sms.sent().len(), 2);

    // 3. Now global_sms == 2 (alert state). A new stranger gets elevated PoW (12)
    //    and hits the 1/hour stranger alert cap on the second stranger attempt.
    let s2 = Identifier::phone("13900050002").unwrap();
    let sk2 = signing_key(52);
    let (cid, cnt, pk, sig, diff2) = h
        .solved_send_challenge(ChallengeKind::Sms, &s2, &sk2, "198.51.103.1")
        .await;
    assert_eq!(
        diff2, 12,
        "stranger should receive elevated PoW during alert state"
    );
    let r = h
        .call(
            Method::POST,
            "/v1/auth/sms/send",
            Some(json!({
                "phone": "13900050002",
                "challenge_id": cid,
                "counter": cnt,
                "device_pubkey": pk,
                "device_sig": sig,
            })),
            None,
            "198.51.103.1",
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED);

    let s3 = Identifier::phone("13900050003").unwrap();
    let sk3 = signing_key(53);
    let (cid, cnt, pk, sig, _) = h
        .solved_send_challenge(ChallengeKind::Sms, &s3, &sk3, "198.51.104.1")
        .await;
    let r = h
        .call(
            Method::POST,
            "/v1/auth/sms/send",
            Some(json!({
                "phone": "13900050003",
                "challenge_id": cid,
                "counter": cnt,
                "device_pubkey": pk,
                "device_sig": sig,
            })),
            None,
            "198.51.104.1",
        )
        .await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::TOO_MANY_REQUESTS, "rate_limited")
    );

    // 4. Known device still gets base PoW (8) and bypasses stranger alert cap!
    let (cid, cnt, pk, sig, known_diff) = h
        .solved_send_challenge(ChallengeKind::Sms, &known_phone, &known_sk, "198.51.105.1")
        .await;
    assert_eq!(
        known_diff, 8,
        "known device stays at base difficulty in alert state"
    );
    let r = h
        .call(
            Method::POST,
            "/v1/auth/sms/send",
            Some(json!({
                "phone": "13800050000",
                "challenge_id": cid,
                "counter": cnt,
                "device_pubkey": pk,
                "device_sig": sig,
            })),
            None,
            "198.51.105.1",
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.body);
}

/// T-05: 20 concurrent open registrations for the same phone number produce
/// zero 500s, exactly 1 `new_account: true`, and one consistent `user.id`.
#[tokio::test]
async fn t05_twenty_way_concurrent_open_registration_is_atomic() {
    let h = Arc::new(Harness::with_policy(fast_open_policy()));
    let phone = Identifier::phone("13800060000").unwrap();
    let sk = signing_key(60);
    let (cid, cnt, pk, sig, _) = h
        .solved_send_challenge(ChallengeKind::Sms, &phone, &sk, IP)
        .await;
    let r = h
        .post(
            "/v1/auth/sms/send",
            json!({
                "phone": "13800060000",
                "challenge_id": cid,
                "counter": cnt,
                "device_pubkey": pk,
                "device_sig": sig,
            }),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    let code = h.sms.code_for(&phone).unwrap();

    let resps = futures_util::future::join_all((0..20).map(|i| {
        let h = h.clone();
        let code = code.clone();
        async move {
            h.post(
                "/v1/auth/sms/verify",
                json!({
                    "phone": "13800060000",
                    "code": code,
                    "device": device(&format!("Device-{i}")),
                }),
            )
            .await
        }
    }))
    .await;

    let ok_resps: Vec<_> = resps
        .iter()
        .filter(|r| r.status == StatusCode::OK)
        .collect();
    let rejected = resps
        .iter()
        .filter(|r| {
            (r.status == StatusCode::BAD_REQUEST && r.code() == "invalid_code")
                || (r.status == StatusCode::TOO_MANY_REQUESTS && r.code() == "too_many_attempts")
        })
        .count();
    assert!(
        resps.iter().all(|r| !r.status.is_server_error()),
        "zero 500s under 20-way concurrent verify"
    );
    assert_eq!(ok_resps.len(), 1, "one-time SMS code is consumed once");
    assert_eq!(rejected, 19);
    assert_eq!(ok_resps[0].body["new_account"], true);

    // Also verify 20-way concurrent open account creation directly at the store layer
    // (simulating an upstream verifier accepting concurrent checks in the same ms).
    let race_phone = Identifier::phone("13800060001").unwrap();
    let outcomes = futures_util::future::join_all((0..20).map(|_| {
        let store = h.store.clone();
        let id = race_phone.clone();
        let now = h.clock.now();
        async move {
            store
                .login_identity_with_mode(&id, RegistrationMode::Open, None, now)
                .await
                .unwrap()
        }
    }))
    .await;
    let created: Vec<Uuid> = outcomes
        .iter()
        .filter_map(|o| match o {
            hub::store::LoginOutcome::Created(u) => Some(u.id),
            _ => None,
        })
        .collect();
    let existing: Vec<Uuid> = outcomes
        .iter()
        .filter_map(|o| match o {
            hub::store::LoginOutcome::Existing(u) => Some(u.id),
            _ => None,
        })
        .collect();
    assert_eq!(
        created.len(),
        1,
        "exactly one concurrent open registration wins"
    );
    assert_eq!(existing.len(), 19);
    assert!(existing.iter().all(|&uid| uid == created[0]));
}

/// T-06: Multi-tenant team codes, skill visibility isolation (`404 skill_not_found`),
/// publisher token scoping & ownership lock, join-code brute-force rate limit,
/// code rotation, and leaving a team.
#[tokio::test]
async fn t06_team_code_isolation_skills_scoping_and_rotation() {
    let skill_sk = signing_key(42);
    let mut keys = BTreeMap::new();
    keys.insert(
        "k1".to_string(),
        STANDARD.encode(skill_sk.verifying_key().to_bytes()),
    );
    let h = Harness::with_keys(
        Arc::new(MemoryStore::new()),
        fast_open_policy(),
        TrustedKeys::from_base64(&keys).unwrap(),
    );

    // Set up admin (invited -> auto-joins founders team).
    h.invite("admin@example.com").await;
    let admin_grant = h.email_login("admin@example.com").await;
    let mut admin_token = admin_grant["access_token"].as_str().unwrap().to_string();
    let admin_refresh = admin_grant["refresh_token"].as_str().unwrap().to_string();
    assert!(h
        .hub_store
        .set_role(
            &Identifier::email("admin@example.com").unwrap(),
            Role::Admin
        )
        .await
        .unwrap());

    // Admin creates team `acme` and issues a join code.
    let team_resp = h
        .call(
            Method::POST,
            "/v1/admin/teams",
            Some(json!({
                "slug": "acme",
                "name": "Acme Team",
                "speech_daily_minutes": 30,
                "speech_monthly_minutes": 300,
            })),
            Some(&admin_token),
            IP,
        )
        .await;
    assert_eq!(
        team_resp.status,
        StatusCode::CREATED,
        "{:?}",
        team_resp.body
    );
    let acme_id = team_resp.body["id"].as_str().unwrap().to_string();

    let code_resp = h
        .call(
            Method::POST,
            &format!("/v1/admin/teams/{acme_id}/codes"),
            Some(json!({ "max_uses": 5, "note": "wave-1" })),
            Some(&admin_token),
            IP,
        )
        .await;
    assert_eq!(
        code_resp.status,
        StatusCode::CREATED,
        "{:?}",
        code_resp.body
    );
    let acme_code = code_resp.body["code"].as_str().unwrap().to_string();

    // Create an unrestricted publisher token (for public + founders) and a scoped acme token.
    let global_pt = hub::crypto::random_token(hub::skills::PUBLISHER_TOKEN_PREFIX);
    h.hub_store
        .create_publisher_token_scoped(
            &hub::crypto::token_digest(&global_pt),
            "global-ci",
            None,
            true,
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    let acme_pt = hub::crypto::random_token(hub::skills::PUBLISHER_TOKEN_PREFIX);
    h.hub_store
        .create_publisher_token_scoped(
            &hub::crypto::token_digest(&acme_pt),
            "acme-ci",
            Some(Uuid::parse_str(&acme_id).unwrap()),
            false,
            chrono::Utc::now(),
        )
        .await
        .unwrap();

    // Scoped acme token cannot publish public or founders skills.
    let forbid_pub = h
        .call(
            Method::POST,
            "/v1/publish/skills",
            Some(signed_skill_body(
                &skill_sk,
                "k1",
                "pub-skill",
                "1.0.0",
                b"pub-zip",
                Some("public"),
                None,
            )),
            Some(&acme_pt),
            IP,
        )
        .await;
    assert_eq!(
        (forbid_pub.status, forbid_pub.code()),
        (StatusCode::FORBIDDEN, "forbidden")
    );

    let forbid_founders = h
        .call(
            Method::POST,
            "/v1/publish/skills",
            Some(signed_skill_body(
                &skill_sk,
                "k1",
                "founders-only",
                "1.0.0",
                b"f-zip",
                Some("team"),
                Some("founders"),
            )),
            Some(&acme_pt),
            IP,
        )
        .await;
    assert_eq!(
        (forbid_founders.status, forbid_founders.code()),
        (StatusCode::FORBIDDEN, "forbidden")
    );

    // Publish public-skill, founders-only (default visibility=team), and acme-secret.
    for (pt, body) in [
        (
            &global_pt,
            signed_skill_body(
                &skill_sk,
                "k1",
                "public-skill",
                "1.0.0",
                b"pub-zip",
                Some("public"),
                None,
            ),
        ),
        (
            &global_pt,
            signed_skill_body(
                &skill_sk,
                "k1",
                "founders-only",
                "1.0.0",
                b"f-zip",
                None,
                None,
            ),
        ),
        (
            &acme_pt,
            signed_skill_body(
                &skill_sk,
                "k1",
                "acme-secret",
                "1.0.0",
                b"acme-zip",
                Some("team"),
                Some("acme"),
            ),
        ),
    ] {
        let r = h
            .call(Method::POST, "/v1/publish/skills", Some(body), Some(pt), IP)
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    }

    // Ownership lock: global token cannot hijack `acme-secret` into `founders` or `public`.
    let hijack = h
        .call(
            Method::POST,
            "/v1/publish/skills",
            Some(signed_skill_body(
                &skill_sk,
                "k1",
                "acme-secret",
                "2.0.0",
                b"hijack-zip",
                Some("public"),
                None,
            )),
            Some(&global_pt),
            IP,
        )
        .await;
    assert_eq!(
        (hijack.status, hijack.code()),
        (StatusCode::FORBIDDEN, "forbidden")
    );

    // Register a public (uninvited) user via open registration.
    let pub_sk = signing_key(71);
    let pub_email = Identifier::email("stranger@example.com").unwrap();
    let (cid, cnt, pk, sig, _) = h
        .solved_send_challenge(ChallengeKind::Email, &pub_email, &pub_sk, IP)
        .await;
    let r = h
        .post(
            "/v1/auth/email/send",
            json!({
                "email": "stranger@example.com",
                "challenge_id": cid,
                "counter": cnt,
                "device_pubkey": pk,
                "device_sig": sig,
            }),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    let code = h.mail.last_code(pub_email.value()).unwrap();
    let pub_grant = h.email_verify("stranger@example.com", &code).await.body;
    let mut pub_token = pub_grant["access_token"].as_str().unwrap().to_string();
    let pub_refresh = pub_grant["refresh_token"].as_str().unwrap().to_string();

    // Public user sees ONLY `public-skill`, never `founders-only` or `acme-secret`.
    let cat = h.get("/v1/skills", &pub_token).await;
    assert_eq!(cat.status, StatusCode::OK);
    let names: Vec<&str> = cat.body["skills"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["public-skill"]);

    // Blind probing team skill versions or bundle returns `404 skill_not_found`.
    for path in [
        "/v1/skills/acme-secret/versions",
        "/v1/skills/acme-secret/versions/1.0.0/bundle",
        "/v1/skills/founders-only/versions/1.0.0/bundle",
    ] {
        let r = h.get(path, &pub_token).await;
        assert_eq!(
            (r.status, r.code()),
            (StatusCode::NOT_FOUND, "skill_not_found"),
            "{path}"
        );
    }

    // 5 failed team code guesses -> 6th hits 429 rate_limited.
    for _ in 0..5 {
        let r = h
            .call(
                Method::POST,
                "/v1/teams/join",
                Some(json!({ "code": "AAAA-BBBB-CCCC" })),
                Some(&pub_token),
                IP,
            )
            .await;
        assert_eq!(
            (r.status, r.code()),
            (StatusCode::FORBIDDEN, "invalid_team_code")
        );
    }
    let locked = h
        .call(
            Method::POST,
            "/v1/teams/join",
            Some(json!({ "code": acme_code })),
            Some(&pub_token),
            IP,
        )
        .await;
    assert_eq!(
        (locked.status, locked.code()),
        (StatusCode::TOO_MANY_REQUESTS, "rate_limited")
    );

    // After 1 hour window expires, refresh access tokens (15m TTL) and join with valid code.
    h.advance(3601);
    pub_token = h
        .post("/v1/auth/refresh", json!({ "refresh_token": pub_refresh }))
        .await
        .body["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    admin_token = h
        .post(
            "/v1/auth/refresh",
            json!({ "refresh_token": admin_refresh }),
        )
        .await
        .body["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let joined = h
        .call(
            Method::POST,
            "/v1/teams/join",
            Some(json!({ "code": acme_code })),
            Some(&pub_token),
            IP,
        )
        .await;
    assert_eq!(joined.status, StatusCode::OK, "{:?}", joined.body);
    assert_eq!(joined.body["team"]["slug"], "acme");
    assert_eq!(joined.body["teams"].as_array().unwrap().len(), 1);
    assert_eq!(joined.body["speech_quota"]["enabled"], true);
    assert_eq!(joined.body["speech_quota"]["daily_minutes"], 30);

    // Joining again returns 409 already_team_member.
    let again = h
        .call(
            Method::POST,
            "/v1/teams/join",
            Some(json!({ "code": acme_code })),
            Some(&pub_token),
            IP,
        )
        .await;
    assert_eq!(
        (again.status, again.code()),
        (StatusCode::CONFLICT, "already_team_member")
    );

    // Now the user can see and download `acme-secret`, still not `founders-only`.
    let cat2 = h.get("/v1/skills", &pub_token).await;
    let names2: Vec<&str> = cat2.body["skills"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(names2, vec!["acme-secret", "public-skill"]);
    assert_eq!(cat2.body["skills"][0]["team"]["slug"], "acme");
    assert!(cat2.body["skills"][1]["team"].is_null());
    let dl = h
        .get("/v1/skills/acme-secret/versions/1.0.0/bundle", &pub_token)
        .await;
    assert_eq!(dl.status, StatusCode::OK);
    let f_dl = h
        .get("/v1/skills/founders-only/versions/1.0.0/bundle", &pub_token)
        .await;
    assert_eq!(
        (f_dl.status, f_dl.code()),
        (StatusCode::NOT_FOUND, "skill_not_found")
    );

    // Rotating team codes revokes old code without removing existing members.
    let rotated = h
        .call(
            Method::POST,
            &format!("/v1/admin/teams/{acme_id}/codes/rotate"),
            Some(json!({})),
            Some(&admin_token),
            IP,
        )
        .await;
    assert_eq!(rotated.status, StatusCode::CREATED);
    assert_eq!(
        h.get("/v1/skills/acme-secret/versions/1.0.0/bundle", &pub_token)
            .await
            .status,
        StatusCode::OK
    );

    // Leaving team immediately revokes access to `acme-secret`.
    let leave = h
        .call(
            Method::DELETE,
            &format!("/v1/me/teams/{acme_id}"),
            None,
            Some(&pub_token),
            IP,
        )
        .await;
    assert_eq!(leave.status, StatusCode::NO_CONTENT);
    let after_leave = h
        .get("/v1/skills/acme-secret/versions/1.0.0/bundle", &pub_token)
        .await;
    assert_eq!(
        (after_leave.status, after_leave.code()),
        (StatusCode::NOT_FOUND, "skill_not_found")
    );
}

/// T-07: Public accounts start with 0 speech quota (`403 speech_not_enabled`);
/// joining a team with speech quota unlocks transcription; global circuit
/// breaker enforces server-wide cap.
#[tokio::test]
async fn t07_public_user_speech_blocked_until_team_join_and_global_breaker() {
    let h = Harness::with_speech_limits(
        Arc::new(MemoryStore::new()),
        fast_open_policy(),
        TrustedKeys::default(),
        None,
        Limits {
            daily_ms: 0,
            monthly_ms: 0,
        },
        Some(Limits {
            daily_ms: 10 * 60_000,
            monthly_ms: 100 * 60_000,
        }),
        Some(2),
    );

    // Open-register a public user.
    let sk = signing_key(80);
    let email = Identifier::email("public-speech@example.com").unwrap();
    let (cid, cnt, pk, sig, _) = h
        .solved_send_challenge(ChallengeKind::Email, &email, &sk, IP)
        .await;
    h.post(
        "/v1/auth/email/send",
        json!({
            "email": "public-speech@example.com",
            "challenge_id": cid,
            "counter": cnt,
            "device_pubkey": pk,
            "device_sig": sig,
        }),
    )
    .await;
    let code = h.mail.last_code(email.value()).unwrap();
    let grant = h
        .email_verify("public-speech@example.com", &code)
        .await
        .body;
    let token = grant["access_token"].as_str().unwrap();
    let user_id = Uuid::parse_str(grant["user"]["id"].as_str().unwrap()).unwrap();

    // /v1/me reports speech_quota.enabled = false and 0/0 minutes.
    let me = h.get("/v1/me", token).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body["speech_quota"]["enabled"], false);
    assert_eq!(me.body["speech_quota"]["daily_minutes"], 0);

    // Uploading audio immediately returns 403 speech_not_enabled (before provider).
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/speech/jobs")
        .header("Content-Type", "audio/wav")
        .header("Idempotency-Key", Uuid::new_v4().to_string())
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::from(vec![0u8; 64]))
        .unwrap();
    let upload_resp = h.raw(req, IP).await;
    assert_eq!(
        (upload_resp.status, upload_resp.code()),
        (StatusCode::FORBIDDEN, "speech_not_enabled")
    );

    // Add user to founders team -> speech_quota enabled (120/1800 min).
    h.store
        .add_team_member(
            hub::teams::FOUNDERS_TEAM_ID,
            user_id,
            TeamRole::Member,
            h.clock.now(),
        )
        .await
        .unwrap();
    let me2 = h.get("/v1/me", token).await;
    assert_eq!(me2.body["speech_quota"]["enabled"], true);
    assert_eq!(me2.body["speech_quota"]["daily_minutes"], 120);

    // Global circuit breaker (10 min/day) blocks once reached even though user has 120 min.
    let user_limits = h.store.effective_speech_limits(user_id).await.unwrap();
    let global_limits = Some(Limits {
        daily_ms: 10 * 60_000,
        monthly_ms: 100 * 60_000,
    });
    let r1 = Reservation {
        user: user_id,
        key: Uuid::new_v4(),
        job: Uuid::new_v4(),
        fingerprint: [1u8; 32],
        day: h.clock.now().date_naive(),
        estimated_ms: 8 * 60_000,
    };
    assert!(matches!(
        h.store
            .admit_job_guarded(&r1, user_limits, global_limits, Some(2), None)
            .await
            .unwrap(),
        hub::store::quota::Admission::Created(_)
    ));
    let r2 = Reservation {
        user: user_id,
        key: Uuid::new_v4(),
        job: Uuid::new_v4(),
        fingerprint: [2u8; 32],
        day: h.clock.now().date_naive(),
        estimated_ms: 5 * 60_000,
    };
    assert_eq!(
        h.store
            .admit_job_guarded(&r2, user_limits, global_limits, Some(2), None)
            .await
            .unwrap(),
        hub::store::quota::Admission::GlobalExceeded
    );
}

/// T-08: Self-service deletion (`POST /v1/me/delete-code` + `DELETE /v1/me`)
/// blocks sole team owners (`409 sole_team_owner`), purges PII/sessions on
/// success, and preserves anonymous monthly speech quota tombstones when the
/// same identity re-registers in the same month.
#[tokio::test]
async fn t08_self_delete_sole_owner_guard_and_monthly_tombstone_inheritance() {
    let h = Harness::with_policy(fast_open_policy());
    h.invite("deleteme@example.com").await;
    let grant = h.email_login("deleteme@example.com").await;
    let token = grant["access_token"].as_str().unwrap().to_string();
    let uid = Uuid::parse_str(grant["user"]["id"].as_str().unwrap()).unwrap();

    // Make user sole owner of a new team -> deletion must be refused with 409.
    let team = h
        .store
        .create_team("solo-team", "Solo Team", 60, 600, h.clock.now())
        .await
        .unwrap()
        .unwrap();
    h.store
        .add_team_member(team.id, uid, TeamRole::Owner, h.clock.now())
        .await
        .unwrap();

    // Record 15 minutes of confirmed speech usage in the current month.
    let res = Reservation {
        user: uid,
        key: Uuid::new_v4(),
        job: Uuid::new_v4(),
        fingerprint: [9u8; 32],
        day: h.clock.now().date_naive(),
        estimated_ms: 15 * 60_000,
    };
    h.store
        .admit_job(
            &res,
            Limits {
                daily_ms: 60 * 60_000,
                monthly_ms: 600 * 60_000,
            },
            None,
        )
        .await
        .unwrap();
    h.store
        .quota_event(uid, res.job, QuotaEvent::ProviderSucceeded(15 * 60_000))
        .await
        .unwrap();

    // Request deletion code and attempt DELETE /v1/me while sole owner -> 409.
    let dc = h
        .call(
            Method::POST,
            "/v1/me/delete-code",
            Some(json!({ "kind": "email" })),
            Some(&token),
            IP,
        )
        .await;
    assert_eq!(dc.status, StatusCode::ACCEPTED, "{:?}", dc.body);
    let del_code = h.mail.last_code("deleteme@example.com").unwrap();
    let blocked = h
        .call(
            Method::DELETE,
            "/v1/me",
            Some(json!({ "kind": "email", "code": del_code })),
            Some(&token),
            IP,
        )
        .await;
    assert_eq!(
        (blocked.status, blocked.code()),
        (StatusCode::CONFLICT, "sole_team_owner")
    );

    // Demote from sole owner -> request new code -> DELETE /v1/me succeeds (204).
    h.store
        .add_team_member(team.id, uid, TeamRole::Member, h.clock.now())
        .await
        .unwrap();
    h.advance(61);
    let dc2 = h
        .call(
            Method::POST,
            "/v1/me/delete-code",
            Some(json!({})),
            Some(&token),
            IP,
        )
        .await;
    assert_eq!(dc2.status, StatusCode::ACCEPTED);
    let del_code2 = h.mail.last_code("deleteme@example.com").unwrap();
    let deleted = h
        .call(
            Method::DELETE,
            "/v1/me",
            Some(json!({ "code": del_code2 })),
            Some(&token),
            IP,
        )
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);

    // Old bearer token is immediately invalid and user row is gone.
    assert_eq!(
        h.get("/v1/me", &token).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert!(h.store.get_user(uid).await.unwrap().is_none());

    // Re-register with the exact same email in the same month -> inherits 15 min usage!
    h.advance(61);
    let sk = signing_key(88);
    let email = Identifier::email("deleteme@example.com").unwrap();
    let (cid, cnt, pk, sig, _) = h
        .solved_send_challenge(ChallengeKind::Email, &email, &sk, IP)
        .await;
    let send_re = h
        .post(
            "/v1/auth/email/send",
            json!({
                "email": "deleteme@example.com",
                "challenge_id": cid,
                "counter": cnt,
                "device_pubkey": pk,
                "device_sig": sig,
            }),
        )
        .await;
    assert_eq!(send_re.status, StatusCode::ACCEPTED);
    let re_code = h.mail.last_code("deleteme@example.com").unwrap();
    let reborn = h.email_verify("deleteme@example.com", &re_code).await;
    assert_eq!(reborn.status, StatusCode::OK);
    assert_eq!(reborn.body["new_account"], true);
    let reborn_token = reborn.body["access_token"].as_str().unwrap();
    let usage = h.get("/v1/speech/usage", reborn_token).await;
    assert_eq!(usage.status, StatusCode::OK);
    assert_eq!(usage.body["month"]["used_minutes"], 15.0);
}

#[tokio::test]
async fn disposable_domains_virtual_carriers_disabled_accounts_and_email_only_mode() {
    // 1. Disposable email domain (built-in and dynamic) rejected with 400 unsupported_email_domain.
    let h = Harness::with_policy(fast_open_policy());
    let r = h.email_send("spammer@mailinator.com").await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_REQUEST, "unsupported_email_domain")
    );
    h.store
        .add_blocked_email_domain("custom-throwaway.xyz", h.clock.now())
        .await
        .unwrap();
    let r2 = h.email_send("spammer@custom-throwaway.xyz").await;
    assert_eq!(
        (r2.status, r2.code()),
        (StatusCode::BAD_REQUEST, "unsupported_email_domain")
    );

    // 2. Virtual carrier phone (170) is capped at 3/day.
    let virt_phone = Identifier::phone("17012345678").unwrap();
    let sk = signing_key(91);
    for attempt in 0..4 {
        let (cid, cnt, pk, sig, _) = h
            .solved_send_challenge(ChallengeKind::Sms, &virt_phone, &sk, IP)
            .await;
        let r = h
            .post(
                "/v1/auth/sms/send",
                json!({
                    "phone": "17012345678",
                    "challenge_id": cid,
                    "counter": cnt,
                    "device_pubkey": pk,
                    "device_sig": sig,
                }),
            )
            .await;
        if attempt < 3 {
            assert_eq!(r.status, StatusCode::ACCEPTED, "attempt {attempt}");
            h.advance(61);
        } else {
            assert_eq!(
                (r.status, r.code()),
                (StatusCode::TOO_MANY_REQUESTS, "rate_limited")
            );
        }
    }

    // 3. Account disabled -> existing token gets 403 account_disabled and login gets 403 account_disabled.
    h.invite("banned@example.com").await;
    let grant = h.email_login("banned@example.com").await;
    let tok = grant["access_token"].as_str().unwrap();
    let uid = Uuid::parse_str(grant["user"]["id"].as_str().unwrap()).unwrap();
    h.store
        .set_user_disabled(uid, Some(h.clock.now()))
        .await
        .unwrap();
    let me = h.get("/v1/me", tok).await;
    assert_eq!(
        (me.status, me.code()),
        (StatusCode::FORBIDDEN, "account_disabled")
    );
    h.email_send("banned@example.com").await;
    let code = h.mail.last_code("banned@example.com").unwrap();
    let relogin = h.email_verify("banned@example.com", &code).await;
    assert_eq!(
        (relogin.status, relogin.code()),
        (StatusCode::FORBIDDEN, "account_disabled")
    );

    // 4. `email_only` mode opens email registration while keeping SMS invite-only.
    let mut eo = fast_open_policy();
    eo.registration_mode = RegistrationMode::EmailOnly;
    let heo = Harness::with_policy(eo);
    // Uninvited SMS is silently skipped (not sent).
    let sms_r = heo.sms_send("13911112222").await;
    assert_eq!(sms_r.status, StatusCode::ACCEPTED);
    assert_eq!(heo.sms.sent().len(), 0);
    // Uninvited Email without challenge gets 426 upgrade_required; with challenge succeeds.
    let em_no_ch = heo.email_send("new-email-only@example.com").await;
    assert_eq!(
        (em_no_ch.status, em_no_ch.code()),
        (StatusCode::UPGRADE_REQUIRED, "upgrade_required")
    );
    let em_id = Identifier::email("new-email-only@example.com").unwrap();
    let sk_e = signing_key(92);
    let (cid, cnt, pk, sig, _) = heo
        .solved_send_challenge(ChallengeKind::Email, &em_id, &sk_e, IP)
        .await;
    let em_ok = heo
        .post(
            "/v1/auth/email/send",
            json!({
                "email": "new-email-only@example.com",
                "challenge_id": cid,
                "counter": cnt,
                "device_pubkey": pk,
                "device_sig": sig,
            }),
        )
        .await;
    assert_eq!(em_ok.status, StatusCode::ACCEPTED);
}
