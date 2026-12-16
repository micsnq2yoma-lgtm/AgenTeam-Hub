//! End-to-end integration tests for the developer beta desktop update channel
//! and release control plane (ISS-023), covering both `MemoryStore` and real
//! PostgreSQL (`HUB_TEST_DATABASE_URL`).

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use common::{Harness, IP};
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use hub::clock::Clock;
use hub::crypto::token_digest;
use hub::desktop_updates::auth::{
    body_sha256_hex, canonical_string, HEADER_DEVICE_ID, HEADER_NONCE, HEADER_POP_VERSION,
    HEADER_PURPOSE, HEADER_SIGNATURE, HEADER_TIMESTAMP, POP_DOMAIN,
};
use hub::desktop_updates::{BetaR2Config, DesktopUpdatesConfig};
use hub::service::AuthPolicy;
use hub::store::{HubStore, MemoryStore, NewTokens, PgStore, Platform};
use hub::teams::TeamRole;
use serde_json::{json, Value};
use tower::ServiceExt;
use tracing_subscriber::fmt::MakeWriter;
use uuid::Uuid;

const ADMIN_TOKEN: &str = "admin-secret-token-iss023";
const R2_ACCOUNT_ID: &str = "acct-iss023";
const R2_BUCKET: &str = "agenteam-beta-private";
const R2_ACCESS_KEY_ID: &str = "AKIDBETAEXAMPLE";
const R2_SECRET: &str = "r2-super-secret-key-iss023";

struct SignedActor {
    user_id: Uuid,
    device_id: Uuid,
    access: String,
    signing: SigningKey,
}

struct TestResp {
    status: StatusCode,
    headers: HeaderMap,
    bytes: Vec<u8>,
    json: Value,
}

impl TestResp {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }
}

fn test_config() -> DesktopUpdatesConfig {
    DesktopUpdatesConfig {
        org_slug: "agenteam-dev".to_string(),
        admin_token: Some(ADMIN_TOKEN.to_string()),
        r2: Some(BetaR2Config {
            account_id: R2_ACCOUNT_ID.to_string(),
            bucket: R2_BUCKET.to_string(),
            access_key_id: R2_ACCESS_KEY_ID.to_string(),
            secret_access_key: R2_SECRET.to_string(),
            endpoint: None,
        }),
    }
}

async fn make_actor(h: &Harness, email: &str, seed: u8) -> SignedActor {
    h.invite(email).await;
    let grant = h.email_login(email).await;
    let user_id = Uuid::parse_str(grant["user"]["id"].as_str().unwrap()).unwrap();
    let now = h.clock.now();
    let signing = SigningKey::from_bytes(&[seed; 32]);
    let device = h
        .store
        .create_device_with_pubkey(
            user_id,
            "Test Desktop",
            Platform::Windows,
            None,
            Some(signing.verifying_key().as_bytes().as_slice()),
            now,
        )
        .await
        .unwrap();
    let access = format!("at_{}{}", hex::encode([seed; 4]), Uuid::new_v4().simple());
    h.store
        .insert_session(
            user_id,
            device.id,
            NewTokens {
                session_id: Uuid::new_v4(),
                access_hash: token_digest(&access),
                access_expires_at: now + Duration::hours(2),
                refresh_hash: vec![seed; 32],
                refresh_expires_at: now + Duration::days(7),
                created_at: now,
            },
        )
        .await
        .unwrap();
    SignedActor {
        user_id,
        device_id: device.id,
        access,
        signing,
    }
}

async fn raw_send(
    h: &Harness,
    method: Method,
    path: &str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
) -> TestResp {
    let mut builder = Request::builder().method(method).uri(path);
    if !body.is_empty() {
        builder = builder.header("content-type", "application/json");
    }
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    let mut req = builder.body(Body::from(body)).unwrap();
    let addr = std::net::SocketAddr::new(IP.parse().unwrap(), 50000);
    req.extensions_mut().insert(ConnectInfo(addr));
    let resp = h.app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    TestResp {
        status,
        headers,
        bytes,
        json,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_pop_headers(
    h: &Harness,
    actor: &SignedActor,
    method: &str,
    path_with_query: &str,
    body: &[u8],
    purpose: &str,
    ts_offset_secs: i64,
    nonce: &str,
) -> Vec<(String, String)> {
    let ts = (h.clock.now().timestamp() + ts_offset_secs).to_string();
    let canonical = canonical_string(
        method,
        path_with_query,
        &ts,
        nonce,
        &body_sha256_hex(body),
        &actor.device_id.to_string(),
        purpose,
    );
    let sig = URL_SAFE_NO_PAD.encode(actor.signing.sign(canonical.as_bytes()).to_bytes());
    vec![
        (
            "authorization".to_string(),
            format!("Bearer {}", actor.access),
        ),
        (HEADER_DEVICE_ID.to_string(), actor.device_id.to_string()),
        (HEADER_POP_VERSION.to_string(), POP_DOMAIN.to_string()),
        (HEADER_PURPOSE.to_string(), purpose.to_string()),
        (HEADER_TIMESTAMP.to_string(), ts),
        (HEADER_NONCE.to_string(), nonce.to_string()),
        (HEADER_SIGNATURE.to_string(), sig),
    ]
}

fn replace_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    if let Some((_, slot)) = headers
        .iter_mut()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
    {
        *slot = value.to_string();
    } else {
        headers.push((name.to_string(), value.to_string()));
    }
}

fn fresh_nonce() -> String {
    Uuid::new_v4().simple().to_string()
}

fn assert_desktop_error(resp: &TestResp, status: StatusCode, code: &str) {
    assert_eq!(resp.status, status, "body: {}", resp.text());
    assert!(is_no_store(resp));
    assert_eq!(resp.json["error"], code, "body: {}", resp.text());
    assert!(
        !resp.json["message"].as_str().unwrap_or_default().is_empty(),
        "missing message: {}",
        resp.text()
    );
}

/// Perform a properly signed and purpose-bound PoP request.
async fn signed_call(
    h: &Harness,
    actor: &SignedActor,
    method: Method,
    path: &str,
    body: Option<Value>,
    purpose: &str,
) -> TestResp {
    let body_bytes = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let headers = build_pop_headers(
        h,
        actor,
        method.as_str(),
        path,
        &body_bytes,
        purpose,
        0,
        &fresh_nonce(),
    );
    raw_send(h, method, path, headers, body_bytes).await
}

async fn admin_call(
    h: &Harness,
    method: Method,
    path: &str,
    body: Option<Value>,
    token: Option<&str>,
) -> TestResp {
    let mut headers = Vec::new();
    if let Some(token) = token {
        headers.push(("authorization".to_string(), format!("Bearer {token}")));
    }
    let body_bytes = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    raw_send(h, method, path, headers, body_bytes).await
}

fn is_no_store(resp: &TestResp) -> bool {
    resp.headers
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        == Some("private, no-store")
}

fn candidate_json(release_id: &str, version: &str, target: &str) -> Value {
    let sha = "ab".repeat(32);
    json!({
        "release_id": release_id,
        "version": version,
        "target": target,
        "artifact_key": format!("candidates/{release_id}/{target}/{sha}/AgenTeam Setup.exe"),
        "sha256": sha,
        "size_bytes": 123_456_789_i64,
        "signature": "RWSIGNATUREuntrusted comment: test",
        "notes": "Developer beta notes",
        "pub_date": "2026-12-15T00:00:00Z",
        "source_sha": "0123456789abcdef0123456789abcdef01234567"
    })
}

async fn create_candidate(h: &Harness, body: Value) -> TestResp {
    admin_call(
        h,
        Method::POST,
        "/v1/desktop-updates/admin/candidates",
        Some(body),
        Some(ADMIN_TOKEN),
    )
    .await
}

async fn setup_harness(
    hub_store: Arc<dyn HubStore>,
    org_slug: &str,
    config: DesktopUpdatesConfig,
) -> (Harness, Uuid, SignedActor, SignedActor) {
    let h = Harness::with_desktop_updates(hub_store, AuthPolicy::default(), config);
    let now = h.clock.now();
    let team = h
        .store
        .create_team(org_slug, "AgenTeam Dev Team", 0, 0, now)
        .await
        .unwrap()
        .unwrap();
    let member = make_actor(&h, &format!("member-{org_slug}@example.com"), 11).await;
    let nonmember = make_actor(&h, &format!("outsider-{org_slug}@example.com"), 12).await;
    h.store
        .add_team_member(team.id, member.user_id, TeamRole::Member, now)
        .await
        .unwrap();
    (h, team.id, member, nonmember)
}

async fn run_full_suite(hub_store: Arc<dyn HubStore>, org_slug: &str, base_major: u32) {
    let mut config = test_config();
    config.org_slug = org_slug.to_string();
    let (h, team_id, member, nonmember) = setup_harness(hub_store, org_slug, config).await;
    let now = h.clock.now();
    let run_id = Uuid::new_v4().simple().to_string();
    let short = &run_id[..10];
    let rel = |label: &str| {
        let clean: String = label
            .chars()
            .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            .collect();
        let mut suffix = format!("{short}{clean}");
        while suffix.len() < 16 {
            suffix.push('0');
        }
        format!("rel_{suffix}")
    };
    let v = |minor: u32, patch: u32| format!("{base_major}.{minor}.{patch}");
    let target = "windows-x86_64";
    let mac_target = "darwin-aarch64";

    // ---------------------------------------------------------------- admin auth
    let path_create = "/v1/desktop-updates/admin/candidates";
    let create_body = candidate_json(&rel("admin-auth"), &v(0, 1), target);
    let resp = admin_call(
        &h,
        Method::POST,
        path_create,
        Some(create_body.clone()),
        None,
    )
    .await;
    assert_desktop_error(&resp, StatusCode::UNAUTHORIZED, "ADMIN_UNAUTHORIZED");
    let resp = admin_call(
        &h,
        Method::POST,
        path_create,
        Some(create_body.clone()),
        Some("wrong-admin-token"),
    )
    .await;
    assert_desktop_error(&resp, StatusCode::UNAUTHORIZED, "ADMIN_UNAUTHORIZED");
    let resp = admin_call(
        &h,
        Method::POST,
        path_create,
        Some(create_body.clone()),
        Some("pt_publisher_token_must_never_work"),
    )
    .await;
    assert_desktop_error(&resp, StatusCode::UNAUTHORIZED, "ADMIN_UNAUTHORIZED");

    // Disabled control plane (no configured admin token) returns uniform 503.
    {
        let disabled_store: Arc<dyn HubStore> = Arc::new(MemoryStore::new());
        let disabled = Harness::with_desktop_updates(
            disabled_store,
            AuthPolicy::default(),
            DesktopUpdatesConfig::default(),
        );
        let resp = admin_call(
            &disabled,
            Method::POST,
            path_create,
            Some(create_body.clone()),
            None,
        )
        .await;
        assert_desktop_error(
            &resp,
            StatusCode::SERVICE_UNAVAILABLE,
            "ADMIN_NOT_CONFIGURED",
        );
        let resp = admin_call(
            &disabled,
            Method::POST,
            path_create,
            Some(create_body.clone()),
            Some("anything"),
        )
        .await;
        assert_desktop_error(
            &resp,
            StatusCode::SERVICE_UNAVAILABLE,
            "ADMIN_NOT_CONFIGURED",
        );
    }
    // Misconfigured `pt_` admin token is never accepted (uniform 401).
    {
        let mut cfg = test_config();
        cfg.admin_token = Some("pt_should_be_rejected".to_string());
        let disabled =
            Harness::with_desktop_updates(Arc::new(MemoryStore::new()), AuthPolicy::default(), cfg);
        let resp = admin_call(
            &disabled,
            Method::POST,
            path_create,
            Some(create_body.clone()),
            Some("pt_should_be_rejected"),
        )
        .await;
        assert_desktop_error(&resp, StatusCode::UNAUTHORIZED, "ADMIN_UNAUTHORIZED");
    }

    // ------------------------------------------------------ candidate validation
    let mut bad = candidate_json(
        &rel("bad-version"),
        &format!("{base_major}.0.2-beta.1"),
        target,
    );
    let resp = create_candidate(&h, bad.clone()).await;
    assert_desktop_error(&resp, StatusCode::BAD_REQUEST, "INVALID_REQUEST");
    bad = candidate_json(&rel("bad-version2"), &format!("0{base_major}.0.2"), target);
    let resp = create_candidate(&h, bad).await;
    assert_desktop_error(&resp, StatusCode::BAD_REQUEST, "INVALID_REQUEST");

    // release_id must be strictly `rel_[a-z0-9]{16,48}`.
    for bad_id in [
        "rel_short".to_string(),
        format!("rel_{}", "a".repeat(49)),
        format!("rel_{}", "A".repeat(16)),
        format!("rel-{}", "a".repeat(16)),
        format!("rel_{}-abc", "a".repeat(12)),
        "rel_0123456789ABCDEF".to_string(),
    ] {
        let bad = candidate_json(&bad_id, &v(0, 2), target);
        let resp = create_candidate(&h, bad).await;
        assert_desktop_error(&resp, StatusCode::BAD_REQUEST, "INVALID_REQUEST");
    }
    let mut missing_id = candidate_json(&rel("missing-id"), &v(0, 2), target);
    missing_id.as_object_mut().unwrap().remove("release_id");
    let resp = create_candidate(&h, missing_id).await;
    assert_desktop_error(&resp, StatusCode::BAD_REQUEST, "INVALID_REQUEST");

    let mut bad = candidate_json(&rel("bad-sha"), &v(0, 2), target);
    bad["sha256"] = json!("AB".repeat(32));
    let resp = create_candidate(&h, bad).await;
    assert_desktop_error(&resp, StatusCode::BAD_REQUEST, "INVALID_REQUEST");

    let mut bad = candidate_json(&rel("bad-target"), &v(0, 2), "linux-x86_64");
    let resp = create_candidate(&h, bad.clone()).await;
    assert_desktop_error(&resp, StatusCode::BAD_REQUEST, "INVALID_REQUEST");
    bad["target"] = json!(target);

    let mut bad_size = candidate_json(&rel("bad-size"), &v(0, 2), target);
    bad_size["size_bytes"] = json!(0);
    let resp = create_candidate(&h, bad_size).await;
    assert_desktop_error(&resp, StatusCode::BAD_REQUEST, "INVALID_REQUEST");

    let mut bad_sig = candidate_json(&rel("bad-sig"), &v(0, 2), target);
    bad_sig["signature"] = json!("   ");
    let resp = create_candidate(&h, bad_sig).await;
    assert_desktop_error(&resp, StatusCode::BAD_REQUEST, "INVALID_REQUEST");

    // artifact_key must be prefix-bound to release_id/target/sha256 with
    // exactly one safe filename segment.
    let key_rel = rel("bad-key");
    let key_sha = "ab".repeat(32);
    let bad_keys = [
        "candidates/../escape.exe".to_string(),
        format!("other/{key_rel}/{target}/{key_sha}/setup.exe"),
        format!(
            "candidates/{}/{target}/{key_sha}/setup.exe",
            rel("otherrel")
        ),
        format!("candidates/{key_rel}/darwin-aarch64/{key_sha}/setup.exe"),
        format!(
            "candidates/{key_rel}/{target}/{}/setup.exe",
            "cd".repeat(32)
        ),
        format!("candidates/{key_rel}/{target}/{key_sha}/"),
        format!("candidates/{key_rel}/{target}/{key_sha}/sub/setup.exe"),
        format!("candidates/{key_rel}/{target}/{key_sha}/../setup.exe"),
        format!("candidates/{key_rel}/{target}/{key_sha}/.."),
        format!("candidates/{key_rel}/{target}/{key_sha}/."),
        format!("candidates/{key_rel}/{target}/{key_sha}/bad\\name.exe"),
        format!("candidates/{key_rel}/{target}/{key_sha}/bad\nname.exe"),
    ];
    for artifact_key in bad_keys {
        let mut body = candidate_json(&key_rel, &v(0, 2), target);
        body["artifact_key"] = json!(artifact_key);
        let resp = create_candidate(&h, body).await;
        assert_desktop_error(&resp, StatusCode::BAD_REQUEST, "INVALID_REQUEST");
    }

    // Successful create (STAGED) + duplicate target/version conflict.
    let rel_1 = rel("0816");
    let version_1 = v(0, 1);
    let resp = create_candidate(&h, candidate_json(&rel_1, &version_1, target)).await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.text());
    assert_eq!(resp.json["status"], "STAGED");
    assert_eq!(resp.json["release_id"], rel_1);
    let resp = create_candidate(&h, candidate_json(&rel("0816-dup"), &version_1, target)).await;
    assert_desktop_error(&resp, StatusCode::CONFLICT, "VERSION_CONFLICT");
    // Same version on another target is allowed.
    let rel_mac = rel("0816-mac");
    let resp = create_candidate(&h, candidate_json(&rel_mac, &version_1, mac_target)).await;
    assert_eq!(resp.status, StatusCode::CREATED);

    // ---------------------------------------------------------------- user auth
    let eligibility_path = "/v1/desktop-updates/eligibility";
    // No headers at all.
    let resp = raw_send(&h, Method::GET, eligibility_path, vec![], vec![]).await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    assert!(is_no_store(&resp));

    // Valid member / non-member eligibility.
    let mut headers = build_pop_headers(
        &h,
        &member,
        "GET",
        eligibility_path,
        &[],
        "eligibility",
        0,
        &fresh_nonce(),
    );
    headers.push(("user-agent".into(), "AgenTeam-Updater/0.8.19".into()));
    let resp = raw_send(&h, Method::GET, eligibility_path, headers, vec![]).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
    let observed = h.store.get_device(member.device_id).await.unwrap().unwrap();
    assert_eq!(observed.app_version.as_deref(), Some("0.8.19"));
    assert_eq!(observed.app_version_updated_at, Some(h.clock.now()));
    assert!(is_no_store(&resp));
    assert_eq!(resp.json["eligible"], true);
    assert_eq!(resp.json["org_slug"], org_slug);
    assert_eq!(resp.json["default_channel"], "stable");

    let resp = signed_call(
        &h,
        &nonmember,
        Method::GET,
        eligibility_path,
        None,
        "eligibility",
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.json["eligible"], false);

    // Wrong purpose header, wrong POP version, tampered signature, strict formats.
    let mut headers = build_pop_headers(
        &h,
        &member,
        "GET",
        eligibility_path,
        &[],
        "eligibility",
        0,
        &fresh_nonce(),
    );
    replace_header(&mut headers, HEADER_PURPOSE, "beta-check");
    let resp = raw_send(&h, Method::GET, eligibility_path, headers, vec![]).await;
    assert_desktop_error(&resp, StatusCode::UNAUTHORIZED, "POP_INVALID");

    let mut headers = build_pop_headers(
        &h,
        &member,
        "GET",
        eligibility_path,
        &[],
        "eligibility",
        0,
        &fresh_nonce(),
    );
    replace_header(&mut headers, HEADER_POP_VERSION, "AT-UPD-POP-2");
    let resp = raw_send(&h, Method::GET, eligibility_path, headers, vec![]).await;
    assert_desktop_error(&resp, StatusCode::UNAUTHORIZED, "POP_INVALID");

    let mut headers = build_pop_headers(
        &h,
        &member,
        "GET",
        eligibility_path,
        &[],
        "eligibility",
        0,
        &fresh_nonce(),
    );
    let mut sig = headers
        .iter()
        .find(|(k, _)| k == HEADER_SIGNATURE)
        .unwrap()
        .1
        .clone();
    let last = sig.pop().unwrap();
    sig.push(if last == 'A' { 'B' } else { 'A' });
    replace_header(&mut headers, HEADER_SIGNATURE, &sig);
    let resp = raw_send(&h, Method::GET, eligibility_path, headers, vec![]).await;
    assert_desktop_error(&resp, StatusCode::UNAUTHORIZED, "POP_INVALID");

    // Padded Base64url signature is rejected.
    let mut headers = build_pop_headers(
        &h,
        &member,
        "GET",
        eligibility_path,
        &[],
        "eligibility",
        0,
        &fresh_nonce(),
    );
    let sig = headers
        .iter()
        .find(|(k, _)| k == HEADER_SIGNATURE)
        .unwrap()
        .1
        .clone();
    replace_header(&mut headers, HEADER_SIGNATURE, &format!("{sig}=="));
    let resp = raw_send(&h, Method::GET, eligibility_path, headers, vec![]).await;
    assert_desktop_error(&resp, StatusCode::UNAUTHORIZED, "POP_INVALID");

    // Missing PoP header after valid Bearer -> uniform POP_INVALID.
    let mut headers = build_pop_headers(
        &h,
        &member,
        "GET",
        eligibility_path,
        &[],
        "eligibility",
        0,
        &fresh_nonce(),
    );
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case(HEADER_SIGNATURE));
    let resp = raw_send(&h, Method::GET, eligibility_path, headers, vec![]).await;
    assert_desktop_error(&resp, StatusCode::UNAUTHORIZED, "POP_INVALID");

    // Timestamp skew: ±300 accepted at boundary, ±301 rejected.
    for offset in [-300_i64, 300_i64] {
        let headers = build_pop_headers(
            &h,
            &member,
            "GET",
            eligibility_path,
            &[],
            "eligibility",
            offset,
            &fresh_nonce(),
        );
        let resp = raw_send(&h, Method::GET, eligibility_path, headers, vec![]).await;
        assert_eq!(resp.status, StatusCode::OK, "offset {offset}");
    }
    for offset in [-301_i64, 301_i64] {
        let headers = build_pop_headers(
            &h,
            &member,
            "GET",
            eligibility_path,
            &[],
            "eligibility",
            offset,
            &fresh_nonce(),
        );
        let resp = raw_send(&h, Method::GET, eligibility_path, headers, vec![]).await;
        assert_desktop_error(&resp, StatusCode::UNAUTHORIZED, "POP_INVALID");
    }

    // Nonce replay rejected; strict `^[0-9a-f]{16,64}$` nonce enforced.
    let replay_nonce = fresh_nonce();
    let headers = build_pop_headers(
        &h,
        &member,
        "GET",
        eligibility_path,
        &[],
        "eligibility",
        0,
        &replay_nonce,
    );
    let resp = raw_send(&h, Method::GET, eligibility_path, headers.clone(), vec![]).await;
    assert_eq!(resp.status, StatusCode::OK);
    let resp = raw_send(&h, Method::GET, eligibility_path, headers, vec![]).await;
    assert_desktop_error(&resp, StatusCode::UNAUTHORIZED, "POP_INVALID");

    for bad_nonce in [
        "a".repeat(65),
        "a".repeat(15),
        format!("nonce-{}", Uuid::new_v4().simple()),
        "0123456789ABCDEF".to_string(),
        "0123456789abcdeZ".to_string(),
    ] {
        let headers = build_pop_headers(
            &h,
            &member,
            "GET",
            eligibility_path,
            &[],
            "eligibility",
            0,
            &bad_nonce,
        );
        let resp = raw_send(&h, Method::GET, eligibility_path, headers, vec![]).await;
        assert_desktop_error(&resp, StatusCode::UNAUTHORIZED, "POP_INVALID");
    }

    // Device belonging to another user rejected even with valid member token.
    let mut headers = build_pop_headers(
        &h,
        &member,
        "GET",
        eligibility_path,
        &[],
        "eligibility",
        0,
        &fresh_nonce(),
    );
    replace_header(
        &mut headers,
        HEADER_DEVICE_ID,
        &nonmember.device_id.to_string(),
    );
    let resp = raw_send(&h, Method::GET, eligibility_path, headers, vec![]).await;
    assert_desktop_error(&resp, StatusCode::UNAUTHORIZED, "POP_INVALID");

    // Revoked device revokes its sessions, so Bearer parsing fails first.
    let revoked_actor = make_actor(&h, &format!("revoked-{org_slug}@example.com"), 13).await;
    h.store
        .revoke_device(revoked_actor.device_id, now)
        .await
        .unwrap();
    let resp = signed_call(
        &h,
        &revoked_actor,
        Method::GET,
        eligibility_path,
        None,
        "eligibility",
    )
    .await;
    assert_desktop_error(&resp, StatusCode::UNAUTHORIZED, "UNAUTHORIZED");

    // Device without Ed25519 pubkey rejected.
    let no_key_actor = make_actor(&h, &format!("nokey-{org_slug}@example.com"), 14).await;
    let now = h.clock.now();
    let keyless_device = h
        .store
        .create_device(
            no_key_actor.user_id,
            "Keyless",
            Platform::Windows,
            None,
            now,
        )
        .await
        .unwrap();
    let keyless_access = format!("at_nokey{}", Uuid::new_v4().simple());
    h.store
        .insert_session(
            no_key_actor.user_id,
            keyless_device.id,
            NewTokens {
                session_id: Uuid::new_v4(),
                access_hash: token_digest(&keyless_access),
                access_expires_at: now + Duration::hours(2),
                refresh_hash: vec![19; 32],
                refresh_expires_at: now + Duration::days(7),
                created_at: now,
            },
        )
        .await
        .unwrap();
    let keyless = SignedActor {
        user_id: no_key_actor.user_id,
        device_id: keyless_device.id,
        access: keyless_access,
        signing: SigningKey::from_bytes(&[19u8; 32]),
    };
    let resp = signed_call(
        &h,
        &keyless,
        Method::GET,
        eligibility_path,
        None,
        "eligibility",
    )
    .await;
    assert_desktop_error(&resp, StatusCode::UNAUTHORIZED, "POP_INVALID");
    let latest_path = format!("/v1/desktop-updates/beta/latest/{target}");
    // Empty head -> 204 with no-store.
    let resp = signed_call(&h, &member, Method::GET, &latest_path, None, "beta-check").await;
    assert_eq!(resp.status, StatusCode::NO_CONTENT);
    assert!(is_no_store(&resp));

    // Non-member -> 403 with message.
    let resp = signed_call(
        &h,
        &nonmember,
        Method::GET,
        &latest_path,
        None,
        "beta-check",
    )
    .await;
    assert_desktop_error(&resp, StatusCode::FORBIDDEN, "BETA_NOT_ELIGIBLE");

    // Unknown target -> 404 INVALID_TARGET.
    let unknown_path = "/v1/desktop-updates/beta/latest/linux-x86_64";
    let resp = signed_call(&h, &member, Method::GET, unknown_path, None, "beta-check").await;
    assert_desktop_error(&resp, StatusCode::NOT_FOUND, "INVALID_TARGET");

    // PoP path tampering: signature covers path without query, request adds query.
    let body_bytes = Vec::new();
    let headers = build_pop_headers(
        &h,
        &member,
        "GET",
        &latest_path,
        &body_bytes,
        "beta-check",
        0,
        &fresh_nonce(),
    );
    let tampered_path = format!("{latest_path}?current_version=0.0.1");
    let resp = raw_send(&h, Method::GET, &tampered_path, headers, body_bytes).await;
    assert_desktop_error(&resp, StatusCode::UNAUTHORIZED, "POP_INVALID");

    // Activate candidate -> latest returns Tauri-compatible payload.
    let resp = admin_call(
        &h,
        Method::POST,
        &format!("/v1/desktop-updates/admin/candidates/{rel_1}/activate"),
        None,
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
    assert_eq!(resp.json["status"], "ACTIVE");
    assert_eq!(resp.json["generation"], 1);
    assert_eq!(resp.json["active_release_id"], rel_1);

    let resp = signed_call(&h, &member, Method::GET, &latest_path, None, "beta-check").await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
    assert!(is_no_store(&resp));
    assert_eq!(resp.json["version"], version_1);
    assert_eq!(resp.json["notes"], "Developer beta notes");
    assert_eq!(resp.json["channel"], "beta");
    assert_eq!(resp.json["release_id"], rel_1);
    assert_eq!(resp.json["sha256"], "ab".repeat(32));
    assert_eq!(resp.json["size_bytes"], 123_456_789_i64);
    assert_eq!(resp.json["generation"], 1);
    let platform = &resp.json["platforms"][target];
    let url = platform["url"].as_str().unwrap();
    assert_eq!(platform["signature"], "RWSIGNATUREuntrusted comment: test");
    assert!(url.starts_with(&format!(
        "https://{R2_ACCOUNT_ID}.r2.cloudflarestorage.com/{R2_BUCKET}/candidates/{rel_1}/{target}/"
    )));
    assert!(url.contains("AgenTeam%20Setup.exe?"));
    assert!(url.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
    assert!(url.contains("X-Amz-Expires=300"));
    assert!(url.contains("X-Amz-SignedHeaders=host"));
    assert!(url.contains(&format!("X-Amz-Credential={R2_ACCESS_KEY_ID}%2F")));
    assert!(url.contains("%2Fauto%2Fs3%2Faws4_request"));
    assert!(url.contains("X-Amz-Signature="));
    assert!(!url.contains(R2_SECRET));
    assert!(!resp.text().contains(R2_SECRET));
    assert!(!resp.text().contains(ADMIN_TOKEN));
    assert!(!resp.text().contains(&member.access));

    let expected_expiry = h.clock.now() + Duration::seconds(300);
    let expires_at: DateTime<Utc> =
        DateTime::parse_from_rfc3339(resp.json["expires_at"].as_str().unwrap())
            .unwrap()
            .with_timezone(&Utc);
    assert_eq!(expires_at, expected_expiry);

    // current_version comparison is strict SemVer; invalid values do not bypass.
    let newer = format!("{latest_path}?current_version={}", v(0, 2));
    let resp = signed_call(&h, &member, Method::GET, &newer, None, "beta-check").await;
    assert_eq!(resp.status, StatusCode::NO_CONTENT);
    let same = format!("{latest_path}?current_version={version_1}");
    let resp = signed_call(&h, &member, Method::GET, &same, None, "beta-check").await;
    assert_eq!(resp.status, StatusCode::NO_CONTENT);
    let older = format!("{latest_path}?current_version={}", v(0, 0));
    let resp = signed_call(&h, &member, Method::GET, &older, None, "beta-check").await;
    assert_eq!(resp.status, StatusCode::OK);
    let invalid = format!("{latest_path}?current_version={version_1}-beta.1");
    let resp = signed_call(&h, &member, Method::GET, &invalid, None, "beta-check").await;
    assert_desktop_error(&resp, StatusCode::BAD_REQUEST, "INVALID_VERSION");
    let dup = format!("{latest_path}?current_version={version_1}&current_version={version_1}");
    let resp = signed_call(&h, &member, Method::GET, &dup, None, "beta-check").await;
    assert_desktop_error(&resp, StatusCode::BAD_REQUEST, "INVALID_REQUEST");

    // ----------------------------------------------------- authorize-install
    let authz_path = "/v1/desktop-updates/beta/authorize-install";
    let authz_body = json!({
        "release_id": rel_1,
        "target": target,
        "version": version_1,
        "sha256": "ab".repeat(32),
    });
    let resp = signed_call(
        &h,
        &member,
        Method::POST,
        authz_path,
        Some(authz_body.clone()),
        "authorize-install",
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
    assert!(is_no_store(&resp));
    assert_eq!(resp.json["authorized"], true);
    assert_eq!(resp.json["release_id"], rel_1);
    assert_eq!(resp.json["version"], version_1);
    assert_eq!(resp.json["generation"], 1);

    // §3.1 validation order: Bearer/PoP (401) -> body validation (400) ->
    // membership (403) -> lookup (404) -> revoked (410) -> state (409).
    let invalid_bodies = [
        {
            let mut b = authz_body.clone();
            b["release_id"] = json!("bad-release-id");
            b
        },
        {
            let mut b = authz_body.clone();
            b["target"] = json!("linux-x86_64");
            b
        },
        {
            let mut b = authz_body.clone();
            b["version"] = json!(format!("{version_1}-beta.1"));
            b
        },
        {
            let mut b = authz_body.clone();
            b["sha256"] = json!("AB".repeat(32));
            b
        },
        {
            let mut b = authz_body.clone();
            b.as_object_mut().unwrap().remove("sha256");
            b
        },
    ];
    for invalid_body in &invalid_bodies {
        let resp = signed_call(
            &h,
            &member,
            Method::POST,
            authz_path,
            Some(invalid_body.clone()),
            "authorize-install",
        )
        .await;
        assert_desktop_error(&resp, StatusCode::BAD_REQUEST, "INVALID_REQUEST");
        // Validation (400) runs before membership check (403).
        let resp = signed_call(
            &h,
            &nonmember,
            Method::POST,
            authz_path,
            Some(invalid_body.clone()),
            "authorize-install",
        )
        .await;
        assert_desktop_error(&resp, StatusCode::BAD_REQUEST, "INVALID_REQUEST");
    }

    // Malformed JSON with valid PoP -> 400 INVALID_REQUEST.
    {
        let malformed = br#"{"release_id":"#;
        let headers = build_pop_headers(
            &h,
            &member,
            "POST",
            authz_path,
            malformed,
            "authorize-install",
            0,
            &fresh_nonce(),
        );
        let resp = raw_send(&h, Method::POST, authz_path, headers, malformed.to_vec()).await;
        assert_desktop_error(&resp, StatusCode::BAD_REQUEST, "INVALID_REQUEST");
    }

    // Non-member gets 403 before release lookup, even for a missing release.
    let missing = json!({
        "release_id": rel("does-not-exist"),
        "target": target,
        "version": version_1,
        "sha256": "ab".repeat(32),
    });
    let resp = signed_call(
        &h,
        &nonmember,
        Method::POST,
        authz_path,
        Some(missing.clone()),
        "authorize-install",
    )
    .await;
    assert_desktop_error(&resp, StatusCode::FORBIDDEN, "BETA_NOT_ELIGIBLE");
    let resp = signed_call(
        &h,
        &nonmember,
        Method::POST,
        authz_path,
        Some(authz_body.clone()),
        "authorize-install",
    )
    .await;
    assert_desktop_error(&resp, StatusCode::FORBIDDEN, "BETA_NOT_ELIGIBLE");
    let resp = signed_call(
        &h,
        &member,
        Method::POST,
        authz_path,
        Some(missing),
        "authorize-install",
    )
    .await;
    assert_desktop_error(&resp, StatusCode::NOT_FOUND, "RELEASE_NOT_FOUND");

    // Wrong purpose header/signature purpose.
    let bad_purpose = authz_body.clone();
    let body_bytes = serde_json::to_vec(&bad_purpose).unwrap();
    let headers = build_pop_headers(
        &h,
        &member,
        "POST",
        authz_path,
        &body_bytes,
        "beta-check",
        0,
        &fresh_nonce(),
    );
    let resp = raw_send(&h, Method::POST, authz_path, headers, body_bytes.clone()).await;
    assert_desktop_error(&resp, StatusCode::UNAUTHORIZED, "POP_INVALID");

    // Tampered body with a signature made for the original body.
    let headers = build_pop_headers(
        &h,
        &member,
        "POST",
        authz_path,
        &body_bytes,
        "authorize-install",
        0,
        &fresh_nonce(),
    );
    let mut tampered = bad_purpose.clone();
    tampered["version"] = json!(v(9, 9));
    let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
    let resp = raw_send(&h, Method::POST, authz_path, headers, tampered_bytes).await;
    assert_desktop_error(&resp, StatusCode::UNAUTHORIZED, "POP_INVALID");

    // Metadata mismatch -> 409 RELEASE_STATE_CONFLICT.
    let mut mismatch = authz_body.clone();
    mismatch["sha256"] = json!("cd".repeat(32));
    let resp = signed_call(
        &h,
        &member,
        Method::POST,
        authz_path,
        Some(mismatch),
        "authorize-install",
    )
    .await;
    assert_desktop_error(&resp, StatusCode::CONFLICT, "RELEASE_STATE_CONFLICT");

    let mut mismatch = authz_body.clone();
    mismatch["version"] = json!(v(9, 9));
    let resp = signed_call(
        &h,
        &member,
        Method::POST,
        authz_path,
        Some(mismatch),
        "authorize-install",
    )
    .await;
    assert_desktop_error(&resp, StatusCode::CONFLICT, "RELEASE_STATE_CONFLICT");

    // Staged (not activated) candidate -> 409 RELEASE_STATE_CONFLICT.
    let rel_staged = rel("staged");
    let version_staged = v(1, 0);
    let resp = create_candidate(&h, candidate_json(&rel_staged, &version_staged, target)).await;
    assert_eq!(resp.status, StatusCode::CREATED);
    let staged_body = json!({
        "release_id": rel_staged,
        "target": target,
        "version": version_staged,
        "sha256": "ab".repeat(32),
    });
    let resp = signed_call(
        &h,
        &member,
        Method::POST,
        authz_path,
        Some(staged_body),
        "authorize-install",
    )
    .await;
    assert_desktop_error(&resp, StatusCode::CONFLICT, "RELEASE_STATE_CONFLICT");

    // ------------------------------------------------ revoke tombstone & 410
    // Revoking a non-head candidate keeps the current head and generation.
    let resp = admin_call(
        &h,
        Method::POST,
        &format!("/v1/desktop-updates/admin/candidates/{rel_staged}/revoke"),
        None,
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
    assert_eq!(resp.json["status"], "REVOKED");
    assert_eq!(resp.json["generation"], 1);
    assert_eq!(resp.json["active_release_id"], rel_1);

    let resp = admin_call(
        &h,
        Method::POST,
        &format!("/v1/desktop-updates/admin/candidates/{rel_1}/revoke"),
        Some(json!({ "reason": "bad signature" })),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
    assert_eq!(resp.json["status"], "REVOKED");
    assert_eq!(resp.json["generation"], 2);
    assert!(resp.json["active_release_id"].is_null());
    assert_eq!(resp.json["revoked_reason"], "bad signature");

    // Repeated revoke is idempotent: no extra generation bump.
    let resp = admin_call(
        &h,
        Method::POST,
        &format!("/v1/desktop-updates/admin/candidates/{rel_1}/revoke"),
        None,
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
    assert_eq!(resp.json["status"], "REVOKED");
    assert_eq!(resp.json["generation"], 2);
    assert!(resp.json["active_release_id"].is_null());

    // Head cleared -> 204.
    let resp = signed_call(&h, &member, Method::GET, &latest_path, None, "beta-check").await;
    assert_eq!(resp.status, StatusCode::NO_CONTENT);

    // Authorize-install returns 410 with exact message.
    let resp = signed_call(
        &h,
        &member,
        Method::POST,
        authz_path,
        Some(authz_body.clone()),
        "authorize-install",
    )
    .await;
    assert_desktop_error(&resp, StatusCode::GONE, "RELEASE_REVOKED");
    assert_eq!(resp.json["message"], "此版本已撤回");
    assert_eq!(resp.json["release_id"], rel_1);

    // Permanent tombstone: cannot reactivate or promote; cannot reuse version.
    let resp = admin_call(
        &h,
        Method::POST,
        &format!("/v1/desktop-updates/admin/candidates/{rel_1}/activate"),
        None,
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(resp.status, StatusCode::CONFLICT);
    assert_eq!(resp.json["error"], "RELEASE_REVOKED");
    let resp = admin_call(
        &h,
        Method::POST,
        &format!("/v1/desktop-updates/admin/candidates/{rel_1}/promote"),
        None,
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(resp.status, StatusCode::CONFLICT);
    assert_eq!(resp.json["error"], "RELEASE_REVOKED");
    let resp = create_candidate(&h, candidate_json(&rel("0816-reuse"), &version_1, target)).await;
    assert_desktop_error(&resp, StatusCode::CONFLICT, "TOMBSTONE_CONFLICT");
    // Unknown candidate admin actions -> 404.
    let resp = admin_call(
        &h,
        Method::POST,
        &format!(
            "/v1/desktop-updates/admin/candidates/{}/activate",
            rel("nope")
        ),
        None,
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(resp.status, StatusCode::NOT_FOUND);
    let resp = admin_call(
        &h,
        Method::POST,
        &format!(
            "/v1/desktop-updates/admin/candidates/{}/revoke",
            rel("nope")
        ),
        None,
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(resp.status, StatusCode::NOT_FOUND);
    let resp = admin_call(
        &h,
        Method::POST,
        &format!(
            "/v1/desktop-updates/admin/candidates/{}/promote",
            rel("nope")
        ),
        None,
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(resp.status, StatusCode::NOT_FOUND);

    // Activate a newer release after revoke clears head: generation increments again.
    let rel_2 = rel("0817");
    let version_2 = v(1, 1);
    let resp = create_candidate(&h, candidate_json(&rel_2, &version_2, target)).await;
    assert_eq!(resp.status, StatusCode::CREATED);
    let resp = admin_call(
        &h,
        Method::POST,
        &format!("/v1/desktop-updates/admin/candidates/{rel_2}/activate"),
        None,
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.json["generation"], 3);
    assert_eq!(resp.json["active_release_id"], rel_2);
    let resp = admin_call(
        &h,
        Method::POST,
        &format!("/v1/desktop-updates/admin/candidates/{rel_2}/promote"),
        Some(json!({ "promoted_by": "release-bot" })),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
    assert_eq!(resp.json["status"], "PROMOTED");
    assert_eq!(resp.json["promoted_by"], "release-bot");
    // Idempotent retry of the same release_id.
    let resp = admin_call(
        &h,
        Method::POST,
        &format!("/v1/desktop-updates/admin/candidates/{rel_2}/promote"),
        None,
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.json["status"], "PROMOTED");

    // Lower version cannot be promoted once a higher version is PROMOTED.
    let rel_low = rel("lower");
    let version_low = v(0, 9);
    let resp = create_candidate(&h, candidate_json(&rel_low, &version_low, target)).await;
    assert_eq!(resp.status, StatusCode::CREATED);
    let resp = admin_call(
        &h,
        Method::POST,
        &format!("/v1/desktop-updates/admin/candidates/{rel_low}/promote"),
        None,
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_desktop_error(&resp, StatusCode::CONFLICT, "VERSION_NOT_MONOTONIC");
    assert!(resp.json.get("existing_max").is_none());

    // Monotonicity is per target: darwin promotion is independent.
    let rel_mac_new = rel("mac-0818");
    let version_mac = v(1, 2);
    let resp = create_candidate(&h, candidate_json(&rel_mac_new, &version_mac, mac_target)).await;
    assert_eq!(resp.status, StatusCode::CREATED);
    let resp = admin_call(
        &h,
        Method::POST,
        &format!("/v1/desktop-updates/admin/candidates/{rel_mac_new}/promote"),
        None,
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
    assert_eq!(resp.json["status"], "PROMOTED");

    // Promoted release remains a valid beta head / install authorization.
    let resp = signed_call(&h, &member, Method::GET, &latest_path, None, "beta-check").await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.json["version"], version_2);
    let authz_2 = json!({
        "release_id": rel_2,
        "target": target,
        "version": version_2,
        "sha256": "ab".repeat(32),
    });
    let resp = signed_call(
        &h,
        &member,
        Method::POST,
        authz_path,
        Some(authz_2),
        "authorize-install",
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.json["generation"], 3);

    // ---------------------------------------- real-time membership removal
    assert!(h
        .store
        .remove_team_member(team_id, member.user_id)
        .await
        .unwrap());
    let resp = signed_call(
        &h,
        &member,
        Method::GET,
        eligibility_path,
        None,
        "eligibility",
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.json["eligible"], false);
    let resp = signed_call(&h, &member, Method::GET, &latest_path, None, "beta-check").await;
    assert_desktop_error(&resp, StatusCode::FORBIDDEN, "BETA_NOT_ELIGIBLE");
}

#[tokio::test]
async fn memory_store_beta_channel_and_control_plane() {
    run_full_suite(Arc::new(MemoryStore::new()), "agenteam-dev", 8000).await;
}

#[tokio::test]
async fn postgres_store_beta_channel_and_control_plane() {
    let Ok(url) = std::env::var("HUB_TEST_DATABASE_URL") else {
        eprintln!("skipped: HUB_TEST_DATABASE_URL not set");
        return;
    };
    let pg = Arc::new(PgStore::connect(&url, 5).await.expect("connect pg"));
    pg.migrate().await.expect("migrate");
    let suffix = &Uuid::new_v4().simple().to_string()[..8];
    let base_major = 1000 + (Uuid::new_v4().as_u128() % 900_000) as u32;
    run_full_suite(pg.clone(), &format!("agenteam-dev-{suffix}"), base_major).await;
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Capture {
    type Writer = Capture;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test]
async fn presigned_urls_secrets_and_tokens_never_reach_logs() {
    const LOG_ADMIN_TOKEN: &str = "log-admin-SECRET-marker-4137";
    const LOG_R2_SECRET: &str = "log-r2-SECRET-marker-9182";
    let cap = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .without_time()
        .with_writer(cap.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let mut config = test_config();
    config.admin_token = Some(LOG_ADMIN_TOKEN.to_string());
    config.r2.as_mut().unwrap().secret_access_key = LOG_R2_SECRET.to_string();
    let (h, _team_id, member, _nonmember) =
        setup_harness(Arc::new(MemoryStore::new()), "agenteam-dev", config).await;

    let rel = "rel_logflow0123456789";
    let resp = admin_call(
        &h,
        Method::POST,
        "/v1/desktop-updates/admin/candidates",
        Some(candidate_json(rel, "0.9.1", "windows-x86_64")),
        Some(LOG_ADMIN_TOKEN),
    )
    .await;
    assert_eq!(resp.status, StatusCode::CREATED);
    let resp = admin_call(
        &h,
        Method::POST,
        &format!("/v1/desktop-updates/admin/candidates/{rel}/activate"),
        None,
        Some(LOG_ADMIN_TOKEN),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK);
    let resp = signed_call(
        &h,
        &member,
        Method::GET,
        "/v1/desktop-updates/beta/latest/windows-x86_64?current_version=0.9.0",
        None,
        "beta-check",
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert!(resp.json["platforms"]["windows-x86_64"]["url"]
        .as_str()
        .unwrap()
        .contains("X-Amz-Signature="));
    // Failed admin auth and failed PoP also log without secrets.
    admin_call(
        &h,
        Method::POST,
        &format!("/v1/desktop-updates/admin/candidates/{rel}/revoke"),
        None,
        Some("wrong-token"),
    )
    .await;
    let authz = json!({
        "release_id": rel,
        "target": "windows-x86_64",
        "version": "0.9.1",
        "sha256": "ab".repeat(32),
    });
    let resp = signed_call(
        &h,
        &member,
        Method::POST,
        "/v1/desktop-updates/beta/authorize-install",
        Some(authz.clone()),
        "authorize-install",
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK);
    let resp = admin_call(
        &h,
        Method::POST,
        &format!("/v1/desktop-updates/admin/candidates/{rel}/revoke"),
        None,
        Some(LOG_ADMIN_TOKEN),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK);
    let resp = signed_call(
        &h,
        &member,
        Method::POST,
        "/v1/desktop-updates/beta/authorize-install",
        Some(authz),
        "authorize-install",
    )
    .await;
    assert_eq!(resp.status, StatusCode::GONE);

    let bytes = cap.0.lock().unwrap().clone();
    let logs = String::from_utf8(bytes).expect("trace output was not UTF-8");
    assert!(!logs.contains(LOG_ADMIN_TOKEN), "admin token reached logs");
    assert!(!logs.contains(LOG_R2_SECRET), "R2 secret reached logs");
    assert!(
        !logs.contains(&member.access),
        "session bearer token reached logs"
    );
    assert!(
        !logs.contains("X-Amz-Signature"),
        "presigned URL query reached logs"
    );
    assert!(
        !logs.contains("X-Amz-Credential"),
        "presigned credential query reached logs"
    );
}
