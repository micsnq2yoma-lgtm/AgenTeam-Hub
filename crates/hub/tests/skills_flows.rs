//! Skills center over HTTP with the in-memory store and a test signing key.
//! No network, database or real credentials.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::http::{Method, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use common::{Harness, IP};
use ed25519_dalek::{Signer, SigningKey};
use hub::identity::Identifier;
use hub::service::AuthPolicy;
use hub::skills::{sha256_hex, signed_message, Role, TrustedKeys};
use hub::store::MemoryStore;
use serde_json::{json, Value};

const KEY_ID: &str = "skills-2026";

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[42u8; 32])
}

fn harness() -> Harness {
    let mut keys = BTreeMap::new();
    keys.insert(
        KEY_ID.to_string(),
        STANDARD.encode(signing_key().verifying_key().to_bytes()),
    );
    Harness::with_keys(
        Arc::new(MemoryStore::new()),
        AuthPolicy::default(),
        TrustedKeys::from_base64(&keys).unwrap(),
    )
}

fn publish_body(name: &str, version: &str, bundle: &[u8]) -> Value {
    signed_body(&signing_key(), KEY_ID, name, version, bundle)
}

fn signed_body(key: &SigningKey, key_id: &str, name: &str, version: &str, bundle: &[u8]) -> Value {
    let sha = sha256_hex(bundle);
    let sig = key.sign(signed_message(name, version, &sha).as_bytes());
    json!({
        "name": name,
        "version": version,
        "description": format!("{name} description"),
        "commit": "a1b2c3d",
        "sha256": sha,
        "key_id": key_id,
        "signature": STANDARD.encode(sig.to_bytes()),
        "bundle_base64": STANDARD.encode(bundle),
    })
}

struct Ctx {
    h: Harness,
    publisher: String,
    member: String,
    admin: String,
}

async fn setup() -> Ctx {
    let h = harness();
    let token = hub::crypto::random_token(hub::skills::PUBLISHER_TOKEN_PREFIX);
    h.hub_store
        .create_publisher_token(&hub::crypto::token_digest(&token), "ci", chrono::Utc::now())
        .await
        .unwrap();
    h.invite("member@example.com").await;
    h.invite("admin@example.com").await;
    let member = h.email_login("member@example.com").await["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let admin = h.email_login("admin@example.com").await["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(h
        .hub_store
        .set_role(
            &Identifier::email("admin@example.com").unwrap(),
            Role::Admin
        )
        .await
        .unwrap());
    Ctx {
        h,
        publisher: token,
        member,
        admin,
    }
}

impl Ctx {
    async fn publish(&self, body: Value) -> common::Resp {
        self.h
            .call(
                Method::POST,
                "/v1/publish/skills",
                Some(body),
                Some(&self.publisher),
                IP,
            )
            .await
    }

    async fn as_user(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        token: &str,
    ) -> common::Resp {
        self.h.call(method, path, body, Some(token), IP).await
    }
}

#[tokio::test]
async fn publishing_requires_a_publisher_token_not_a_user_token() {
    let c = setup().await;
    let body = publish_body("invoice-reimbursement", "20261202-a1b2c3d", b"zip-1");
    for token in [
        None,
        Some(c.member.as_str()),
        Some(c.admin.as_str()),
        Some("pt_unknown"),
    ] {
        let r =
            c.h.call(
                Method::POST,
                "/v1/publish/skills",
                Some(body.clone()),
                token,
                IP,
            )
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{token:?}");
        assert_eq!(r.code(), "invalid_token");
    }
    // A revoked publisher token stops working.
    let tokens = c.h.hub_store.list_publisher_tokens().await.unwrap();
    assert!(c
        .h
        .hub_store
        .revoke_publisher_token(tokens[0].id, chrono::Utc::now())
        .await
        .unwrap());
    assert_eq!(c.publish(body).await.code(), "invalid_token");
}

#[tokio::test]
async fn hub_refuses_bundles_it_cannot_verify() {
    let c = setup().await;
    // Bytes swapped after signing: sha256 no longer matches.
    let mut body = publish_body("s", "1", b"original");
    body["bundle_base64"] = json!(STANDARD.encode(b"tampered"));
    assert_eq!(c.publish(body).await.code(), "invalid_bundle");
    // Hash recomputed by an attacker, but the signature covers the original hash.
    let mut body = publish_body("s", "1", b"original");
    body["sha256"] = json!(sha256_hex(b"tampered"));
    body["bundle_base64"] = json!(STANDARD.encode(b"tampered"));
    assert_eq!(c.publish(body).await.code(), "invalid_signature");
    // Signed by a key Hub does not trust.
    let rogue = SigningKey::from_bytes(&[9u8; 32]);
    let r = c.publish(signed_body(&rogue, KEY_ID, "s", "1", b"x")).await;
    assert_eq!(r.code(), "invalid_signature");
    // Unknown key id.
    let r = c
        .publish(signed_body(&signing_key(), "other", "s", "1", b"x"))
        .await;
    assert_eq!(r.code(), "invalid_signature");
    // Signature for a different version cannot be replayed.
    let mut body = publish_body("s", "1", b"x");
    body["version"] = json!("2");
    assert_eq!(c.publish(body).await.code(), "invalid_signature");
    // Not base64 / bad names.
    let mut body = publish_body("s", "1", b"x");
    body["bundle_base64"] = json!("***");
    assert_eq!(c.publish(body).await.code(), "invalid_bundle");
    let body = publish_body("../evil", "1", b"x");
    assert_eq!(c.publish(body).await.code(), "invalid_request");
    // Nothing was stored by any of these.
    assert!(c.h.hub_store.list_skills().await.unwrap().is_empty());
}

#[tokio::test]
async fn publishing_is_idempotent_and_version_ids_are_immutable() {
    let c = setup().await;
    let r = c.publish(publish_body("s", "1", b"v1")).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(
        r.body,
        json!({ "name": "s", "version": "1", "created": true })
    );
    // Same version, same bytes: no-op.
    let r = c.publish(publish_body("s", "1", b"v1")).await;
    assert_eq!(
        (r.status, r.body["created"].clone()),
        (StatusCode::OK, json!(false))
    );
    // Same version, different bytes: refused.
    let r = c.publish(publish_body("s", "1", b"v1-changed")).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::CONFLICT, "version_exists")
    );
    // New version id with bytes identical to the current version: no new version.
    let r = c.publish(publish_body("s", "2", b"v1")).await;
    assert_eq!(r.body["created"], false);
    let r = c
        .as_user(Method::GET, "/v1/skills/s/versions", None, &c.member)
        .await;
    assert_eq!(r.body["versions"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn members_read_the_catalog_and_download_exact_signed_bytes() {
    let c = setup().await;
    assert_eq!(
        c.publish(publish_body("b-skill", "1", b"b1")).await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        c.publish(publish_body("a-skill", "1", b"a1")).await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        c.publish(publish_body("a-skill", "2", b"a2")).await.status,
        StatusCode::CREATED
    );

    let anon = c.h.call(Method::GET, "/v1/skills", None, None, IP).await;
    assert_eq!(anon.status, StatusCode::UNAUTHORIZED);

    let r = c.as_user(Method::GET, "/v1/skills", None, &c.member).await;
    assert_eq!(r.status, StatusCode::OK);
    let skills = r.body["skills"].as_array().unwrap();
    assert_eq!(skills.len(), 2);
    assert_eq!(skills[0]["name"], "a-skill");
    assert_eq!(skills[0]["policy"], "optional");
    assert_eq!(skills[0]["description"], "a-skill description");
    let cur = &skills[0]["current"];
    assert_eq!(cur["version"], "2");
    assert_eq!(cur["sha256"], sha256_hex(b"a2"));
    assert_eq!(cur["size"], 2);
    assert_eq!(cur["key_id"], KEY_ID);
    assert_eq!(cur["commit"], "a1b2c3d");
    assert_eq!(cur["yanked"], false);
    // The catalog carries everything a client needs to verify independently.
    let sig = STANDARD.decode(cur["signature"].as_str().unwrap()).unwrap();
    let sig = ed25519_dalek::Signature::from_slice(&sig).unwrap();
    signing_key()
        .verifying_key()
        .verify_strict(
            signed_message("a-skill", "2", &sha256_hex(b"a2")).as_bytes(),
            &sig,
        )
        .unwrap();

    let r = c
        .as_user(
            Method::GET,
            "/v1/skills/a-skill/versions/2/bundle",
            None,
            &c.member,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["content-type"], "application/zip");
    assert_eq!(r.headers["x-skill-sha256"], sha256_hex(b"a2").as_str());
    assert_eq!(r.body, json!("a2"));

    let r = c
        .as_user(Method::GET, "/v1/skills/a-skill/versions", None, &c.member)
        .await;
    let versions: Vec<_> = r.body["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["version"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(versions, ["2", "1"]);

    for path in [
        "/v1/skills/missing/versions",
        "/v1/skills/a-skill/versions/9/bundle",
        "/v1/skills/BAD/versions/1/bundle",
    ] {
        let r = c.as_user(Method::GET, path, None, &c.member).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn only_admins_change_policy_and_yank() {
    let c = setup().await;
    c.publish(publish_body("s", "1", b"v1")).await;
    for (method, path, body) in [
        (Method::GET, "/v1/admin/skills", None),
        (
            Method::PUT,
            "/v1/admin/skills/s/policy",
            Some(json!({ "policy": "required" })),
        ),
        (
            Method::POST,
            "/v1/admin/skills/s/versions/1/yank",
            Some(json!({ "reason": "x" })),
        ),
        (Method::DELETE, "/v1/admin/skills/s/versions/1/yank", None),
    ] {
        let r = c
            .as_user(method.clone(), path, body.clone(), &c.member)
            .await;
        assert_eq!(
            (r.status, r.code()),
            (StatusCode::FORBIDDEN, "forbidden"),
            "{path}"
        );
        let r = c.h.call(method, path, body, None, IP).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{path}");
    }

    let r = c
        .as_user(
            Method::PUT,
            "/v1/admin/skills/s/policy",
            Some(json!({ "policy": "required" })),
            &c.admin,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    let r = c.as_user(Method::GET, "/v1/skills", None, &c.member).await;
    assert_eq!(r.body["skills"][0]["policy"], "required");

    let r = c
        .as_user(
            Method::PUT,
            "/v1/admin/skills/s/policy",
            Some(json!({ "policy": "mandatory" })),
            &c.admin,
        )
        .await;
    assert_eq!(r.code(), "invalid_request");
    let r = c
        .as_user(
            Method::PUT,
            "/v1/admin/skills/nope/policy",
            Some(json!({ "policy": "optional" })),
            &c.admin,
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn yanking_rolls_clients_back_and_blocks_download() {
    let c = setup().await;
    c.publish(publish_body("s", "1", b"v1")).await;
    c.publish(publish_body("s", "2", b"v2")).await;
    let yank = |reason: &str| json!({ "reason": reason });

    let r = c
        .as_user(
            Method::POST,
            "/v1/admin/skills/s/versions/2/yank",
            Some(yank("broke receipts")),
            &c.admin,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = c.as_user(Method::GET, "/v1/skills", None, &c.member).await;
    assert_eq!(r.body["skills"][0]["current"]["version"], "1");
    let r = c
        .as_user(
            Method::GET,
            "/v1/skills/s/versions/2/bundle",
            None,
            &c.member,
        )
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::GONE, "version_yanked"));
    let r = c
        .as_user(Method::GET, "/v1/admin/skills", None, &c.admin)
        .await;
    assert_eq!(r.body["skills"][0]["versions"][0]["yanked"], true);
    assert_eq!(
        r.body["skills"][0]["versions"][0]["yank_reason"],
        "broke receipts"
    );

    // Republishing the yanked bytes under a new id is allowed: it is not current.
    // Yanking everything removes the Skill from the member catalog.
    c.as_user(
        Method::POST,
        "/v1/admin/skills/s/versions/1/yank",
        Some(yank("all bad")),
        &c.admin,
    )
    .await;
    let r = c.as_user(Method::GET, "/v1/skills", None, &c.member).await;
    assert_eq!(r.body["skills"], json!([]));

    // Restoring is idempotent and makes the version current again.
    for _ in 0..2 {
        let r = c
            .as_user(
                Method::DELETE,
                "/v1/admin/skills/s/versions/2/yank",
                None,
                &c.admin,
            )
            .await;
        assert_eq!(r.status, StatusCode::NO_CONTENT);
    }
    let r = c.as_user(Method::GET, "/v1/skills", None, &c.member).await;
    assert_eq!(r.body["skills"][0]["current"]["version"], "2");

    let r = c
        .as_user(
            Method::POST,
            "/v1/admin/skills/s/versions/9/yank",
            Some(yank("x")),
            &c.admin,
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = c
        .as_user(
            Method::POST,
            "/v1/admin/skills/s/versions/1/yank",
            Some(yank("   ")),
            &c.admin,
        )
        .await;
    assert_eq!(r.code(), "invalid_request");
}

#[tokio::test]
async fn install_reports_feed_admin_counts_for_active_devices_only() {
    let c = setup().await;
    c.publish(publish_body("s", "1", b"v1")).await;
    c.publish(publish_body("s", "2", b"v2")).await;
    let report = |items: Value| json!({ "installed": items });

    let r = c
        .as_user(
            Method::PUT,
            "/v1/devices/current/skills",
            Some(report(json!([
                { "name": "s", "version": "2" },
                { "name": "not-in-catalog", "version": "1" }
            ]))),
            &c.member,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    c.as_user(
        Method::PUT,
        "/v1/devices/current/skills",
        Some(report(json!([{ "name": "s", "version": "1" }]))),
        &c.admin,
    )
    .await;

    let r = c
        .as_user(Method::GET, "/v1/admin/skills", None, &c.admin)
        .await;
    assert_eq!(
        r.body["skills"][0]["installs"],
        json!([{ "version": "1", "devices": 1 }, { "version": "2", "devices": 1 }])
    );

    // A newer report replaces the old one for that device.
    c.as_user(
        Method::PUT,
        "/v1/devices/current/skills",
        Some(report(json!([]))),
        &c.member,
    )
    .await;
    let r = c
        .as_user(Method::GET, "/v1/admin/skills", None, &c.admin)
        .await;
    assert_eq!(
        r.body["skills"][0]["installs"],
        json!([{ "version": "1", "devices": 1 }])
    );

    // Logging out (device revoked) removes the device from the counts.
    let r = c
        .as_user(Method::POST, "/v1/auth/logout", None, &c.admin)
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let installs = c.h.hub_store.install_counts("s").await.unwrap();
    assert!(installs.is_empty(), "{installs:?}");

    // Malformed reports are refused.
    let r = c
        .as_user(
            Method::PUT,
            "/v1/devices/current/skills",
            Some(report(json!([{ "name": "Bad Name", "version": "1" }]))),
            &c.member,
        )
        .await;
    assert_eq!(r.code(), "invalid_request");
}

#[tokio::test]
async fn only_the_publish_route_accepts_large_bodies() {
    let c = setup().await;
    let bundle = vec![7u8; 200 * 1024];
    let r = c.publish(publish_body("big", "1", &bundle)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let r = c
        .as_user(
            Method::PUT,
            "/v1/devices/current/skills",
            Some(json!({ "installed": [], "pad": "x".repeat(20 * 1024) })),
            &c.member,
        )
        .await;
    assert_eq!(r.code(), "payload_too_large");
    // Bundles over 10 MiB are refused even on the publish route.
    let huge = vec![1u8; 10 * 1024 * 1024 + 1];
    let r = c.publish(publish_body("huge", "1", &huge)).await;
    assert_eq!(r.code(), "invalid_bundle");
}

#[tokio::test]
async fn skill_display_name_and_icon_url_metadata_roundtrip_and_compat() {
    let c = setup().await;

    // 1. Legacy publish without display_name/icon_url omits those fields from JSON.
    let r = c.publish(publish_body("legacy-skill", "1", b"l1")).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let cat = c.as_user(Method::GET, "/v1/skills", None, &c.member).await;
    assert_eq!(cat.status, StatusCode::OK);
    let entry = &cat.body["skills"][0];
    assert_eq!(entry["name"], "legacy-skill");
    assert!(entry.get("display_name").is_none(), "{entry:?}");
    assert!(entry.get("icon_url").is_none(), "{entry:?}");

    // 2. Publish with display_name and icon_data_url alias.
    let icon_png = format!("data:image/png;base64,{}", STANDARD.encode(b"fake-png"));
    let mut body = publish_body("eentmzk-pbs", "1.0.0", b"pbs-v1");
    body["display_name"] = json!("  麻醉科排班系统  ");
    body["icon_data_url"] = json!(icon_png.clone());
    let r = c.publish(body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);

    let cat = c.as_user(Method::GET, "/v1/skills", None, &c.member).await;
    let pbs = cat.body["skills"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "eentmzk-pbs")
        .unwrap();
    assert_eq!(pbs["display_name"], "麻醉科排班系统");
    assert_eq!(pbs["icon_url"], icon_png);

    // Admin list also exposes both fields.
    let admin = c
        .as_user(Method::GET, "/v1/admin/skills", None, &c.admin)
        .await;
    let admin_pbs = admin.body["skills"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "eentmzk-pbs")
        .unwrap();
    assert_eq!(admin_pbs["display_name"], "麻醉科排班系统");
    assert_eq!(admin_pbs["icon_url"], icon_png);

    // 3. New version without display_name/icon_url preserves existing metadata.
    let r = c
        .publish(publish_body("eentmzk-pbs", "1.0.1", b"pbs-v2"))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let cat = c.as_user(Method::GET, "/v1/skills", None, &c.member).await;
    let pbs = cat.body["skills"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "eentmzk-pbs")
        .unwrap();
    assert_eq!(pbs["display_name"], "麻醉科排班系统");
    assert_eq!(pbs["icon_url"], icon_png);

    // 4. New version with explicit display_name and https icon_url updates them.
    let mut body = publish_body("eentmzk-pbs", "1.0.2", b"pbs-v3");
    body["display_name"] = json!("麻醉科智能排班");
    body["icon_url"] = json!("https://cdn.example.com/eentmzk-pbs.svg");
    let r = c.publish(body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let cat = c.as_user(Method::GET, "/v1/skills", None, &c.member).await;
    let pbs = cat.body["skills"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "eentmzk-pbs")
        .unwrap();
    assert_eq!(pbs["display_name"], "麻醉科智能排班");
    assert_eq!(pbs["icon_url"], "https://cdn.example.com/eentmzk-pbs.svg");

    // 5. Invalid display_name and icon_url values are rejected with 400 invalid_request.
    for (field, bad_value) in [
        ("display_name", json!("   ")),
        ("display_name", json!("x".repeat(65))),
        ("display_name", json!("bad\nname")),
        ("icon_url", json!("javascript:alert(1)")),
        ("icon_url", json!("http://example.com/icon.png")),
        ("icon_url", json!("data:text/html;base64,PHNjcmlwdD4=")),
        (
            "icon_url",
            json!(format!(
                "data:image/png;base64,{}",
                STANDARD.encode(vec![0u8; 49 * 1024])
            )),
        ),
    ] {
        let mut body = publish_body("bad-meta", "1", b"bad");
        body[field] = bad_value;
        let r = c.publish(body).await;
        assert_eq!(
            (r.status, r.code()),
            (StatusCode::BAD_REQUEST, "invalid_request"),
            "field={field}"
        );
    }
}
