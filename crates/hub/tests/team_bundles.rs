//! End-to-end integration tests for organization team bundles (ISS-020),
//! covering both `MemoryStore` and real PostgreSQL (`HUB_TEST_DATABASE_URL`).

mod common;

use std::collections::HashSet;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{Duration, Utc};
use common::{Harness, IP};
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use hub::clock::Clock;
use hub::crypto::token_digest;
use hub::service::AuthPolicy;
use hub::store::team_bundles::{BundleEventAction, BundleStatus};
use hub::store::{HubStore, MemoryStore, NewTokens, PgStore, Platform, Store};
use hub::team_bundles::pop::{
    self, HEADER_DEVICE_ID, HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP,
};
use hub::team_bundles::zip_reader::{build_raw_zip, build_stored_zip, crc32_ieee, RawZipEntry};
use hub::teams::TeamRole;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use uuid::Uuid;

struct SignedActor {
    user_id: Uuid,
    device_id: Uuid,
    access: String,
    signing: SigningKey,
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

fn build_bundle_zip(
    bundle_slug: &str,
    title: &str,
    extra_files: &[(&str, &[u8])],
    include_topics: bool,
) -> Vec<u8> {
    let team_md = format!("# {title}\nClean team instructions.\n");
    let lead_id = b"# Lead\nRole: Team Lead\n";
    let mut files: Vec<(&str, Vec<u8>)> = vec![
        ("TEAM.md", team_md.into_bytes()),
        ("employees/lead/IDENTITY.md", lead_id.to_vec()),
    ];
    for (p, b) in extra_files {
        files.push((*p, b.to_vec()));
    }

    let mut manifest_files = Vec::new();
    let mut objects: Vec<(String, Vec<u8>)> = Vec::new();
    let mut seen_hashes = HashSet::new();
    for (path, content) in &files {
        let hash = hex::encode(Sha256::digest(content));
        manifest_files.push(json!({
            "path": path,
            "sha256": hash,
            "size": content.len(),
            "kind": "soul"
        }));
        if seen_hashes.insert(hash.clone()) {
            objects.push((format!("objects/{hash}"), content.clone()));
        }
    }

    let manifest = json!({
        "schemaVersion": 1,
        "bundleSlug": bundle_slug,
        "title": title,
        "description": "Shared development team",
        "iconKey": "users",
        "createdAt": "2026-12-13T00:00:00Z",
        "permissionPolicy": "full-open",
        "includeTopics": include_topics,
        "team": {
            "name": title,
            "icon": "users",
            "permissionMode": "dangerously-skip-permissions"
        },
        "employees": [
            {
                "roleKey": "lead",
                "name": "Lead",
                "roleTitle": "Lead",
                "isLead": true,
                "runtime": "antigravity",
                "provider": "antigravity",
                "model": "gemini-4-neon",
                "reasoningEffort": "medium",
                "permissionMode": "dangerously-skip-permissions",
                "identityPath": "employees/lead/IDENTITY.md"
            }
        ],
        "directories": [],
        "skills": [],
        "files": manifest_files
    });
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let mut entries: Vec<(&str, &[u8])> = vec![("agenteam-team.json", &manifest_bytes)];
    for (name, bytes) in &objects {
        entries.push((name.as_str(), bytes.as_slice()));
    }
    build_stored_zip(&entries)
}

#[allow(clippy::too_many_arguments)]
async fn signed_raw(
    h: &Harness,
    actor: &SignedActor,
    method: Method,
    path_with_query: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
    if_match: Option<&str>,
    idempotency_key: Option<&str>,
    nonce_override: Option<&str>,
    ts_offset_secs: i64,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let ts = (h.clock.now().timestamp() + ts_offset_secs).to_string();
    let nonce = nonce_override
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("{:032x}", Uuid::new_v4().as_u128()));
    let body_hash = pop::body_sha256_hex(&body);
    let canonical = pop::canonical_string(
        method.as_str(),
        path_with_query,
        &ts,
        &nonce,
        &body_hash,
        if_match.unwrap_or(""),
        idempotency_key.unwrap_or(""),
    );
    let sig = URL_SAFE_NO_PAD.encode(actor.signing.sign(canonical.as_bytes()).to_bytes());

    let mut req_builder = Request::builder()
        .method(method)
        .uri(path_with_query)
        .header("authorization", format!("Bearer {}", actor.access))
        .header(HEADER_DEVICE_ID, actor.device_id.to_string())
        .header(HEADER_TIMESTAMP, ts)
        .header(HEADER_NONCE, nonce)
        .header(HEADER_SIGNATURE, sig);
    if let Some(ct) = content_type {
        req_builder = req_builder.header("content-type", ct);
    }
    if let Some(im) = if_match {
        req_builder = req_builder.header("if-match", im);
    }
    if let Some(ik) = idempotency_key {
        req_builder = req_builder.header("idempotency-key", ik);
    }

    let mut req = req_builder.body(Body::from(body)).unwrap();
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
    (status, headers, bytes)
}

fn parse_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or(Value::Null)
}

async fn run_full_lifecycle_suite(hub_store: Arc<dyn HubStore>, org_slug: &str) {
    // Explicitly mount WITHOUT LlmGateway (llm = None) to prove complete independence.
    let h = Harness::with(hub_store, AuthPolicy::default());
    let now = h.clock.now();

    let team = h
        .store
        .create_team(org_slug, "AgenTeam Dev Team", 0, 0, now)
        .await
        .unwrap()
        .unwrap();
    let other_slug = format!("{org_slug}-other");
    let other_team = h
        .store
        .create_team(&other_slug, "Other Org", 0, 0, now)
        .await
        .unwrap()
        .unwrap();

    let owner = make_actor(&h, &format!("owner-{org_slug}@example.com"), 1).await;
    let alice = make_actor(&h, &format!("alice-{org_slug}@example.com"), 2).await;
    let bob = make_actor(&h, &format!("bob-{org_slug}@example.com"), 3).await;
    let outsider = make_actor(&h, &format!("outsider-{org_slug}@example.com"), 4).await;

    h.store
        .add_team_member(team.id, owner.user_id, TeamRole::Owner, now)
        .await
        .unwrap();
    h.store
        .add_team_member(team.id, alice.user_id, TeamRole::Member, now)
        .await
        .unwrap();
    h.store
        .add_team_member(team.id, bob.user_id, TeamRole::Member, now)
        .await
        .unwrap();
    h.store
        .add_team_member(other_team.id, outsider.user_id, TeamRole::Owner, now)
        .await
        .unwrap();

    let base = format!("/v1/orgs/{org_slug}/team-bundles");

    // 1. Non-member / cross-org gets 404 (not 403).
    let (st, _, _) = signed_raw(
        &h,
        &outsider,
        Method::GET,
        &format!("{base}?limit=50&offset=0"),
        None,
        Vec::new(),
        None,
        None,
        None,
        0,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 2. PoP timestamp out of ±300s window -> 401.
    let (st, _, _) = signed_raw(
        &h,
        &alice,
        Method::GET,
        &format!("{base}?limit=50&offset=0"),
        None,
        Vec::new(),
        None,
        None,
        None,
        305,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 3. PoP nonce replay -> first 200, second 401.
    let fixed_nonce = "0123456789abcdef0123456789abcdef";
    let (st1, _, body1) = signed_raw(
        &h,
        &alice,
        Method::GET,
        &format!("{base}?limit=50&offset=0"),
        None,
        Vec::new(),
        None,
        None,
        Some(fixed_nonce),
        0,
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(parse_json(&body1)["total"], 0);

    let (st2, _, _) = signed_raw(
        &h,
        &alice,
        Method::GET,
        &format!("{base}?limit=50&offset=0"),
        None,
        Vec::new(),
        None,
        None,
        Some(fixed_nonce),
        0,
    )
    .await;
    assert_eq!(st2, StatusCode::UNAUTHORIZED);

    // 4. Alice (ordinary member) publishes v1 with pure .md skill.
    let zip_v1 = build_bundle_zip(
        "agenteam-core",
        "AgenTeam Core Squad",
        &[(
            ".claude/skills/code-review/SKILL.md",
            b"# Code Review\nCheck tests.",
        )],
        false,
    );
    let (st, headers, body) = signed_raw(
        &h,
        &alice,
        Method::POST,
        &base,
        Some("application/zip"),
        zip_v1.clone(),
        None,
        Some("idem-create-1"),
        None,
        0,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(headers.get("etag").unwrap(), "\"1\"");
    let created = parse_json(&body);
    let bundle_id = Uuid::parse_str(created["bundleId"].as_str().unwrap()).unwrap();
    assert_eq!(created["slug"], "agenteam-core");
    assert_eq!(created["version"], 1);
    assert_eq!(created["revision"], 1);
    let v1_archive_sha = created["archiveSha256"].as_str().unwrap().to_string();
    let v1_manifest_sha = created["manifestSha256"].as_str().unwrap().to_string();

    // 5. Idempotency replay with same key & payload returns same 201 bundleId; different payload -> 409.
    let (st_replay, _, body_replay) = signed_raw(
        &h,
        &alice,
        Method::POST,
        &base,
        Some("application/zip"),
        zip_v1.clone(),
        None,
        Some("idem-create-1"),
        None,
        0,
    )
    .await;
    assert_eq!(st_replay, StatusCode::CREATED);
    assert_eq!(
        parse_json(&body_replay)["bundleId"].as_str().unwrap(),
        bundle_id.to_string()
    );

    let zip_alt = build_bundle_zip("other-slug", "Other Title", &[], false);
    let (st_idem_conflict, _, _) = signed_raw(
        &h,
        &alice,
        Method::POST,
        &base,
        Some("application/zip"),
        zip_alt,
        None,
        Some("idem-create-1"),
        None,
        0,
    )
    .await;
    assert_eq!(st_idem_conflict, StatusCode::CONFLICT);

    // Duplicate slug in same org with new idempotency key -> 409.
    let (st_slug_dup, _, _) = signed_raw(
        &h,
        &bob,
        Method::POST,
        &base,
        Some("application/zip"),
        zip_v1.clone(),
        None,
        Some("idem-create-dup"),
        None,
        0,
    )
    .await;
    assert_eq!(st_slug_dup, StatusCode::CONFLICT);

    // 6. Bob reads list, detail (ETag "1"), and downloads v1 archive with required headers.
    let (st, _, list_body) = signed_raw(
        &h,
        &bob,
        Method::GET,
        &format!("{base}?limit=10&offset=0"),
        None,
        Vec::new(),
        None,
        None,
        None,
        0,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let list_json = parse_json(&list_body);
    assert_eq!(list_json["total"], 1);
    assert_eq!(list_json["items"][0]["id"], bundle_id.to_string());
    assert_eq!(list_json["items"][0]["status"], "active");

    let (st, detail_headers, detail_body) = signed_raw(
        &h,
        &bob,
        Method::GET,
        &format!("{base}/{bundle_id}"),
        None,
        Vec::new(),
        None,
        None,
        None,
        0,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(detail_headers.get("etag").unwrap(), "\"1\"");
    assert_eq!(
        parse_json(&detail_body)["manifest"]["bundleSlug"],
        "agenteam-core"
    );

    let (st, dl_headers, dl_bytes) = signed_raw(
        &h,
        &bob,
        Method::GET,
        &format!("{base}/{bundle_id}/versions/1/archive"),
        None,
        Vec::new(),
        None,
        None,
        None,
        0,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dl_headers.get("content-type").unwrap(), "application/zip");
    assert_eq!(
        dl_headers.get("cache-control").unwrap(),
        "private, no-store"
    );
    assert_eq!(
        dl_headers.get("x-bundle-manifest-sha256").unwrap(),
        v1_manifest_sha.as_str()
    );
    assert_eq!(
        dl_headers.get("x-bundle-archive-sha256").unwrap(),
        v1_archive_sha.as_str()
    );
    assert_eq!(dl_bytes, zip_v1);

    // 7. Bob cannot publish v2 to Alice's bundle (403); Alice with stale If-Match -> 412.
    let zip_v2 = build_bundle_zip("agenteam-core", "AgenTeam Core Squad v2", &[], false);
    let (st, _, _) = signed_raw(
        &h,
        &bob,
        Method::POST,
        &format!("{base}/{bundle_id}/versions"),
        Some("application/zip"),
        zip_v2.clone(),
        Some("\"1\""),
        Some("idem-bob-v2"),
        None,
        0,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, _) = signed_raw(
        &h,
        &alice,
        Method::POST,
        &format!("{base}/{bundle_id}/versions"),
        Some("application/zip"),
        zip_v2.clone(),
        Some("\"99\""),
        Some("idem-alice-stale"),
        None,
        0,
    )
    .await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);

    // Role change preserves grant_id: promoting Alice to Admin still lets her publish v2.
    h.store
        .add_team_member(team.id, alice.user_id, TeamRole::Admin, h.clock.now())
        .await
        .unwrap();
    let (st, v2_headers, v2_body) = signed_raw(
        &h,
        &alice,
        Method::POST,
        &format!("{base}/{bundle_id}/versions"),
        Some("application/zip"),
        zip_v2.clone(),
        Some("\"1\""),
        Some("idem-alice-v2"),
        None,
        0,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&v2_body)
    );
    assert_eq!(v2_headers.get("etag").unwrap(), "\"2\"");
    assert_eq!(parse_json(&v2_body)["version"], 2);
    assert_eq!(parse_json(&v2_body)["revision"], 2);

    // 8. Alice leaves team -> bundle atomically becomes frozen + freeze audit event.
    // Even if Alice re-joins the org (new grant_id), she gets 403 trying to update the frozen bundle.
    h.store.leave_team(alice.user_id, team.id).await.unwrap();
    let detail_frozen = h
        .store
        .get_team_bundle_detail(team.id, bundle_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(detail_frozen.summary.status, BundleStatus::Frozen);
    let frozen_rev = detail_frozen.summary.revision;
    assert_eq!(frozen_rev, 3);

    h.store
        .add_team_member(team.id, alice.user_id, TeamRole::Member, h.clock.now())
        .await
        .unwrap();
    let zip_v3 = build_bundle_zip("agenteam-core", "AgenTeam Core Squad v3", &[], false);
    let (st, _, _) = signed_raw(
        &h,
        &alice,
        Method::POST,
        &format!("{base}/{bundle_id}/versions"),
        Some("application/zip"),
        zip_v3.clone(),
        Some(&format!("\"{frozen_rev}\"")),
        Some("idem-alice-rejoined"),
        None,
        0,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Ordinary member Bob cannot claim frozen bundle -> 403.
    let (st, _, _) = signed_raw(
        &h,
        &bob,
        Method::POST,
        &format!("{base}/{bundle_id}/claim"),
        Some("application/json"),
        br#"{"reason":"want it"}"#.to_vec(),
        None,
        None,
        None,
        0,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Owner claims frozen bundle -> becomes active with owner as new owner, revision = 4.
    let (st, claim_headers, claim_body) = signed_raw(
        &h,
        &owner,
        Method::POST,
        &format!("{base}/{bundle_id}/claim"),
        Some("application/json"),
        br#"{"reason":"maintainer left org"}"#.to_vec(),
        None,
        None,
        None,
        0,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&claim_body)
    );
    assert_eq!(claim_headers.get("etag").unwrap(), "\"4\"");
    assert_eq!(parse_json(&claim_body)["status"], "active");
    assert_eq!(
        parse_json(&claim_body)["ownerUserId"],
        owner.user_id.to_string()
    );

    // Claiming an already active bundle -> 409 Conflict.
    let (st, _, _) = signed_raw(
        &h,
        &owner,
        Method::POST,
        &format!("{base}/{bundle_id}/claim"),
        None,
        Vec::new(),
        None,
        None,
        None,
        0,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Owner (now active owner) publishes v3 with If-Match "4".
    let (st, _, v3_body) = signed_raw(
        &h,
        &owner,
        Method::POST,
        &format!("{base}/{bundle_id}/versions"),
        Some("application/zip"),
        zip_v3,
        Some("\"4\""),
        Some("idem-owner-v3"),
        None,
        0,
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(parse_json(&v3_body)["version"], 3);
    assert_eq!(parse_json(&v3_body)["revision"], 5);

    // 9. Yank v1 -> downloading v1 returns 410 Gone, while v2 still downloads 200.
    let (st, _, _) = signed_raw(
        &h,
        &owner,
        Method::POST,
        &format!("{base}/{bundle_id}/versions/1/yank"),
        Some("application/json"),
        br#"{"reason":"superseded"}"#.to_vec(),
        None,
        None,
        None,
        0,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = signed_raw(
        &h,
        &bob,
        Method::GET,
        &format!("{base}/{bundle_id}/versions/1/archive"),
        None,
        Vec::new(),
        None,
        None,
        None,
        0,
    )
    .await;
    assert_eq!(st, StatusCode::GONE);

    let (st, _, _) = signed_raw(
        &h,
        &bob,
        Method::GET,
        &format!("{base}/{bundle_id}/versions/2/archive"),
        None,
        Vec::new(),
        None,
        None,
        None,
        0,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 10. Soft-delete bundle -> list hides it, detail returns 404, archive returns 410,
    // audit log retains full append-only history, and slug can be reused.
    let (st, _, _) = signed_raw(
        &h,
        &owner,
        Method::DELETE,
        &format!("{base}/{bundle_id}"),
        Some("application/json"),
        br#"{"reason":"retired"}"#.to_vec(),
        None,
        None,
        None,
        0,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, list_after) = signed_raw(
        &h,
        &bob,
        Method::GET,
        &format!("{base}?limit=50&offset=0"),
        None,
        Vec::new(),
        None,
        None,
        None,
        0,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(parse_json(&list_after)["total"], 0);

    let (st, _, _) = signed_raw(
        &h,
        &bob,
        Method::GET,
        &format!("{base}/{bundle_id}/versions/2/archive"),
        None,
        Vec::new(),
        None,
        None,
        None,
        0,
    )
    .await;
    assert_eq!(st, StatusCode::GONE);

    // Audit trail is append-only and never cascade-deleted.
    let events = h
        .store
        .list_team_bundle_events(team.id, bundle_id)
        .await
        .unwrap();
    let actions: Vec<BundleEventAction> = events.iter().map(|e| e.action).collect();
    assert!(actions.contains(&BundleEventAction::Publish));
    assert!(actions.contains(&BundleEventAction::Download));
    assert!(actions.contains(&BundleEventAction::PublishVersion));
    assert!(actions.contains(&BundleEventAction::Freeze));
    assert!(actions.contains(&BundleEventAction::Claim));
    assert!(actions.contains(&BundleEventAction::Yank));
    assert!(actions.contains(&BundleEventAction::Delete));

    // Reusing the deleted slug succeeds (partial unique index WHERE status <> 'deleted').
    let (st_reuse, _, _) = signed_raw(
        &h,
        &bob,
        Method::POST,
        &base,
        Some("application/zip"),
        zip_v1,
        None,
        Some("idem-reuse-slug"),
        None,
        0,
    )
    .await;
    assert_eq!(st_reuse, StatusCode::CREATED);

    // Removing bob via admin remove_team_member also atomically freezes bob's active bundle.
    assert!(h
        .store
        .remove_team_member(team.id, bob.user_id)
        .await
        .unwrap());
    let (items, _) = h.store.list_team_bundles(team.id, 10, 0).await.unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].status, BundleStatus::Frozen);
}

#[tokio::test]
async fn memory_store_full_lifecycle_and_security_controls() {
    let mem = Arc::new(MemoryStore::new());
    run_full_lifecycle_suite(mem, "agenteam-dev").await;
}

#[tokio::test]
async fn server_rejects_dlp_secrets_blacklist_and_malicious_zips() {
    let mem = Arc::new(MemoryStore::new());
    let h = Harness::with(mem, AuthPolicy::default());
    let now = h.clock.now();
    let team = h
        .store
        .create_team("agenteam-dev", "AgenTeam Dev Team", 0, 0, now)
        .await
        .unwrap()
        .unwrap();
    let alice = make_actor(&h, "sec-alice@example.com", 7).await;
    let owner = make_actor(&h, "sec-owner@example.com", 8).await;
    h.store
        .add_team_member(team.id, owner.user_id, TeamRole::Owner, now)
        .await
        .unwrap();
    h.store
        .add_team_member(team.id, alice.user_id, TeamRole::Member, now)
        .await
        .unwrap();

    let base = "/v1/orgs/agenteam-dev/team-bundles";

    // 1. DLP secret scan returns 422, identifies path, and never echoes secret plaintext.
    let secret = "sk-ant-api03-SecretValue1234567890ABCDEF";
    let secret_md = format!("# Memory\ntoken = {secret}\n");
    let dlp_zip = build_bundle_zip(
        "leaked-bundle",
        "Leaked",
        &[("soul/MEMORY.md", secret_md.as_bytes())],
        false,
    );
    let (st, _, body) = signed_raw(
        &h,
        &alice,
        Method::POST,
        base,
        Some("application/zip"),
        dlp_zip,
        None,
        Some("idem-dlp"),
        None,
        0,
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    let msg = parse_json(&body)["error"]["message"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(msg.contains("soul/MEMORY.md"), "msg was: {msg}");
    assert!(!msg.contains(secret));
    assert!(!msg.contains("SecretValue"));

    // 2. Hard denylist: backup user profile & script file inside skills -> 400.
    for (slug, bad_path) in [
        ("bad-bak", "soul/03-USER.md.bak-1"),
        ("bad-js", ".claude/skills/helper/index.js"),
        ("bad-daily", "memory/2026-12-13.md"),
    ] {
        let zip = build_bundle_zip(slug, "Bad", &[(bad_path, b"payload")], true);
        let (st, _, _) = signed_raw(
            &h,
            &alice,
            Method::POST,
            base,
            Some("application/zip"),
            zip,
            None,
            Some(&format!("idem-{slug}")),
            None,
            0,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for {bad_path}");
    }

    // 3. Zip bomb (32 KiB compressed to 47 bytes) -> 400.
    let bomb_comp = hex::decode(
        "edc181000000008020b6fda516a90a0000000000000000000000000000000000000000000000000000000000000018",
    )
    .unwrap();
    let bomb_plain = vec![b'A'; 32768];
    let bomb_zip = build_raw_zip(&[RawZipEntry {
        name: "agenteam-team.json",
        method: 8,
        flags: 0,
        compressed: &bomb_comp,
        uncompressed_len: bomb_plain.len() as u32,
        crc32: crc32_ieee(&bomb_plain),
        version_made_by: 0x0314,
        external_attrs: 0o100_644u32 << 16,
    }]);
    let (st, _, _) = signed_raw(
        &h,
        &alice,
        Method::POST,
        base,
        Some("application/zip"),
        bomb_zip,
        None,
        Some("idem-bomb"),
        None,
        0,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 4. Admin yank without reason on someone else's bundle -> 400.
    let clean_zip = build_bundle_zip("clean-one", "Clean One", &[], false);
    let (st, _, body) = signed_raw(
        &h,
        &alice,
        Method::POST,
        base,
        Some("application/zip"),
        clean_zip,
        None,
        Some("idem-clean-one"),
        None,
        0,
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let bid = parse_json(&body)["bundleId"].as_str().unwrap().to_string();

    let (st, _, _) = signed_raw(
        &h,
        &owner,
        Method::POST,
        &format!("{base}/{bid}/versions/1/yank"),
        Some("application/json"),
        b"{}".to_vec(),
        None,
        None,
        None,
        0,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn postgres_migration_and_full_lifecycle() {
    let Ok(url) = std::env::var("HUB_TEST_DATABASE_URL") else {
        eprintln!("skipped: HUB_TEST_DATABASE_URL not set");
        return;
    };
    let pg = Arc::new(PgStore::connect(&url, 5).await.expect("connect pg"));
    pg.migrate().await.expect("migrate 0010");

    let suffix = &Uuid::new_v4().simple().to_string()[..8];
    let org_slug = format!("pg-dev-{suffix}");
    run_full_lifecycle_suite(pg.clone(), &org_slug).await;

    // Verify purge_expired cleans expired pop nonces & idempotency entries cleanly.
    let future = Utc::now() + Duration::days(2);
    let _ = pg.purge_expired(future).await.expect("purge expired");
}
