//! The same behavioural checks against every `Store` backend.
//!
//! The in-memory store always runs. The PostgreSQL store runs only when
//! `HUB_TEST_DATABASE_URL` is set (e.g. `postgres://hub:hub@127.0.0.1/hub_test`);
//! each run uses a fresh schema that is dropped afterwards.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use chrono::{DateTime, Duration, Utc};
use hub::identity::Identifier;
use hub::service::AuthPolicy;
use hub::store::{
    EmailCode, LoginOutcome, MemoryStore, NewTokens, PgStore, Platform, RotateOutcome, Store,
};
use serde_json::json;
use uuid::Uuid;

fn t0() -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000, 0).unwrap()
}

fn tokens(tag: &str, now: DateTime<Utc>) -> NewTokens {
    NewTokens {
        session_id: Uuid::new_v4(),
        access_hash: format!("a-{tag}").into_bytes(),
        access_expires_at: now + Duration::minutes(15),
        refresh_hash: format!("r-{tag}").into_bytes(),
        refresh_expires_at: now + Duration::days(30),
        created_at: now,
    }
}

async fn conformance(store: Arc<dyn Store>) {
    let now = t0();
    let email = Identifier::email("x@example.com").unwrap();
    let phone = Identifier::phone("13900000000").unwrap();

    // Invites and gated account creation.
    assert!(!store.is_login_eligible(&email).await.unwrap());
    assert_eq!(
        store.login_identity(&email, now).await.unwrap(),
        LoginOutcome::NotInvited
    );
    let inv = store.add_invite(&email, Some("note"), now).await.unwrap();
    assert!(inv.is_active());
    assert_eq!(
        store
            .add_invite(&email, None, now)
            .await
            .unwrap()
            .note
            .as_deref(),
        Some("note")
    );
    assert!(store.is_login_eligible(&email).await.unwrap());
    let LoginOutcome::Created(user) = store.login_identity(&email, now).await.unwrap() else {
        panic!("expected account creation");
    };
    assert_eq!(
        store.login_identity(&email, now).await.unwrap(),
        LoginOutcome::Existing(user.clone())
    );
    assert!(
        store.is_login_eligible(&email).await.unwrap(),
        "registered stays eligible"
    );
    let invites = store.list_invites().await.unwrap();
    assert_eq!(invites[0].used_by, Some(user.id));
    assert!(
        !store.revoke_invite(&email, now).await.unwrap(),
        "used invite can't be revoked"
    );
    store.add_invite(&phone, None, now).await.unwrap();
    assert!(store.revoke_invite(&phone, now).await.unwrap());
    assert!(!store.is_login_eligible(&phone).await.unwrap());
    store.add_invite(&phone, None, now).await.unwrap();
    assert!(
        store.is_login_eligible(&phone).await.unwrap(),
        "re-add re-activates"
    );
    let ids = store.list_identities(user.id).await.unwrap();
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0].identifier, email);
    assert_eq!(store.get_user(user.id).await.unwrap(), Some(user.clone()));

    // Devices and sessions.
    let d1 = store
        .create_device(user.id, "Mac", Platform::Macos, now)
        .await
        .unwrap();
    let d2 = store
        .create_device(user.id, "PC", Platform::Windows, now + Duration::seconds(1))
        .await
        .unwrap();
    let list = store.list_devices(user.id).await.unwrap();
    assert_eq!(
        list.iter().map(|d| d.id).collect::<Vec<_>>(),
        vec![d2.id, d1.id]
    );
    store
        .touch_device(d1.id, now + Duration::hours(1))
        .await
        .unwrap();
    assert_eq!(
        store.get_device(d1.id).await.unwrap().unwrap().last_seen_at,
        now + Duration::hours(1)
    );

    let t1 = tokens("1", now);
    store
        .insert_session(user.id, d1.id, t1.clone())
        .await
        .unwrap();
    let s1 = store.find_session_by_access(b"a-1").await.unwrap().unwrap();
    assert_eq!((s1.user_id, s1.device_id), (user.id, d1.id));

    // Rotation, then reuse revokes the family.
    let later = now + Duration::minutes(5);
    let RotateOutcome::Rotated(s2) = store
        .rotate_refresh(b"r-1", tokens("2", later), later)
        .await
        .unwrap()
    else {
        panic!("expected rotation");
    };
    assert_eq!(s2.device_id, d1.id);
    assert!(store
        .find_session_by_access(b"a-1")
        .await
        .unwrap()
        .unwrap()
        .rotated_at
        .is_some());
    assert_eq!(
        store
            .rotate_refresh(b"r-1", tokens("3", later), later)
            .await
            .unwrap(),
        RotateOutcome::Reused { device_id: d1.id }
    );
    assert!(store
        .find_session_by_access(b"a-2")
        .await
        .unwrap()
        .unwrap()
        .revoked_at
        .is_some());
    assert_eq!(
        store
            .rotate_refresh(b"r-2", tokens("4", later), later)
            .await
            .unwrap(),
        RotateOutcome::Invalid
    );
    assert_eq!(
        store
            .rotate_refresh(b"nope", tokens("5", later), later)
            .await
            .unwrap(),
        RotateOutcome::Invalid
    );
    // Expired refresh.
    store
        .insert_session(user.id, d2.id, tokens("6", now))
        .await
        .unwrap();
    let way_later = now + Duration::days(31);
    assert_eq!(
        store
            .rotate_refresh(b"r-6", tokens("7", way_later), way_later)
            .await
            .unwrap(),
        RotateOutcome::Invalid
    );
    // Device revoke cascades to sessions.
    store
        .insert_session(user.id, d2.id, tokens("8", now))
        .await
        .unwrap();
    store.revoke_device(d2.id, now).await.unwrap();
    assert!(store
        .get_device(d2.id)
        .await
        .unwrap()
        .unwrap()
        .revoked_at
        .is_some());
    assert!(store
        .find_session_by_access(b"a-8")
        .await
        .unwrap()
        .unwrap()
        .revoked_at
        .is_some());

    // Email codes.
    let code = EmailCode {
        email: "x@example.com".into(),
        salt: vec![1; 16],
        code_hash: vec![2; 32],
        expires_at: now + Duration::minutes(10),
        attempts: 0,
        created_at: now,
    };
    store.put_email_code(code.clone()).await.unwrap();
    assert_eq!(
        store
            .bump_email_code_attempts("x@example.com")
            .await
            .unwrap()
            .unwrap()
            .attempts,
        1
    );
    assert_eq!(
        store
            .bump_email_code_attempts("x@example.com")
            .await
            .unwrap()
            .unwrap()
            .attempts,
        2
    );
    assert!(store
        .bump_email_code_attempts("none@example.com")
        .await
        .unwrap()
        .is_none());
    assert!(!store
        .consume_email_code("x@example.com", &[9; 32])
        .await
        .unwrap());
    assert!(store
        .consume_email_code("x@example.com", &[2; 32])
        .await
        .unwrap());
    assert!(!store
        .consume_email_code("x@example.com", &[2; 32])
        .await
        .unwrap());
    // Replace resets attempts.
    store
        .put_email_code(EmailCode {
            attempts: 3,
            ..code.clone()
        })
        .await
        .unwrap();
    store.put_email_code(code.clone()).await.unwrap();
    assert_eq!(
        store
            .bump_email_code_attempts("x@example.com")
            .await
            .unwrap()
            .unwrap()
            .attempts,
        1
    );
    store.delete_email_code("x@example.com").await.unwrap();
    assert!(store
        .bump_email_code_attempts("x@example.com")
        .await
        .unwrap()
        .is_none());

    // Housekeeping.
    store.put_email_code(code).await.unwrap();
    let purged = store.purge_expired(now + Duration::days(40)).await.unwrap();
    assert!(purged >= 1);
    assert!(store
        .bump_email_code_attempts("x@example.com")
        .await
        .unwrap()
        .is_none());
}

/// A short end-to-end HTTP flow on top of the given store.
async fn http_flow(store: Arc<dyn Store>) {
    let h = common::Harness::with(store, AuthPolicy::default());
    h.invite("flow@example.com").await;
    let g = h.email_login("flow@example.com").await;
    let r = h
        .post(
            "/v1/auth/refresh",
            json!({ "refresh_token": g["refresh_token"] }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let me = h
        .get("/v1/me", r.body["access_token"].as_str().unwrap())
        .await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body["identities"][0]["value"], "flow@example.com");
}

#[tokio::test]
async fn memory_store_conforms() {
    conformance(Arc::new(MemoryStore::new())).await;
    http_flow(Arc::new(MemoryStore::new())).await;
}

#[tokio::test]
async fn postgres_store_conforms() {
    let Ok(url) = std::env::var("HUB_TEST_DATABASE_URL") else {
        eprintln!("skipped: HUB_TEST_DATABASE_URL not set");
        return;
    };
    let admin = PgStore::connect(&url, 2).await.expect("connect");
    let schema = format!("hub_test_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(admin.pool())
        .await
        .unwrap();
    let scoped_url = format!(
        "{url}{}options=-c%20search_path%3D{schema}",
        if url.contains('?') { "&" } else { "?" }
    );
    let result = async move {
        for run in 0..2 {
            let store = PgStore::connect(&scoped_url, 5)
                .await
                .expect("connect scoped");
            store.migrate().await.expect("migrate");
            if run == 0 {
                conformance(Arc::new(store)).await;
            } else {
                // Second migrate is a no-op; HTTP flow on top of real SQL.
                http_flow(Arc::new(store)).await;
            }
        }
    };
    let outcome = tokio::spawn(result).await;
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(admin.pool())
        .await
        .unwrap();
    outcome.unwrap();
}
