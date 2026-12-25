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
use hub::skills::{NewVersion, Policy, PublishOutcome, Role, VersionRecord};
use hub::store::{
    EmailCode, HubStore, LoginOutcome, MemoryStore, NewTokens, PgStore, Platform, RotateOutcome,
    Store,
};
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
    quota_conformance(store.clone(), user.id, now.date_naive()).await;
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
        .create_device_with_pubkey(
            user.id,
            "Mac",
            Platform::Macos,
            None,
            Some(
                ed25519_dalek::SigningKey::from_bytes(&[41; 32])
                    .verifying_key()
                    .as_bytes(),
            ),
            now,
        )
        .await
        .unwrap();
    let d2 = store
        .create_device(
            user.id,
            "PC",
            Platform::Windows,
            None,
            now + Duration::seconds(1),
        )
        .await
        .unwrap();
    let list = store.list_devices(user.id).await.unwrap();
    assert_eq!(
        list.iter().map(|d| d.id).collect::<Vec<_>>(),
        vec![d2.id, d1.id]
    );
    profile_conformance(store.clone(), user.id, now).await;
    client_id_conformance(store.clone(), user.id, now).await;
    store
        .touch_device(d1.id, now + Duration::hours(1))
        .await
        .unwrap();
    assert_eq!(
        store.get_device(d1.id).await.unwrap().unwrap().last_seen_at,
        now + Duration::hours(1)
    );

    assert_eq!(d1.app_version, None);
    assert_eq!(d1.app_version_updated_at, None);
    for (version, seconds, expected, updated) in [
        ("1.0.0", 0, "1.0.0", 0),
        ("1.0.0", 21599, "1.0.0", 0),
        ("1.0.0", 21600, "1.0.0", 21600),
        ("1.0.1", 21601, "1.0.1", 21601),
        ("1.0.0", 21600, "1.0.1", 21601),
    ] {
        store
            .record_device_version(d1.id, version, now + Duration::seconds(seconds))
            .await
            .unwrap();
        let saved = store.get_device(d1.id).await.unwrap().unwrap();
        assert_eq!(saved.app_version.as_deref(), Some(expected));
        assert_eq!(
            saved.app_version_updated_at,
            Some(now + Duration::seconds(updated))
        );
        assert_eq!(saved.last_seen_at, now + Duration::hours(1));
    }

    let t1 = tokens("1", now);
    store
        .insert_session(user.id, d1.id, t1.clone())
        .await
        .unwrap();
    let s1 = store.find_session_by_access(b"a-1").await.unwrap().unwrap();
    assert_eq!((s1.user_id, s1.device_id), (user.id, d1.id));

    // A signed same-key retry revokes only the unconsumed successor.
    let proof = |tag: &str, at| {
        let (request, body) = common::refresh_request(tag, "fixed-logical-key-001", at);
        hub::store::RefreshProof::parse(
            request.body(()).unwrap().headers(),
            body.as_bytes(),
            at,
            600,
        )
        .unwrap()
    };
    let later = now + Duration::minutes(5);
    let RotateOutcome::Rotated(s2) = store
        .rotate_refresh(b"r-1", tokens("2", later), later, proof("r-1", later))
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
    let RotateOutcome::Rotated(recovered) = store
        .rotate_refresh(b"r-1", tokens("3", later), later, proof("r-1", later))
        .await
        .unwrap()
    else {
        panic!("expected recovery")
    };
    assert_eq!(recovered.refresh_expires_at, t1.refresh_expires_at);
    assert!(store
        .find_session_by_access(b"a-2")
        .await
        .unwrap()
        .unwrap()
        .revoked_at
        .is_some());
    assert_eq!(
        store
            .rotate_refresh(b"r-2", tokens("4", later), later, proof("r-2", later))
            .await
            .unwrap(),
        RotateOutcome::Invalid
    );
    assert_eq!(
        store
            .rotate_refresh(b"nope", tokens("5", later), later, proof("nope", later))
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
            .rotate_refresh(
                b"r-6",
                tokens("7", way_later),
                way_later,
                proof("r-6", way_later)
            )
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

fn new_version(name: &str, version: &str, bytes: &[u8], now: DateTime<Utc>) -> NewVersion {
    NewVersion {
        publisher: None,
        name: name.into(),
        display_name: None,
        description: format!("{name} v{version}"),
        icon_url: None,
        visibility: hub::skills::Visibility::Team,
        team_id: Some(hub::teams::FOUNDERS_TEAM_ID),
        version: VersionRecord {
            version: version.into(),
            sha256: hub::skills::sha256_hex(bytes),
            size: bytes.len() as i64,
            signature: "sig".into(),
            key_id: "k1".into(),
            commit: "abcdef0".into(),
            published_at: now,
            yanked_at: None,
            yank_reason: None,
        },
        bundle: bytes.to_vec(),
    }
}

async fn skills_conformance(store: Arc<dyn HubStore>) {
    let now = t0();
    // Roles: default member; only existing accounts can be promoted.
    let email = Identifier::email("skills-admin@example.com").unwrap();
    assert!(!store.set_role(&email, Role::Admin).await.unwrap());
    store.add_invite(&email, None, now).await.unwrap();
    let LoginOutcome::Created(user) = store.login_identity(&email, now).await.unwrap() else {
        panic!("expected account creation");
    };
    assert_eq!(store.user_role(user.id).await.unwrap(), Role::Member);
    assert!(store.set_role(&email, Role::Admin).await.unwrap());
    assert_eq!(store.user_role(user.id).await.unwrap(), Role::Admin);

    // Publisher tokens: digest lookup, revoke once.
    let t = store
        .create_publisher_token(b"digest-1", "ci", now)
        .await
        .unwrap();
    assert!(store.publisher_token_active(b"digest-1").await.unwrap());
    assert!(!store.publisher_token_active(b"digest-2").await.unwrap());
    assert!(store.revoke_publisher_token(t.id, now).await.unwrap());
    assert!(!store.revoke_publisher_token(t.id, now).await.unwrap());
    assert!(!store.publisher_token_active(b"digest-1").await.unwrap());
    assert_eq!(store.list_publisher_tokens().await.unwrap().len(), 1);

    // Publish outcomes.
    let p = |v: NewVersion| {
        let store = store.clone();
        async move { store.publish_version(v, now).await.unwrap() }
    };
    assert_eq!(
        p(new_version("alpha", "1", b"a1", now)).await,
        PublishOutcome::Created
    );
    assert_eq!(
        p(new_version("alpha", "1", b"a1", now)).await,
        PublishOutcome::Unchanged
    );
    assert_eq!(
        p(new_version("alpha", "1", b"other", now)).await,
        PublishOutcome::Conflict
    );
    assert_eq!(
        p(new_version("alpha", "2", b"a1", now)).await,
        PublishOutcome::Unchanged
    );
    assert_eq!(
        p(new_version("alpha", "2", b"a2", now + Duration::seconds(1))).await,
        PublishOutcome::Created
    );
    assert_eq!(
        p(new_version("beta", "1", b"b1", now)).await,
        PublishOutcome::Created
    );

    let skills = store.list_skills().await.unwrap();
    assert_eq!(
        skills.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
        ["alpha", "beta"]
    );
    assert_eq!(skills[0].policy, Policy::Optional);
    assert_eq!(
        skills[0].description, "alpha v2",
        "description follows the latest version"
    );
    assert_eq!(skills[0].display_name, None);
    assert_eq!(skills[0].icon_url, None);

    // Optional display_name & icon_url persist, preserve when omitted, and update when provided.
    let mut meta_v1 = new_version("beta", "2", b"b2", now + Duration::seconds(1));
    meta_v1.display_name = Some("Beta Display".into());
    meta_v1.icon_url = Some("https://cdn.example.com/beta.png".into());
    assert_eq!(p(meta_v1).await, PublishOutcome::Created);
    let beta = store.get_skill("beta").await.unwrap().unwrap();
    assert_eq!(beta.display_name.as_deref(), Some("Beta Display"));
    assert_eq!(
        beta.icon_url.as_deref(),
        Some("https://cdn.example.com/beta.png")
    );
    assert_eq!(
        p(new_version("beta", "3", b"b3", now + Duration::seconds(2))).await,
        PublishOutcome::Created
    );
    let beta = store.get_skill("beta").await.unwrap().unwrap();
    assert_eq!(beta.display_name.as_deref(), Some("Beta Display"));
    assert_eq!(
        beta.icon_url.as_deref(),
        Some("https://cdn.example.com/beta.png")
    );
    let versions = store.list_versions("alpha").await.unwrap();
    assert_eq!(
        versions
            .iter()
            .map(|v| v.version.as_str())
            .collect::<Vec<_>>(),
        ["2", "1"]
    );
    let (meta, bytes) = store.get_bundle("alpha", "1").await.unwrap().unwrap();
    assert_eq!((meta.size, bytes.as_slice()), (2, b"a1".as_slice()));
    assert!(store.get_bundle("alpha", "9").await.unwrap().is_none());
    assert!(store.get_skill("missing").await.unwrap().is_none());

    // Policy and yank.
    assert!(store.set_policy("alpha", Policy::Required).await.unwrap());
    assert!(!store.set_policy("missing", Policy::Required).await.unwrap());
    assert_eq!(
        store.get_skill("alpha").await.unwrap().unwrap().policy,
        Policy::Required
    );
    assert!(store
        .set_yanked("alpha", "2", Some("bad"), now)
        .await
        .unwrap());
    let v = store.list_versions("alpha").await.unwrap();
    assert_eq!(
        (v[0].is_yanked(), v[0].yank_reason.as_deref()),
        (true, Some("bad"))
    );
    // With version 2 yanked, its bytes may come back under a new id.
    assert_eq!(
        p(new_version("alpha", "3", b"a2", now)).await,
        PublishOutcome::Created
    );
    assert!(store.set_yanked("alpha", "2", None, now).await.unwrap());
    assert!(!store.list_versions("alpha").await.unwrap()[1].is_yanked());
    assert!(!store
        .set_yanked("alpha", "9", Some("x"), now)
        .await
        .unwrap());

    // Install reports: unknown names dropped, revoked devices not counted.
    let d1 = store
        .create_device(user.id, "One", Platform::Macos, None, now)
        .await
        .unwrap();
    let d2 = store
        .create_device(user.id, "Two", Platform::Linux, None, now)
        .await
        .unwrap();
    store
        .replace_device_skills(
            d1.id,
            &[("alpha".into(), "3".into()), ("ghost".into(), "1".into())],
            now,
        )
        .await
        .unwrap();
    store
        .replace_device_skills(d2.id, &[("alpha".into(), "3".into())], now)
        .await
        .unwrap();
    assert_eq!(
        store.install_counts("alpha").await.unwrap(),
        [("3".to_string(), 2)]
    );
    assert!(store.install_counts("ghost").await.unwrap().is_empty());
    store
        .replace_device_skills(d2.id, &[("alpha".into(), "1".into())], now)
        .await
        .unwrap();
    assert_eq!(
        store.install_counts("alpha").await.unwrap(),
        [("1".to_string(), 1), ("3".to_string(), 1)]
    );
    store.revoke_device(d1.id, now).await.unwrap();
    assert_eq!(
        store.install_counts("alpha").await.unwrap(),
        [("1".to_string(), 1)]
    );

    // Concurrent publishes of one new version: exactly one stores it.
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            store
                .publish_version(new_version("gamma", "1", b"g1", now), now)
                .await
                .unwrap()
        }));
    }
    let mut created = 0;
    for t in tasks {
        if t.await.unwrap() == PublishOutcome::Created {
            created += 1;
        }
    }
    assert_eq!(created, 1);
    assert_eq!(store.list_versions("gamma").await.unwrap().len(), 1);
}

/// Organization LLM gateway tables: sealed upstreams, model allowlist, policy
/// defaults and the numeric ledger. Runs against both backends so the SQL in
/// `0009_org_llm_gateway.sql` is exercised for real.
async fn llm_gateway_conformance(store: Arc<dyn Store>) {
    use hub::store::llm::{
        LlmPolicy, LlmPrices, LlmUsageRecord, LlmUsageTotals, NewLlmModel, NewLlmUpstream,
        SettlementKind,
    };
    use hub::teams::TeamRole;

    let now = t0();
    let day = now.date_naive();
    let email = Identifier::email(&format!("llm-{}@example.com", Uuid::new_v4().simple())).unwrap();
    store.add_invite(&email, None, now).await.unwrap();
    let LoginOutcome::Created(user) = store.login_identity(&email, now).await.unwrap() else {
        panic!("expected account creation");
    };
    let slug = format!("llm-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let team = store
        .create_team(&slug, "LLM Org", 0, 0, now)
        .await
        .unwrap()
        .expect("team created");
    store
        .add_team_member(team.id, user.id, TeamRole::Member, now)
        .await
        .unwrap();

    // Defaults apply before a policy row exists.
    assert_eq!(
        store.llm_get_policy(team.id).await.unwrap(),
        LlmPolicy::default()
    );

    let ciphertext = vec![7u8; 40];
    let nonce = [1u8; 12];
    let upstream_id = store
        .llm_put_upstream(&NewLlmUpstream {
            team_id: team.id,
            vendor: "deepseek",
            protocol: "anthropic",
            base_url: "https://api.deepseek.com/anthropic",
            key_version: 1_234,
            key_nonce: &nonce,
            encrypted_api_key: &ciphertext,
            key_hint: "sk-...abcd",
        })
        .await
        .unwrap();
    let upstream = store
        .llm_get_upstream(team.id, "deepseek", "anthropic")
        .await
        .unwrap()
        .expect("upstream stored");
    assert_eq!(upstream.id, upstream_id);
    assert_eq!(upstream.key_hint, "sk-...abcd");
    assert_eq!(upstream.encrypted_api_key, ciphertext);
    assert_eq!(store.llm_list_upstreams(team.id).await.unwrap().len(), 1);

    store
        .llm_put_model(&NewLlmModel {
            team_id: team.id,
            model_id: "deepseek-chat",
            upstream_id,
            display_name: "DeepSeek Chat",
            vendor: "deepseek",
            context_window: 131_072,
            max_output_tokens: 8_192,
            supports_vision: false,
            supports_thinking: false,
            is_default: true,
            sort_order: 0,
            prices: LlmPrices {
                input_per_1m_micro: 2_000_000,
                cache_read_per_1m_micro: 200_000,
                cache_write_per_1m_micro: 2_000_000,
                output_per_1m_micro: 8_000_000,
            },
            enabled: true,
        })
        .await
        .unwrap();
    let model = store
        .llm_get_model(team.id, "deepseek-chat")
        .await
        .unwrap()
        .expect("model stored");
    let legacy = store
        .llm_route(team.id, "deepseek-chat")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(legacy.upstream.id, upstream_id);
    assert_eq!(legacy.target, "deepseek-chat");
    assert_eq!(legacy.upstream.encrypted_api_key, ciphertext);
    assert_eq!(model.base_url, "https://api.deepseek.com/anthropic");
    assert_eq!(model.prices.output_per_1m_micro, 8_000_000);
    assert!(model.is_default);
    assert!(store
        .llm_get_model(team.id, "gpt-4o")
        .await
        .unwrap()
        .is_none());
    assert_eq!(store.llm_list_models(team.id).await.unwrap().len(), 1);

    // A second default model demotes the first (single-default invariant).
    store
        .llm_put_model(&NewLlmModel {
            team_id: team.id,
            model_id: "deepseek-reasoner",
            upstream_id,
            display_name: "DeepSeek Reasoner",
            vendor: "deepseek",
            context_window: 131_072,
            max_output_tokens: 32_768,
            supports_vision: false,
            supports_thinking: true,
            is_default: true,
            sort_order: 1,
            prices: LlmPrices {
                input_per_1m_micro: 4_000_000,
                cache_read_per_1m_micro: 400_000,
                cache_write_per_1m_micro: 4_000_000,
                output_per_1m_micro: 16_000_000,
            },
            enabled: true,
        })
        .await
        .unwrap();
    let models = store.llm_list_models(team.id).await.unwrap();
    assert_eq!(models.len(), 2);
    assert_eq!(models.iter().filter(|m| m.is_default).count(), 1);
    assert!(
        models
            .iter()
            .find(|m| m.model_id == "deepseek-reasoner")
            .expect("reasoner listed")
            .is_default
    );
    assert!(
        !store
            .llm_get_model(team.id, "deepseek-chat")
            .await
            .unwrap()
            .expect("chat still enabled")
            .is_default
    );

    let catalog = store.llm_user_catalog(user.id).await.unwrap();
    assert_eq!(catalog.len(), 1);
    assert_eq!(catalog[0].org.slug, slug);
    assert_eq!(catalog[0].models.len(), 2);
    assert!(store
        .llm_member_org(user.id, &slug)
        .await
        .unwrap()
        .is_some());
    assert!(store
        .llm_member_org(user.id, "no-such-team")
        .await
        .unwrap()
        .is_none());

    let policy = LlmPolicy {
        member_daily_cap_micro: 50_000_000,
        member_monthly_cap_micro: None,
        team_daily_cap_micro: 200_000_000,
        team_monthly_cap_micro: Some(3_000_000_000),
        member_max_concurrent: 3,
        member_rpm_limit: 20,
        require_device_pop: true,
        ..Default::default()
    };
    store.llm_put_policy(team.id, &policy, now).await.unwrap();
    assert_eq!(store.llm_get_policy(team.id).await.unwrap(), policy);

    assert_eq!(
        store
            .llm_usage_totals(team.id, None, day, day)
            .await
            .unwrap(),
        LlmUsageTotals::default()
    );
    for (output_tokens, cost) in [(7i64, 420i64), (3, 80)] {
        store
            .llm_record_usage(&LlmUsageRecord {
                intent_id: None,
                team_id: team.id,
                user_id: user.id,
                device_id: Uuid::new_v4(),
                model_id: "deepseek-chat".to_string(),
                usage_day: day,
                settlement: SettlementKind::Exact,
                status_code: 200,
                totals: LlmUsageTotals {
                    request_count: 1,
                    input_tokens: 100,
                    cache_read_tokens: 20,
                    cache_write_tokens: 5,
                    output_tokens,
                    cost_micro_cny: cost,
                },
                latency_ms: 10,
                stream: true,
            })
            .await
            .unwrap();
    }
    let member = store
        .llm_usage_totals(team.id, Some(user.id), day, day)
        .await
        .unwrap();
    assert_eq!(member.request_count, 2);
    assert_eq!(member.input_tokens, 200);
    assert_eq!(member.cache_read_tokens, 40);
    assert_eq!(member.cache_write_tokens, 10);
    assert_eq!(member.output_tokens, 10);
    assert_eq!(member.cost_micro_cny, 500);
    assert_eq!(
        store
            .llm_usage_totals(team.id, None, day, day)
            .await
            .unwrap(),
        member
    );
    let next = day.succ_opt().unwrap();
    assert_eq!(
        store
            .llm_usage_totals(team.id, Some(user.id), next, next)
            .await
            .unwrap(),
        LlmUsageTotals::default()
    );
    let breakdown = store.llm_usage_breakdown(team.id, day).await.unwrap();
    assert_eq!(breakdown.len(), 1);
    assert_eq!(breakdown[0].user_id, user.id);
    assert_eq!(breakdown[0].totals.cost_micro_cny, 500);
    assert!(store
        .llm_usage_breakdown(team.id, next)
        .await
        .unwrap()
        .is_empty());
}

/// A short end-to-end HTTP flow on top of the given store.
async fn http_flow(store: Arc<dyn HubStore>) {
    let h = common::Harness::with(store, AuthPolicy::default());
    h.invite("flow@example.com").await;
    let g = h.bound_login("flow@example.com").await;
    let r = h
        .signed_refresh(g["refresh_token"].as_str().unwrap(), "logical-key-00000007")
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let me = h
        .get("/v1/me", r.body["access_token"].as_str().unwrap())
        .await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body["identities"][0]["value"], "flow@example.com");

    let token = r.body["access_token"].as_str().unwrap();
    let member = me.body["user"]["id"].as_str().unwrap();
    let member_id = Uuid::parse_str(member).unwrap();
    let admin_url = format!("/v1/admin/speech/usage/{member}");
    assert_eq!(h.get(&admin_url, token).await.status, StatusCode::FORBIDDEN);
    assert_eq!(
        h.get("/v1/speech/usage", "invalid").await.status,
        StatusCode::UNAUTHORIZED
    );
    let missing = format!("/v1/speech/jobs/{}", Uuid::new_v4());
    let missing = h.get(&missing, token).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.code(), "job_not_found");
    let job = Uuid::new_v4();
    use hub::clock::Clock;
    use hub::store::quota::{Limits, QuotaEvent, Reservation};
    h.store
        .reserve(
            &Reservation {
                user: member_id,
                key: Uuid::new_v4(),
                job,
                fingerprint: [3; 32],
                day: h.clock.now().date_naive(),
                estimated_ms: 40_000,
            },
            Limits {
                daily_ms: 60_000,
                monthly_ms: 60_000,
            },
        )
        .await
        .unwrap();
    let usage = h.get("/v1/speech/usage", token).await;
    assert_eq!(usage.body["day"]["used_minutes"], 0.0);
    assert_eq!(usage.body["day"]["limit_minutes"], 60.0);
    h.store
        .quota_event(member_id, job, QuotaEvent::ProviderSucceeded(30_000))
        .await
        .unwrap();
    h.hub_store
        .set_role(&Identifier::email("flow@example.com").unwrap(), Role::Admin)
        .await
        .unwrap();
    let admin = h.get(&admin_url, token).await;
    assert_eq!(admin.status, StatusCode::OK);
    assert_eq!(admin.body["month"]["used_minutes"], 0.5);
    assert_eq!(admin.body, h.get("/v1/speech/usage", token).await.body);
    let deadline =
        chrono::DateTime::parse_from_rfc3339(admin.body["day"]["resets_at"].as_str().unwrap())
            .unwrap();
    assert_eq!(
        deadline.date_naive(),
        h.clock.now().date_naive().succ_opt().unwrap()
    );
}

#[tokio::test]
async fn memory_store_conforms() {
    blob_conformance(Arc::new(MemoryStore::new())).await;
    conformance(Arc::new(MemoryStore::new())).await;
    skills_conformance(Arc::new(MemoryStore::new())).await;
    open_auth_teams_and_tombstones_conformance(Arc::new(MemoryStore::new())).await;
    llm_gateway_conformance(Arc::new(MemoryStore::new())).await;
    http_flow(Arc::new(MemoryStore::new())).await;
}

// The constraint exists only inside the disposable test schema.
async fn version_write_failure_is_nonfatal(store: Arc<PgStore>) {
    let h = common::Harness::with(store.clone(), AuthPolicy::default());
    h.invite("version@example.com").await;
    let grant = h.email_login("version@example.com").await;
    let id = grant["device"]["id"].as_str().unwrap().parse().unwrap();
    sqlx::query(
        "ALTER TABLE devices ADD CONSTRAINT reject_test_version CHECK (app_version <> '9.9.9')",
    )
    .execute(store.pool())
    .await
    .unwrap();
    for ua in ["AgenTeam/1.2.3", "AgenTeam/9.9.9"] {
        let request = axum::http::Request::get("/v1/me")
            .header(
                "authorization",
                format!("Bearer {}", grant["access_token"].as_str().unwrap()),
            )
            .header("user-agent", ua)
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(h.raw(request, common::IP).await.status, StatusCode::OK);
        assert_eq!(
            store
                .get_device(id)
                .await
                .unwrap()
                .unwrap()
                .app_version
                .as_deref(),
            Some("1.2.3")
        );
    }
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
                restore_usage_without_private_checkpoints(&store).await;
                let store = Arc::new(store);
                blob_conformance(store.clone()).await;
                conformance(store.clone()).await;
                skills_conformance(store.clone()).await;
                llm_gateway_conformance(store.clone()).await;
                open_auth_teams_and_tombstones_conformance(store).await;
            } else {
                // Second migrate is a no-op; HTTP flow on top of real SQL.
                let store = Arc::new(store);
                http_flow(store.clone()).await;
                version_write_failure_is_nonfatal(store).await;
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

async fn restore_usage_without_private_checkpoints(store: &PgStore) {
    let user = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,created_at) VALUES ($1,now())")
        .bind(user)
        .execute(store.pool())
        .await
        .unwrap();
    let mut expected = Vec::new();
    for (state, checkpoint, after, duration) in [
        ("reserved", false, "released", 0),
        ("confirmed", false, "released", 0),
        ("collected", false, "collected", 3000),
        ("reserved", true, "reserved", 3000),
        ("confirmed", true, "confirmed", 3000),
    ] {
        let id = Uuid::new_v4();
        let key = Uuid::new_v4();
        sqlx::query("INSERT INTO speech_usage(user_id,intent,job_id,fingerprint,admitted_day,state,duration_ms)
                     VALUES ($1,$2,$3,$4,CURRENT_DATE,$5,3000)")
            .bind(user).bind(key).bind(id).bind([0u8;32].as_slice()).bind(state)
            .execute(store.pool()).await.unwrap();
        if checkpoint {
            sqlx::query("INSERT INTO speech_jobs(user_id,job_id,payload) VALUES ($1,$2,$3)")
                .bind(user)
                .bind(id)
                .bind([0u8].as_slice())
                .execute(store.pool())
                .await
                .unwrap();
        }
        expected.push((id, key, after, duration));
    }
    assert_eq!(store.release_missing_speech_jobs().await.unwrap(), 2);
    assert_eq!(store.release_missing_speech_jobs().await.unwrap(), 0);
    for (job, key, state, duration) in expected {
        let actual: (Uuid, String, i64) = sqlx::query_as(
            "SELECT intent,state,duration_ms FROM speech_usage WHERE user_id=$1 AND job_id=$2",
        )
        .bind(user)
        .bind(job)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(actual, (key, state.to_owned(), duration));
    }
}

async fn blob_conformance(store: Arc<dyn hub::store::blobs::BlobStore>) {
    use hub::store::blobs::BlobBinding;
    let now = chrono::Utc::now();
    let b = BlobBinding {
        job: Uuid::new_v4(),
        attempt: Uuid::new_v4(),
        start_ms: 1000,
    };
    let old = store.issue_blob(b, now).await.unwrap();
    let token = store.issue_blob(b, now).await.unwrap();
    assert!(store.claim_blob(&old, now).await.unwrap().is_none());
    assert!(store
        .claim_blob(&"0".repeat(43), now)
        .await
        .unwrap()
        .is_none());
    let (a, c) = tokio::join!(store.claim_blob(&token, now), store.claim_blob(&token, now));
    assert_eq!(
        [a.unwrap(), c.unwrap()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>(),
        vec![b]
    );
    let expired = store.issue_blob(b, now).await.unwrap();
    assert!(store
        .claim_blob(&expired, now + chrono::Duration::minutes(10))
        .await
        .unwrap()
        .is_none());
    let revoked = store.issue_blob(b, now).await.unwrap();
    store.revoke_blobs(b.job).await.unwrap();
    assert!(store.claim_blob(&revoked, now).await.unwrap().is_none());
}

async fn quota_conformance(store: Arc<dyn Store>, user: Uuid, day: chrono::NaiveDate) {
    use hub::store::quota::{Admission, Limits, QuotaEvent::*, Reservation, Usage};
    let limits = Limits {
        daily_ms: 60_000,
        monthly_ms: 90_000,
    };
    let request = || Reservation {
        user,
        day,
        key: Uuid::new_v4(),
        job: Uuid::new_v4(),
        fingerprint: [1; 32],
        estimated_ms: 60_000,
    };
    // Two understated upload headers can both fit, but after actual sample counts
    // are known only one worker may reserve the larger duration before submission.
    let mut short_a = request();
    let mut short_b = request();
    short_a.estimated_ms = 1_000;
    short_b.estimated_ms = 1_000;
    for r in [&short_a, &short_b] {
        assert_eq!(
            store.reserve(r, limits).await.unwrap(),
            Admission::Created(r.job)
        );
    }
    let (resized_a, resized_b) = tokio::join!(
        store.resize_hold(user, short_a.job, 59_000, limits),
        store.resize_hold(user, short_b.job, 59_000, limits)
    );
    assert_ne!(resized_a.unwrap(), resized_b.unwrap());
    for r in [&short_a, &short_b] {
        store.quota_event(user, r.job, Cancelled).await.unwrap();
    }
    let job = request();
    assert_eq!(
        store
            .admit_job(&job, limits, Some(b"queued"))
            .await
            .unwrap(),
        Admission::Created(job.job)
    );
    assert_eq!(
        store
            .admit_job(&job, limits, Some(b"duplicate"))
            .await
            .unwrap(),
        Admission::Existing(job.job)
    );
    let first = store.job_checkpoint(user, job.job).await.unwrap().unwrap();
    assert_eq!(first.payload, b"queued");
    assert!(store
        .job_checkpoint(Uuid::new_v4(), job.job)
        .await
        .unwrap()
        .is_none());
    assert!(store.job_keys().await.unwrap().contains(&(user, job.job)));
    let (x, y) = tokio::join!(
        store.change_job(
            user,
            job.job,
            first.revision,
            Some(b"done"),
            Some(ProviderSucceeded(8_000))
        ),
        store.change_job(
            user,
            job.job,
            first.revision,
            Some(b"done"),
            Some(ProviderSucceeded(8_000))
        )
    );
    assert_ne!(x.unwrap(), y.unwrap());
    assert_eq!(
        store.confirmed_usage(user, day).await.unwrap().daily_ms,
        8_000
    );
    let second = store.job_checkpoint(user, job.job).await.unwrap().unwrap();
    assert_eq!(second.revision, first.revision + 1);
    assert!(!store
        .change_job(
            user,
            job.job,
            first.revision,
            None,
            Some(ExpiredUncollected)
        )
        .await
        .unwrap());
    assert!(store
        .change_job(
            user,
            job.job,
            second.revision,
            None,
            Some(ExpiredUncollected)
        )
        .await
        .unwrap());
    assert!(store.job_checkpoint(user, job.job).await.unwrap().is_none());
    assert_eq!(store.confirmed_usage(user, day).await.unwrap().daily_ms, 0);
    let a = request();
    let b = request();
    let (x, y) = tokio::join!(store.reserve(&a, limits), store.reserve(&b, limits));
    let (winner, loser) = match (x.unwrap(), y.unwrap()) {
        (Admission::Created(id), Admission::Exceeded) if id == a.job => (&a, &b),
        (Admission::Exceeded, Admission::Created(id)) if id == b.job => (&b, &a),
        result => panic!("concurrent quota: {result:?}"),
    };
    assert!(store.has_upload_intent(user, winner.key).await.unwrap());
    assert!(!store.has_upload_intent(user, loser.key).await.unwrap());
    assert_eq!(
        store.confirmed_usage(user, day).await.unwrap(),
        Usage::default()
    );
    assert_eq!(
        store.reserve(winner, limits).await.unwrap(),
        Admission::Existing(winner.job)
    );
    let mut conflict = winner.clone();
    conflict.fingerprint = [2; 32];
    assert_eq!(
        store.reserve(&conflict, limits).await.unwrap(),
        Admission::Conflict
    );
    for _ in 0..2 {
        store
            .quota_event(user, winner.job, ProviderSucceeded(12_345))
            .await
            .unwrap();
    }
    assert_eq!(
        store.confirmed_usage(user, day).await.unwrap().daily_ms,
        12_345
    );
    assert_eq!(
        store.reserve(loser, limits).await.unwrap(),
        Admission::Exceeded
    );
    store
        .quota_event(user, winner.job, ExpiredUncollected)
        .await
        .unwrap();
    for reason in [Failed, Cancelled, TimedOut, ExpiredUncollected] {
        let r = request();
        assert_eq!(
            store.reserve(&r, limits).await.unwrap(),
            Admission::Created(r.job)
        );
        store.quota_event(user, r.job, reason).await.unwrap();
        store
            .quota_event(user, r.job, ProviderSucceeded(99))
            .await
            .unwrap();
        assert_eq!(
            store.confirmed_usage(user, day).await.unwrap(),
            Usage::default()
        );
    }
    let r = request();
    store.reserve(&r, limits).await.unwrap();
    store
        .quota_event(user, r.job, ProviderSucceeded(60_000))
        .await
        .unwrap();
    store
        .quota_event(user, r.job, ResultCollected)
        .await
        .unwrap();
    store
        .quota_event(user, r.job, ExpiredUncollected)
        .await
        .unwrap();
    let tomorrow = day.succ_opt().unwrap();
    assert_eq!(
        store.confirmed_usage(user, tomorrow).await.unwrap(),
        Usage {
            daily_ms: 0,
            monthly_ms: 60_000
        }
    );
    let r = Reservation {
        day: tomorrow,
        ..request()
    };
    assert_eq!(
        store.reserve(&r, limits).await.unwrap(),
        Admission::Exceeded
    );
}

async fn profile_conformance(store: Arc<dyn Store>, user: Uuid, now: DateTime<Utc>) {
    use hub::store::{NewAvatar, Profile};
    assert_eq!(store.get_profile(user).await.unwrap(), Profile::default());
    store.set_display_name(user, Some("爱丽丝")).await.unwrap();
    assert_eq!(
        store
            .get_profile(user)
            .await
            .unwrap()
            .display_name
            .as_deref(),
        Some("爱丽丝")
    );
    let avatar = NewAvatar {
        mime: "image/webp",
        bytes: b"RIFF    WEBP".to_vec(),
        sha256: vec![7; 32],
    };
    store.put_avatar(user, &avatar, now).await.unwrap();
    let meta = store.get_profile(user).await.unwrap().avatar.unwrap();
    assert_eq!((meta.sha256, meta.updated_at), (vec![7; 32], now));
    assert_eq!(
        store.get_avatar(user).await.unwrap(),
        Some(("image/webp".to_string(), avatar.bytes.clone()))
    );
    let replaced = NewAvatar {
        mime: "image/png",
        bytes: vec![0x89, b'P', b'N', b'G'],
        sha256: vec![8; 32],
    };
    store
        .put_avatar(user, &replaced, now + Duration::seconds(1))
        .await
        .unwrap();
    assert_eq!(
        store.get_avatar(user).await.unwrap().unwrap().0,
        "image/png"
    );
    store.delete_avatar(user).await.unwrap();
    store.delete_avatar(user).await.unwrap();
    store.set_display_name(user, None).await.unwrap();
    assert_eq!(store.get_profile(user).await.unwrap(), Profile::default());
    assert!(store.get_avatar(user).await.unwrap().is_none());
}

async fn client_id_conformance(store: Arc<dyn Store>, user: Uuid, now: DateTime<Utc>) {
    let client = Uuid::new_v4();
    let a = store
        .create_device(user, "A", Platform::Windows, Some(client), now)
        .await
        .unwrap();
    assert_eq!(a.client_id, Some(client));
    store
        .insert_session(user, a.id, tokens("client-a", now))
        .await
        .unwrap();
    let other = store
        .create_device(user, "B", Platform::Linux, Some(Uuid::new_v4()), now)
        .await
        .unwrap();
    let later = now + Duration::seconds(5);
    let a2 = store
        .create_device(user, "A", Platform::Windows, Some(client), later)
        .await
        .unwrap();
    assert_ne!(a.id, a2.id);
    assert_eq!(
        store.get_device(a.id).await.unwrap().unwrap().revoked_at,
        Some(later)
    );
    let session = store
        .find_session_by_access(b"a-client-a")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        session.revoked_at,
        Some(later),
        "superseded sessions are revoked"
    );
    assert!(store
        .get_device(a2.id)
        .await
        .unwrap()
        .unwrap()
        .revoked_at
        .is_none());
    assert!(store
        .get_device(other.id)
        .await
        .unwrap()
        .unwrap()
        .revoked_at
        .is_none());
    for id in [a2.id, other.id] {
        store.revoke_device(id, later).await.unwrap();
    }
}

async fn open_auth_teams_and_tombstones_conformance(store: Arc<dyn HubStore>) {
    use hub::challenge::{AuthChallenge, ChallengeKind, ChallengePurpose};
    use hub::skills::Visibility;
    use hub::store::quota::{Admission, Limits, Reservation};
    use hub::store::{DeleteAccountOutcome, JoinTeamOutcome, LeaveTeamOutcome, RegistrationMode};
    use hub::teams::{hash_team_code, TeamRole, FOUNDERS_TEAM_ID};
    use std::net::IpAddr;

    let now = t0();

    // 1. Concurrent open registration for the same identifier creates exactly one user.
    let race_id = Identifier::email("race-open@example.com").unwrap();
    let futs = (0..12).map(|_| {
        let s = store.clone();
        let id = race_id.clone();
        async move {
            s.login_identity_with_mode(&id, RegistrationMode::Open, None, now)
                .await
                .unwrap()
        }
    });
    let outcomes = futures_util::future::join_all(futs).await;
    let created: Vec<Uuid> = outcomes
        .iter()
        .filter_map(|o| match o {
            LoginOutcome::Created(u) => Some(u.id),
            _ => None,
        })
        .collect();
    let existing: Vec<Uuid> = outcomes
        .iter()
        .filter_map(|o| match o {
            LoginOutcome::Existing(u) => Some(u.id),
            _ => None,
        })
        .collect();
    assert_eq!(
        created.len(),
        1,
        "exactly one concurrent open registration wins"
    );
    assert_eq!(existing.len(), 11);
    assert!(existing.iter().all(|&id| id == created[0]));
    let public_user_id = created[0];
    // Open-registered users start with no teams and 0 speech quota.
    assert!(store
        .list_user_teams(public_user_id)
        .await
        .unwrap()
        .is_empty());
    assert!(store
        .effective_speech_limits(public_user_id)
        .await
        .unwrap()
        .is_zero());

    // 2. One-time auth challenge consumption under concurrency.
    let cid = Uuid::new_v4();
    store
        .put_auth_challenge(AuthChallenge {
            id: cid,
            purpose: ChallengePurpose::SendCode,
            kind: ChallengeKind::Sms,
            target_hmac: vec![9u8; 32],
            subnet_prefix: "203.0.113.0/24".into(),
            device_pubkey: Some(vec![7u8; 32]),
            difficulty: 12,
            expires_at: now + Duration::seconds(120),
            consumed_at: None,
        })
        .await
        .unwrap();
    let wins = futures_util::future::join_all((0..16).map(|_| {
        let s = store.clone();
        async move { s.consume_auth_challenge(cid, now).await.unwrap().is_some() }
    }))
    .await
    .into_iter()
    .filter(|&w| w)
    .count();
    assert_eq!(wins, 1, "challenge must be consumed at most once");

    // 3. Persistent rate buckets & IP bans.
    let bkey = format!("conformance:bucket:{}", Uuid::new_v4());
    assert!(store
        .rate_bucket_hit(&bkey, 2, Duration::seconds(60), now)
        .await
        .unwrap()
        .is_ok());
    assert!(store
        .rate_bucket_hit(&bkey, 2, Duration::seconds(60), now)
        .await
        .unwrap()
        .is_ok());
    assert!(store
        .rate_bucket_hit(&bkey, 2, Duration::seconds(60), now)
        .await
        .unwrap()
        .is_err());
    assert!(store
        .rate_bucket_hit(&bkey, 2, Duration::seconds(60), now + Duration::seconds(61))
        .await
        .unwrap()
        .is_ok());

    let ip: IpAddr = "198.51.100.42".parse().unwrap();
    assert!(store.ip_ban_remaining(ip, now).await.unwrap().is_none());
    store
        .ban_ip(ip, "test_ban", now + Duration::hours(24), now)
        .await
        .unwrap();
    assert!(store.ip_ban_remaining(ip, now).await.unwrap().is_some());
    assert!(store
        .ip_ban_remaining(ip, now + Duration::hours(25))
        .await
        .unwrap()
        .is_none());

    // 4. Multi-tenant teams, join codes, skill visibility isolation & ownership lock.
    let team = store
        .create_team("beta-team", "Beta Team", 30, 300, now)
        .await
        .unwrap()
        .expect("team created");
    let code_hash = hash_team_code(b"pepper", "ABCD2345EFGH");
    store
        .create_team_join_code(
            team.id,
            "ABCD",
            &code_hash,
            Some(2),
            Some("beta"),
            None,
            now,
        )
        .await
        .unwrap();

    // Publish one team skill and one public skill.
    assert_eq!(
        store
            .publish_version(
                NewVersion {
                    name: "beta-secret".into(),
                    description: "secret".into(),
                    visibility: Visibility::Team,
                    team_id: Some(team.id),
                    ..new_version("beta-secret", "1.0.0", b"secret-zip", now)
                },
                now,
            )
            .await
            .unwrap(),
        PublishOutcome::Created
    );
    assert_eq!(
        store
            .publish_version(
                NewVersion {
                    name: "public-tool".into(),
                    description: "public".into(),
                    visibility: Visibility::Public,
                    team_id: None,
                    ..new_version("public-tool", "1.0.0", b"public-zip", now)
                },
                now,
            )
            .await
            .unwrap(),
        PublishOutcome::Created
    );
    // Cross-team overwrite of an existing skill name is refused.
    assert_eq!(
        store
            .publish_version(
                NewVersion {
                    name: "beta-secret".into(),
                    description: "hijack".into(),
                    visibility: Visibility::Team,
                    team_id: Some(FOUNDERS_TEAM_ID),
                    ..new_version("beta-secret", "2.0.0", b"hijack-zip", now)
                },
                now,
            )
            .await
            .unwrap(),
        PublishOutcome::OwnershipConflict
    );

    // Public user sees public-tool, NOT beta-secret.
    assert!(store
        .get_skill_for_user(public_user_id, "public-tool")
        .await
        .unwrap()
        .is_some());
    assert!(store
        .get_skill_for_user(public_user_id, "beta-secret")
        .await
        .unwrap()
        .is_none());

    // Joining via code unlocks beta-secret and speech quota (30/300m).
    let joined = store
        .join_team_by_code(public_user_id, &code_hash, now)
        .await
        .unwrap();
    assert!(matches!(joined, JoinTeamOutcome::Joined(ref s) if s.id == team.id));
    assert!(store
        .get_skill_for_user(public_user_id, "beta-secret")
        .await
        .unwrap()
        .is_some());
    let lim = store.effective_speech_limits(public_user_id).await.unwrap();
    assert_eq!(lim.daily_ms, 30 * 60_000);
    assert_eq!(lim.monthly_ms, 300 * 60_000);

    // 5. Sole owner guard + account deletion tombstone inheritance.
    store
        .add_team_member(team.id, public_user_id, TeamRole::Owner, now)
        .await
        .unwrap();
    assert_eq!(
        store.leave_team(public_user_id, team.id).await.unwrap(),
        LeaveTeamOutcome::SoleOwner
    );
    let tomb = vec![42u8; 32];
    assert_eq!(
        store
            .delete_account(public_user_id, std::slice::from_ref(&tomb), now)
            .await
            .unwrap(),
        DeleteAccountOutcome::SoleTeamOwner
    );

    // Demote back to member, consume 10 minutes of speech, then delete account.
    store
        .add_team_member(team.id, public_user_id, TeamRole::Member, now)
        .await
        .unwrap();
    let res = Reservation {
        user: public_user_id,
        key: Uuid::new_v4(),
        job: Uuid::new_v4(),
        fingerprint: [1u8; 32],
        day: now.date_naive(),
        estimated_ms: 10 * 60_000,
    };
    assert!(matches!(
        store
            .admit_job_guarded(
                &res,
                lim,
                Some(Limits {
                    daily_ms: 600 * 60_000,
                    monthly_ms: 12_000 * 60_000,
                }),
                Some(2),
                None,
            )
            .await
            .unwrap(),
        Admission::Created(_)
    ));
    store
        .quota_event(
            public_user_id,
            res.job,
            hub::store::quota::QuotaEvent::ProviderSucceeded(10 * 60_000),
        )
        .await
        .unwrap();

    assert!(matches!(
        store
            .delete_account(public_user_id, std::slice::from_ref(&tomb), now)
            .await
            .unwrap(),
        DeleteAccountOutcome::Deleted { .. }
    ));
    assert!(store.get_user(public_user_id).await.unwrap().is_none());

    // Re-registering the same identity in the same month inherits the 10-min usage.
    let LoginOutcome::Created(reborn) = store
        .login_identity_with_mode(&race_id, RegistrationMode::Open, Some(&tomb), now)
        .await
        .unwrap()
    else {
        panic!("expected re-registration");
    };
    assert_ne!(reborn.id, public_user_id);
    let inherited = store
        .confirmed_usage(reborn.id, now.date_naive())
        .await
        .unwrap();
    assert_eq!(inherited.monthly_ms, 10 * 60_000);
}
