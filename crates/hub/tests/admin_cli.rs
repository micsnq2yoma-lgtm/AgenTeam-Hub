//! `hub-admin invite add|list|revoke` against the in-memory store.

use clap::Parser;
use hub::admin::{run_invite, Cli, Command, InviteAction};
use hub::identity::Identifier;
use hub::store::{MemoryStore, Store};

async fn run(store: &MemoryStore, args: &[&str]) -> anyhow::Result<String> {
    let mut argv = vec!["hub-admin"];
    argv.extend_from_slice(args);
    let cli = Cli::try_parse_from(argv)?;
    let Command::Invite { action } = cli.command else {
        anyhow::bail!("not an invite command");
    };
    let mut out = Vec::new();
    run_invite(&action, store, chrono::Utc::now(), &mut out).await?;
    Ok(String::from_utf8(out)?)
}

#[tokio::test]
async fn invite_add_list_revoke() {
    let store = MemoryStore::new();
    let out = run(
        &store,
        &["invite", "add", "+86 138 1234 5678", "--note", "Alice"],
    )
    .await
    .unwrap();
    assert!(out.contains("phone +8613812345678"), "{out}");
    run(&store, &["invite", "add", "Bob@Example.com"])
        .await
        .unwrap();

    let list = run(&store, &["invite", "list"]).await.unwrap();
    assert!(
        list.contains("+8613812345678") && list.contains("Alice"),
        "{list}"
    );
    assert!(list.contains("bob@example.com"), "{list}");
    assert_eq!(list.matches("active").count(), 2);

    let out = run(&store, &["invite", "revoke", "13812345678"])
        .await
        .unwrap();
    assert!(out.contains("revoked"));
    let phone = Identifier::phone("13812345678").unwrap();
    assert!(!store.is_login_eligible(&phone).await.unwrap());
    assert!(run(&store, &["invite", "revoke", "13812345678"])
        .await
        .is_err());

    // Re-adding re-activates.
    run(&store, &["invite", "add", "13812345678"])
        .await
        .unwrap();
    assert!(store.is_login_eligible(&phone).await.unwrap());
}

#[tokio::test]
async fn invalid_identifiers_are_rejected() {
    let store = MemoryStore::new();
    assert!(run(&store, &["invite", "add", "+14155552671"])
        .await
        .is_err());
    assert!(run(&store, &["invite", "add", "not-an-email@"])
        .await
        .is_err());
    assert!(store.list_invites().await.unwrap().is_empty());
    assert!(matches!(
        Cli::try_parse_from(["hub-admin", "invite", "list"])
            .unwrap()
            .command,
        Command::Invite {
            action: InviteAction::List
        }
    ));
}

/// Runs any hub-admin command against the in-memory store.
async fn run_any(store: &MemoryStore, args: &[&str]) -> anyhow::Result<String> {
    let mut argv = vec!["hub-admin"];
    argv.extend_from_slice(args);
    let cli = Cli::try_parse_from(argv)?;
    let mut out = Vec::new();
    let now = chrono::Utc::now();
    match &cli.command {
        Command::Invite { action } => run_invite(action, store, now, &mut out).await?,
        Command::User { action } => hub::admin::run_user(action, store, now, &mut out).await?,
        Command::PublisherToken { action } => {
            hub::admin::run_publisher_token(action, store, now, &mut out).await?
        }
        Command::Skill { action } => hub::admin::run_skill(action, store, now, &mut out).await?,
        Command::Team { action } => {
            hub::admin::run_team(
                action,
                store,
                b"test-pepper-test-pepper-test-pepper!",
                now,
                &mut out,
            )
            .await?
        }
        Command::Llm { action } => {
            hub::admin::run_llm(
                action,
                store,
                Some(&hub::llm::MasterKey::from_bytes([5u8; 32], None)),
                now,
                &mut out,
            )
            .await?
        }
        Command::ConsoleCreate { .. } => unreachable!("console bootstrap uses database CLI"),
        Command::Migrate => {}
    }
    Ok(String::from_utf8(out)?)
}

#[tokio::test]
async fn set_role_requires_an_existing_account() {
    use hub::skills::{Role, SkillStore};
    let store = MemoryStore::new();
    assert!(
        run_any(&store, &["user", "set-role", "a@example.com", "admin"])
            .await
            .is_err()
    );
    let id = Identifier::email("a@example.com").unwrap();
    store
        .add_invite(&id, None, chrono::Utc::now())
        .await
        .unwrap();
    let hub::store::LoginOutcome::Created(user) =
        store.login_identity(&id, chrono::Utc::now()).await.unwrap()
    else {
        panic!("account");
    };
    let out = run_any(&store, &["user", "set-role", "A@Example.com", "admin"])
        .await
        .unwrap();
    assert!(out.contains("email a@example.com is now admin"), "{out}");
    assert_eq!(store.user_role(user.id).await.unwrap(), Role::Admin);
    assert!(
        run_any(&store, &["user", "set-role", "a@example.com", "root"])
            .await
            .is_err()
    );
}

#[tokio::test]
async fn publisher_token_is_shown_once_and_stored_as_digest() {
    use hub::skills::SkillStore;
    let store = MemoryStore::new();
    let out = run_any(
        &store,
        &["publisher-token", "create", "--note", "skills ci"],
    )
    .await
    .unwrap();
    let token = out
        .lines()
        .find(|l| l.starts_with("pt_"))
        .expect("token printed")
        .to_string();
    assert!(store
        .publisher_token_active(&hub::crypto::token_digest(&token))
        .await
        .unwrap());
    let list = run_any(&store, &["publisher-token", "list"]).await.unwrap();
    assert!(
        list.contains("active") && list.contains("skills ci"),
        "{list}"
    );
    assert!(!list.contains(&token), "list must never print the token");
    let id = store.list_publisher_tokens().await.unwrap()[0]
        .id
        .to_string();
    run_any(&store, &["publisher-token", "revoke", &id])
        .await
        .unwrap();
    assert!(run_any(&store, &["publisher-token", "revoke", &id])
        .await
        .is_err());
    assert!(!store
        .publisher_token_active(&hub::crypto::token_digest(&token))
        .await
        .unwrap());
}

#[tokio::test]
async fn skill_policy_and_yank_commands() {
    use hub::skills::{NewVersion, SkillStore, VersionRecord, Visibility};
    let store = MemoryStore::new();
    let now = chrono::Utc::now();
    store
        .publish_version(
            NewVersion {
                publisher: None,
                name: "invoice".into(),
                display_name: None,
                description: "d".into(),
                icon_url: None,
                visibility: Visibility::Team,
                team_id: Some(hub::teams::FOUNDERS_TEAM_ID),
                version: VersionRecord {
                    version: "1".into(),
                    sha256: hub::skills::sha256_hex(b"x"),
                    size: 1,
                    signature: "s".into(),
                    key_id: "k".into(),
                    commit: "abcdef0".into(),
                    published_at: now,
                    yanked_at: None,
                    yank_reason: None,
                },
                bundle: b"x".to_vec(),
            },
            now,
        )
        .await
        .unwrap();
    let list = run_any(&store, &["skill", "list"]).await.unwrap();
    assert!(
        list.contains("invoice") && list.contains("optional") && list.contains("current 1"),
        "{list}"
    );
    run_any(&store, &["skill", "policy", "invoice", "required"])
        .await
        .unwrap();
    assert!(run_any(&store, &["skill", "policy", "invoice", "always"])
        .await
        .is_err());
    assert!(run_any(&store, &["skill", "policy", "missing", "required"])
        .await
        .is_err());
    run_any(
        &store,
        &["skill", "yank", "invoice", "1", "--reason", "bad"],
    )
    .await
    .unwrap();
    let list = run_any(&store, &["skill", "list"]).await.unwrap();
    assert!(
        list.contains("required") && list.contains("(all yanked)"),
        "{list}"
    );
    run_any(&store, &["skill", "unyank", "invoice", "1"])
        .await
        .unwrap();
    assert!(
        run_any(&store, &["skill", "yank", "invoice", "9", "--reason", "x"])
            .await
            .is_err()
    );
}

#[tokio::test]
async fn team_cli_lifecycle_and_user_disable() {
    let store = MemoryStore::new();
    let out = run_any(
        &store,
        &[
            "team",
            "create",
            "acme",
            "--name",
            "Acme Corp",
            "--speech-daily-minutes",
            "30",
            "--speech-monthly-minutes",
            "300",
        ],
    )
    .await
    .unwrap();
    assert!(out.contains("created team acme"), "{out}");

    let list = run_any(&store, &["team", "list"]).await.unwrap();
    assert!(list.contains("founders") && list.contains("acme"), "{list}");

    let created = run_any(
        &store,
        &[
            "team",
            "code-create",
            "acme",
            "--max-uses",
            "5",
            "--note",
            "onboarding",
        ],
    )
    .await
    .unwrap();
    let code_line = created.lines().nth(1).unwrap().trim();
    assert_eq!(code_line.len(), 14, "{created}");

    let rotated = run_any(&store, &["team", "code-rotate", "acme"])
        .await
        .unwrap();
    assert!(rotated.contains("rotated 1 old code(s)"), "{rotated}");

    let id = Identifier::email("alice@example.com").unwrap();
    let hub::store::LoginOutcome::Created(user) = store
        .login_identity_with_mode(
            &id,
            hub::store::RegistrationMode::Open,
            None,
            chrono::Utc::now(),
        )
        .await
        .unwrap()
    else {
        panic!("expected user");
    };
    run_any(
        &store,
        &[
            "team",
            "member-add",
            "acme",
            "alice@example.com",
            "--role",
            "admin",
        ],
    )
    .await
    .unwrap();
    let members = run_any(&store, &["team", "member-list", "acme"])
        .await
        .unwrap();
    assert!(
        members.contains(&user.id.to_string()) && members.contains("admin"),
        "{members}"
    );

    run_any(&store, &["user", "disable", "alice@example.com"])
        .await
        .unwrap();
    assert!(store
        .get_user(user.id)
        .await
        .unwrap()
        .unwrap()
        .disabled_at
        .is_some());
    run_any(&store, &["user", "enable", "alice@example.com"])
        .await
        .unwrap();
    assert!(store
        .get_user(user.id)
        .await
        .unwrap()
        .unwrap()
        .disabled_at
        .is_none());
}

#[tokio::test]
async fn llm_commands_configure_an_org_gateway() {
    use hub::store::llm::LlmStore;

    let store = MemoryStore::new();
    let now = chrono::Utc::now();
    let team = store
        .create_team("eentmzk", "EENT 麻醉科", 0, 0, now)
        .await
        .unwrap()
        .expect("team created");

    let out = run_any(
        &store,
        &[
            "llm",
            "set-upstream",
            "eentmzk",
            "--base-url",
            "https://api.deepseek.com/anthropic",
            "--api-key",
            "sk-cli-test-9f2a",
        ],
    )
    .await
    .unwrap();
    assert!(out.contains("stored deepseek upstream"), "{out}");
    assert!(out.contains("sk-...9f2a"), "{out}");

    let out = run_any(
        &store,
        &[
            "llm",
            "add-model",
            "eentmzk",
            "--model-id",
            "deepseek-chat",
            "--display-name",
            "DeepSeek Chat",
            "--input-cny-per-1m",
            "2",
            "--cache-read-cny-per-1m",
            "0.2",
            "--output-cny-per-1m",
            "8",
            "--default",
        ],
    )
    .await
    .unwrap();
    assert!(out.contains("default=true"), "{out}");

    let out = run_any(
        &store,
        &[
            "llm",
            "set-policy",
            "eentmzk",
            "--member-daily-cny",
            "50",
            "--team-daily-cny",
            "200",
        ],
    )
    .await
    .unwrap();
    assert!(out.contains("policy for eentmzk"), "{out}");

    let models = store.llm_list_models(team.id).await.unwrap();
    assert_eq!(models.len(), 1);
    assert_eq!(models[0].model_id, "deepseek-chat");
    assert!(models[0].is_default);
    assert_eq!(models[0].prices.input_per_1m_micro, 2_000_000);
    assert_eq!(models[0].prices.cache_read_per_1m_micro, 200_000);
    assert_eq!(models[0].prices.output_per_1m_micro, 8_000_000);

    let policy = store.llm_get_policy(team.id).await.unwrap();
    assert_eq!(policy.member_daily_cap_micro, 50_000_000);
    assert_eq!(policy.member_monthly_cap_micro, None);
    assert_eq!(policy.team_daily_cap_micro, 200_000_000);
    assert_eq!(policy.team_monthly_cap_micro, None);
    assert_eq!(policy.member_max_concurrent, 3);
    assert_eq!(policy.member_rpm_limit, 20);
    assert!(policy.require_device_pop);

    let out = run_any(&store, &["llm", "stats", "eentmzk"]).await.unwrap();
    assert!(out.contains("no LLM usage"), "{out}");

    // An HTTPS URL is mandatory: a plain-http base URL would leak the key.
    assert!(run_any(
        &store,
        &[
            "llm",
            "set-upstream",
            "eentmzk",
            "--base-url",
            "http://api.deepseek.com/anthropic",
            "--api-key",
            "sk-cli-test",
        ],
    )
    .await
    .is_err());
}

#[tokio::test]
async fn add_model_requires_a_configured_upstream() {
    let store = MemoryStore::new();
    let now = chrono::Utc::now();
    store
        .create_team("eentmzk", "EENT 麻醉科", 0, 0, now)
        .await
        .unwrap();
    assert!(run_any(
        &store,
        &[
            "llm",
            "add-model",
            "eentmzk",
            "--model-id",
            "deepseek-chat",
            "--display-name",
            "DeepSeek Chat",
        ],
    )
    .await
    .is_err());
}
