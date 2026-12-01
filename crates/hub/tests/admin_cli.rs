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
