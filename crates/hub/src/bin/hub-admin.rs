use clap::Parser;
use hub::admin::{
    run_invite, run_llm, run_publisher_token, run_skill, run_team, run_user, Cli, Command,
};
use hub::app::{connect_store, pepper};
use hub::config::Config;
use hub::llm::MasterKey;

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let cfg = Config::load()?;
    let store = connect_store(&cfg).await?;
    let now = chrono::Utc::now();
    match cli.command {
        Command::ConsoleCreate { username, team } => {
            let key = hub::console::auth_key()?;
            hub::console::create(
                store.pool(),
                &key,
                &username,
                team,
                &std::env::var("HUB_CONSOLE_PASSWORD")?,
                &std::env::var("HUB_CONSOLE_TOTP")?,
            )
            .await?;
        }
        Command::Migrate => println!("migrations applied"),
        Command::Invite { action } => {
            run_invite(&action, &store, now, &mut std::io::stdout()).await?
        }
        Command::User { action } => run_user(&action, &store, now, &mut std::io::stdout()).await?,
        Command::PublisherToken { action } => {
            run_publisher_token(&action, &store, now, &mut std::io::stdout()).await?
        }
        Command::Skill { action } => {
            run_skill(&action, &store, now, &mut std::io::stdout()).await?
        }
        Command::Team { action } => {
            let p = pepper(&cfg)?;
            run_team(&action, &store, &p, now, &mut std::io::stdout()).await?
        }
        Command::Llm { action } => {
            let master =
                MasterKey::from_env(&cfg.llm.master_key_env, &cfg.llm.master_key_prev_env)?;
            run_llm(
                &action,
                &store,
                master.as_ref(),
                now,
                &mut std::io::stdout(),
            )
            .await?
        }
    }
    Ok(())
}
