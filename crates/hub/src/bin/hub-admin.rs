use clap::Parser;
use hub::admin::{run_invite, run_publisher_token, run_skill, run_user, Cli, Command};
use hub::app::connect_store;
use hub::config::Config;

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let cfg = Config::load()?;
    let store = connect_store(&cfg).await?;
    match cli.command {
        Command::Migrate => println!("migrations applied"),
        Command::Invite { action } => {
            run_invite(&action, &store, chrono::Utc::now(), &mut std::io::stdout()).await?
        }
        Command::User { action } => run_user(&action, &store, &mut std::io::stdout()).await?,
        Command::PublisherToken { action } => {
            run_publisher_token(&action, &store, chrono::Utc::now(), &mut std::io::stdout()).await?
        }
        Command::Skill { action } => {
            run_skill(&action, &store, chrono::Utc::now(), &mut std::io::stdout()).await?
        }
    }
    Ok(())
}
