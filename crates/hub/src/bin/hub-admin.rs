use clap::Parser;
use hub::admin::{run_invite, Cli, Command};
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
    }
    Ok(())
}
