use std::net::SocketAddr;
use std::time::Duration;

use hub::app::build_services;
use hub::config::Config;
use hub::http::{router, AppState};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = Config::load()?;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    if cfg.log_format == "pretty" {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    } else {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .init();
    }

    let services = build_services(&cfg).await?;
    let console = if let Ok(addr) = std::env::var("HUB_CONSOLE_BIND") {
        let listener = tokio::net::TcpListener::bind(addr).await?;
        let key = hub::console::auth_key()?;
        let router = hub::console::router_with_pepper(
            services.pool.clone(),
            key,
            services.llm.clone(),
            Some(hub::app::pepper(&cfg)?),
        )?;
        Some((listener, router))
    } else {
        None
    };
    let svc = services.auth;

    // Expiry is enforced on read as well as by this cleanup pass.
    let store = svc.store().clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            if hub::speech::jobs::expire(store.as_ref(), chrono::Utc::now())
                .await
                .is_err()
            {
                tracing::warn!("speech expiry cleanup deferred");
            }
            match store.purge_expired(chrono::Utc::now()).await {
                Ok(n) => tracing::debug!(rows = n, "purged expired rows"),
                Err(e) => tracing::warn!(error = %e, "purge failed"),
            }
        }
    });

    let app = router(AppState {
        svc,
        speech: services.speech,
        speech_limits: cfg.speech.limits(),
        speech_global_limits: cfg.speech.global_limits(),
        speech_max_active_jobs: Some(cfg.speech.per_user_max_active_jobs),
        skills: services.skills,
        teams: services.teams,
        team_bundles: services.team_bundles,
        desktop_updates: services.desktop_updates,
        llm: services.llm,
        trust_proxy_headers: cfg.trust_proxy_headers,
    });
    let listener = tokio::net::TcpListener::bind(cfg.listen).await?;
    tracing::info!(
        listen = %cfg.listen,
        registration_mode = cfg.auth.registration_mode.as_str(),
        "hub listening"
    );
    let public = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal());
    if let Some((listener, router)) = console {
        tokio::try_join!(async { public.await }, async {
            axum::serve(listener, router)
                .with_graceful_shutdown(shutdown_signal())
                .await
        })?;
    } else {
        public.await?;
    }
    Ok(())
}

/// Resolve on Ctrl-C or SIGTERM (what `docker stop` sends).
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = term => {},
    }
    tracing::info!("shutting down");
}
