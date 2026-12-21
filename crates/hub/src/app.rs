//! Wiring from `Config` to a running service.

use std::sync::Arc;

use anyhow::Context as _;

use crate::clock::SystemClock;
use crate::config::{secret_from_env, Config, MailProvider, SmsProvider};
use crate::mail::{DisabledMail, MailSender, SmtpConfig, SmtpMailer};
use crate::service::AuthService;
use crate::skills::{SkillsService, TrustedKeys};
use crate::sms::{AliyunPnvs, AliyunPnvsConfig, DisabledSms, SmsVerifier};
use crate::store::{PgStore, Store};
use crate::team_bundles::TeamBundleService;
use crate::teams::TeamService;

pub async fn connect_store(cfg: &Config) -> anyhow::Result<PgStore> {
    let url = secret_from_env(&cfg.database.url_env)?;
    let store = PgStore::connect(&url, cfg.database.max_connections).await?;
    store.migrate().await?;
    Ok(store)
}

pub fn build_sms(cfg: &Config) -> anyhow::Result<Arc<dyn SmsVerifier>> {
    Ok(match cfg.sms.provider {
        SmsProvider::Disabled => {
            tracing::warn!("SMS provider disabled; SMS login will fail");
            Arc::new(DisabledSms)
        }
        SmsProvider::Aliyun => {
            let s = &cfg.sms;
            Arc::new(AliyunPnvs::new(AliyunPnvsConfig {
                endpoint: s.endpoint.clone(),
                access_key_id: secret_from_env(&s.access_key_id_env)?,
                access_key_secret: secret_from_env(&s.access_key_secret_env)?,
                sign_name: s.sign_name.clone(),
                template_code: s.template_code.clone(),
                template_param: s.template_param.clone(),
                scheme_name: s.scheme_name.clone(),
                code_length: s.code_length,
                valid_time_seconds: s.valid_time_seconds,
                interval_seconds: s.interval_seconds,
            })?)
        }
    })
}

pub fn build_mail(cfg: &Config) -> anyhow::Result<Arc<dyn MailSender>> {
    Ok(match cfg.mail.provider {
        MailProvider::Disabled => {
            tracing::warn!("mail provider disabled; email login will fail");
            Arc::new(DisabledMail)
        }
        MailProvider::Smtp => {
            let m = &cfg.mail;
            Arc::new(SmtpMailer::new(SmtpConfig {
                host: m.smtp_host.clone(),
                port: m.smtp_port,
                tls: m.smtp_tls,
                username: m.smtp_username.clone(),
                password: secret_from_env(&m.smtp_password_env)?,
                from: m.from.clone(),
                subject: m.subject.clone(),
            })?)
        }
    })
}

pub fn pepper(cfg: &Config) -> anyhow::Result<Vec<u8>> {
    let p = secret_from_env(&cfg.code_pepper_env)?;
    if p.len() < 32 {
        anyhow::bail!("{} must be at least 32 characters", cfg.code_pepper_env);
    }
    Ok(p.into_bytes())
}

pub struct Services {
    pub pool: sqlx::PgPool,
    pub auth: Arc<AuthService>,
    pub speech: Option<Arc<crate::speech::owner::Owner>>,
    pub skills: Arc<SkillsService>,
    pub teams: Arc<TeamService>,
    pub team_bundles: Arc<TeamBundleService>,
    pub desktop_updates: Arc<crate::desktop_updates::DesktopUpdatesService>,
    /// `None` when no master key is configured; the gateway is then disabled.
    pub llm: Option<Arc<crate::llm::LlmGateway>>,
}

pub async fn build_services(cfg: &Config) -> anyhow::Result<Services> {
    let pg = Arc::new(connect_store(cfg).await.context("database")?);
    pg.release_missing_speech_jobs()
        .await
        .context("recover speech usage")?;
    let store: Arc<dyn Store> = pg.clone();
    let clock = Arc::new(SystemClock);
    let keys = TrustedKeys::from_base64(&cfg.skills.trusted_keys).context("[skills]")?;
    if keys.is_empty() {
        tracing::warn!("no [skills] trusted_keys configured; Skill publishing is refused");
    }
    let pepper_bytes = pepper(cfg)?;
    let speech = if let Some(provider) = &cfg.speech.provider {
        let key = std::env::var(&provider.key_env)
            .map_err(|_| anyhow::anyhow!("speech credential unavailable"))?;
        let vendor = crate::speech::vendor::Paraformer::new(
            provider.api_origin.parse()?,
            provider.result_origin.parse()?,
            key,
        )?;
        let mut owner = Arc::new(crate::speech::owner::Owner::new(
            crate::speech::media::MediaExecutor::new(cfg.speech.media.clone())?,
            store.clone(),
            clock.clone(),
            Arc::new(vendor),
            provider.public_origin.parse()?,
            provider.concurrency,
            cfg.speech.limits(),
        )?);
        owner.recover().await?;
        Some(owner)
    } else {
        None
    };
    let llm = match crate::llm::MasterKey::from_env(
        &cfg.llm.master_key_env,
        &cfg.llm.master_key_prev_env,
    )? {
        Some(master) => {
            let gateway = crate::llm::LlmGateway::new(
                store.clone(),
                clock.clone(),
                master,
                cfg.llm.settings(),
            )
            .context("llm gateway")?;
            gateway
                .runtime()
                .listen_revocations(&secret_from_env(&cfg.database.url_env)?)
                .await
                .context("LLM revocation listener")?;
            tracing::info!("organization LLM gateway enabled");
            Some(Arc::new(gateway))
        }
        None => {
            tracing::warn!(
                env = %cfg.llm.master_key_env,
                "master key not set; organization LLM gateway disabled"
            );
            None
        }
    };
    Ok(Services {
        pool: pg.pool().clone(),
        llm,
        speech,
        auth: Arc::new(AuthService::new(
            store.clone(),
            build_sms(cfg).context("sms")?,
            build_mail(cfg).context("mail")?,
            clock.clone(),
            cfg.auth.clone(),
            pepper_bytes.clone(),
        )),
        skills: Arc::new(SkillsService::new(pg, clock.clone(), keys)),
        team_bundles: Arc::new(TeamBundleService::new(store.clone(), clock.clone())),
        desktop_updates: Arc::new(crate::desktop_updates::DesktopUpdatesService::from_env(
            store.clone(),
            clock.clone(),
        )),
        teams: Arc::new(TeamService::new(store, clock, pepper_bytes)),
    })
}
