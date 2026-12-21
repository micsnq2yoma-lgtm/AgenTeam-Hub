//! Configuration: a TOML file (path in `HUB_CONFIG`, optional) plus environment.
//!
//! Secrets are never read from the TOML file. The file names the environment
//! variables that hold them (`*_env` keys), so the file can be committed or baked
//! into an image safely.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;

use anyhow::{bail, Context as _};
use serde::Deserialize;

use crate::mail::SmtpTls;
use crate::service::AuthPolicy;
use crate::store::RegistrationMode;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub trust_proxy_headers: bool,
    /// `json` (production) or `pretty`.
    pub log_format: String,
    /// Env var holding the email-code HMAC pepper (≥ 32 chars).
    pub code_pepper_env: String,
    pub database: DatabaseConfig,
    pub auth: AuthPolicy,
    pub sms: SmsConfig,
    pub mail: MailConfig,
    pub skills: SkillsConfig,
    pub speech: SpeechConfig,
    pub llm: LlmConfig,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            listen: "0.0.0.0:8080".parse().expect("valid addr"),
            trust_proxy_headers: false,
            log_format: "json".into(),
            code_pepper_env: "HUB_CODE_PEPPER".into(),
            database: DatabaseConfig::default(),
            auth: AuthPolicy::default(),
            sms: SmsConfig::default(),
            mail: MailConfig::default(),
            skills: SkillsConfig::default(),
            speech: SpeechConfig::default(),
            llm: LlmConfig::default(),
        }
    }
}

/// Organization LLM gateway. `master_key_env` names the environment variable that
/// holds the AES-256-GCM master key; the key itself never appears in this file.
/// Leaving it unset disables the gateway without affecting any other Hub feature.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LlmConfig {
    pub master_key_env: String,
    /// Optional previous master key so a rotation needs no downtime.
    pub master_key_prev_env: String,
    pub connect_timeout_seconds: u64,
    pub stream_idle_timeout_seconds: u64,
    pub total_timeout_seconds: u64,
    pub max_body_bytes: usize,
}

impl Default for LlmConfig {
    fn default() -> Self {
        LlmConfig {
            master_key_env: "HUB_LLM_MASTER_KEY".into(),
            master_key_prev_env: "HUB_LLM_MASTER_KEY_PREV".into(),
            connect_timeout_seconds: 10,
            stream_idle_timeout_seconds: 90,
            total_timeout_seconds: 600,
            max_body_bytes: 16 * 1024 * 1024,
        }
    }
}

impl LlmConfig {
    pub fn settings(&self) -> crate::llm::LlmSettings {
        crate::llm::LlmSettings {
            connect_timeout: std::time::Duration::from_secs(self.connect_timeout_seconds),
            stream_idle_timeout: std::time::Duration::from_secs(self.stream_idle_timeout_seconds),
            total_timeout: std::time::Duration::from_secs(self.total_timeout_seconds),
            max_body_bytes: self.max_body_bytes,
        }
    }
}

/// Speech admission budgets in minutes. Operators explicitly enable spending.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SpeechConfig {
    /// Optional per-user ceiling in minutes (0 = defer entirely to team/override quotas).
    pub daily_minutes: u32,
    pub monthly_minutes: u32,
    /// Hard global circuit-breaker budgets across all users (minutes).
    pub global_daily_minutes: u32,
    pub global_monthly_minutes: u32,
    /// Maximum concurrent active (queued/running) speech jobs per user.
    pub per_user_max_active_jobs: u32,
    pub provider: Option<SpeechProviderConfig>,
    pub media: crate::speech::media::MediaConfig,
}

impl Default for SpeechConfig {
    fn default() -> Self {
        SpeechConfig {
            daily_minutes: 0,
            monthly_minutes: 0,
            global_daily_minutes: 600,
            global_monthly_minutes: 12_000,
            per_user_max_active_jobs: 2,
            provider: None,
            media: crate::speech::media::MediaConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpeechProviderConfig {
    pub api_origin: String,
    pub result_origin: String,
    pub public_origin: String,
    pub key_env: String,
    pub concurrency: usize,
}

impl SpeechConfig {
    pub fn limits(&self) -> crate::store::quota::Limits {
        crate::store::quota::Limits {
            daily_ms: i64::from(self.daily_minutes) * 60_000,
            monthly_ms: i64::from(self.monthly_minutes) * 60_000,
        }
    }

    pub fn global_limits(&self) -> Option<crate::store::quota::Limits> {
        if self.global_daily_minutes == 0 || self.global_monthly_minutes == 0 {
            None
        } else {
            Some(crate::store::quota::Limits {
                daily_ms: i64::from(self.global_daily_minutes) * 60_000,
                monthly_ms: i64::from(self.global_monthly_minutes) * 60_000,
            })
        }
    }
}

/// Skills center. Public keys are not secrets, so they live in the TOML file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SkillsConfig {
    /// `key_id = "<base64 Ed25519 public key>"` for every key AgenTeam-Skills CI may
    /// sign with. Empty means publishing is refused (`invalid_signature`).
    pub trusted_keys: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DatabaseConfig {
    /// Env var holding the PostgreSQL URL (it contains a password).
    pub url_env: String,
    pub max_connections: u32,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        DatabaseConfig {
            url_env: "HUB_DATABASE_URL".into(),
            max_connections: 10,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SmsProvider {
    Aliyun,
    Disabled,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SmsConfig {
    pub provider: SmsProvider,
    pub endpoint: String,
    pub access_key_id_env: String,
    pub access_key_secret_env: String,
    pub sign_name: String,
    pub template_code: String,
    pub template_param: String,
    pub scheme_name: Option<String>,
    pub code_length: u8,
    pub valid_time_seconds: u64,
    pub interval_seconds: u64,
}

impl Default for SmsConfig {
    fn default() -> Self {
        SmsConfig {
            provider: SmsProvider::Disabled,
            endpoint: crate::sms::aliyun::DEFAULT_ENDPOINT.into(),
            access_key_id_env: "ALIBABA_CLOUD_ACCESS_KEY_ID".into(),
            access_key_secret_env: "ALIBABA_CLOUD_ACCESS_KEY_SECRET".into(),
            sign_name: String::new(),
            template_code: String::new(),
            template_param: r###"{"code":"##code##","min":"5"}"###.into(),
            scheme_name: None,
            code_length: 6,
            valid_time_seconds: 300,
            interval_seconds: 60,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MailProvider {
    Smtp,
    Disabled,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MailConfig {
    pub provider: MailProvider,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_tls: SmtpTls,
    pub smtp_username: String,
    pub smtp_password_env: String,
    /// e.g. `AgenTeam <no-reply@mail.example.com>`
    pub from: String,
    pub subject: String,
}

impl Default for MailConfig {
    fn default() -> Self {
        MailConfig {
            provider: MailProvider::Disabled,
            smtp_host: String::new(),
            smtp_port: 465,
            smtp_tls: SmtpTls::Implicit,
            smtp_username: String::new(),
            smtp_password_env: "HUB_SMTP_PASSWORD".into(),
            from: String::new(),
            subject: "AgenTeam 登录验证码".into(),
        }
    }
}

impl Config {
    /// Load from `HUB_CONFIG` (if set) and apply `HUB_LISTEN` / `HUB_REGISTRATION_MODE` overrides.
    pub fn load() -> anyhow::Result<Self> {
        let mut cfg = match std::env::var_os("HUB_CONFIG") {
            Some(p) => Self::from_file(Path::new(&p))?,
            None => Config::default(),
        };
        if let Ok(listen) = std::env::var("HUB_LISTEN") {
            cfg.listen = listen.parse().context("HUB_LISTEN")?;
        }
        if let Ok(mode) = std::env::var("HUB_REGISTRATION_MODE") {
            cfg.auth.registration_mode = RegistrationMode::parse(&mode).ok_or_else(|| {
                anyhow::anyhow!("HUB_REGISTRATION_MODE must be invite_only, email_only, or open")
            })?;
        }
        if let Ok(v) = std::env::var("HUB_ACCESS_TTL_SECONDS") {
            cfg.auth.access_ttl_seconds = v.parse().context("HUB_ACCESS_TTL_SECONDS")?;
        }
        if let Ok(v) = std::env::var("HUB_REFRESH_GRACE_SECONDS") {
            cfg.auth.refresh_grace_seconds = v.parse().context("HUB_REFRESH_GRACE_SECONDS")?;
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_file(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        Self::from_toml(&text).with_context(|| format!("parsing config {}", path.display()))
    }

    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        Ok(toml::from_str(text)?)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let a = &self.auth;
        if a.refresh_grace_seconds <= 0
            || a.access_ttl_seconds <= 0
            || a.refresh_ttl_seconds <= a.access_ttl_seconds
            || a.email_code_ttl_seconds <= 0
            || a.email_code_max_attempts <= 0
            || a.send_cooldown_seconds <= 0
            || a.send_daily_cap == 0
            || a.ip_send_hourly_cap == 0
            || a.ip_verify_hourly_cap == 0
            || a.verify_fail_limit == 0
            || a.verify_fail_window_seconds <= 0
            || a.sms_global_daily_cap == 0
            || a.challenge_ttl_seconds <= 0
            || a.pow_base_difficulty == 0
            || a.pow_elevated_difficulty < a.pow_base_difficulty
            || a.pow_max_difficulty < a.pow_elevated_difficulty
            || a.pow_max_difficulty > 28
        {
            bail!("[auth] values must be positive and refresh_ttl > access_ttl");
        }
        if self.sms.provider == SmsProvider::Aliyun
            && (self.sms.sign_name.is_empty() || self.sms.template_code.is_empty())
        {
            bail!("[sms] provider = \"aliyun\" requires sign_name and template_code");
        }
        if !(4..=8).contains(&self.sms.code_length) {
            bail!("[sms] code_length must be 4..=8");
        }
        if self.mail.provider == MailProvider::Smtp
            && (self.mail.smtp_host.is_empty() || self.mail.from.is_empty())
        {
            bail!("[mail] provider = \"smtp\" requires smtp_host and from");
        }
        crate::skills::TrustedKeys::from_base64(&self.skills.trusted_keys)
            .context("[skills] trusted_keys")?;
        let llm = &self.llm;
        if llm.connect_timeout_seconds == 0
            || llm.stream_idle_timeout_seconds == 0
            || llm.total_timeout_seconds <= llm.stream_idle_timeout_seconds
            || llm.max_body_bytes < 1024
        {
            bail!(
                "[llm] timeouts must be positive, total_timeout_seconds must exceed \
                 stream_idle_timeout_seconds, and max_body_bytes must be at least 1 KiB"
            );
        }
        Ok(())
    }
}

/// Read a required secret from the environment variable `name`.
pub fn secret_from_env(name: &str) -> anyhow::Result<String> {
    match std::env::var(name) {
        Ok(v) if !v.trim().is_empty() => Ok(v),
        _ => bail!("environment variable {name} is required but not set"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_parses_and_validates() {
        let cfg = Config::from_toml(include_str!("../../../config/hub.example.toml")).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.sms.provider, SmsProvider::Aliyun);
        assert_eq!(cfg.auth.send_cooldown_seconds, 60);
        assert_eq!(cfg.auth.registration_mode, RegistrationMode::InviteOnly);
    }

    #[test]
    fn defaults_validate_and_unknown_keys_fail() {
        let def = Config::default();
        def.validate().unwrap();
        assert_eq!(def.auth.registration_mode, RegistrationMode::InviteOnly);
        assert_eq!(def.speech.global_daily_minutes, 600);
        assert_eq!(def.speech.global_monthly_minutes, 12_000);
        assert_eq!(def.speech.per_user_max_active_jobs, 2);
        assert!(Config::from_toml("listen = \"127.0.0.1:1\"\nbogus = 1").is_err());
        assert!(Config::from_toml("[sms]\naccess_key_secret = \"x\"").is_err());
    }
}
