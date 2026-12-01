//! Outbound email for login codes.

use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use lettre::message::{header::ContentType, Mailbox};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MailError {
    #[error("mail delivery failed: {0}")]
    Delivery(String),
    #[error("mail is not configured on this server")]
    Disabled,
}

#[async_trait]
pub trait MailSender: Send + Sync {
    /// Deliver `code` to `to` (a normalized address). Implementations must not log
    /// the code or the full address.
    async fn send_login_code(
        &self,
        to: &str,
        code: &str,
        ttl_minutes: u64,
    ) -> Result<(), MailError>;
}

pub struct DisabledMail;

#[async_trait]
impl MailSender for DisabledMail {
    async fn send_login_code(&self, _: &str, _: &str, _: u64) -> Result<(), MailError> {
        Err(MailError::Disabled)
    }
}

/// Test double that records what would have been sent.
#[derive(Default)]
pub struct FakeMail {
    sent: Mutex<Vec<(String, String)>>,
    fail: Mutex<bool>,
}

impl FakeMail {
    pub fn new() -> Self {
        Self::default()
    }

    /// Most recent code sent to `to`.
    pub fn last_code(&self, to: &str) -> Option<String> {
        self.sent
            .lock()
            .expect("poisoned")
            .iter()
            .rev()
            .find(|(t, _)| t == to)
            .map(|(_, c)| c.clone())
    }

    pub fn sent_count(&self) -> usize {
        self.sent.lock().expect("poisoned").len()
    }

    pub fn set_fail(&self, fail: bool) {
        *self.fail.lock().expect("poisoned") = fail;
    }
}

#[async_trait]
impl MailSender for FakeMail {
    async fn send_login_code(&self, to: &str, code: &str, _: u64) -> Result<(), MailError> {
        if *self.fail.lock().expect("poisoned") {
            return Err(MailError::Delivery("fake failure".into()));
        }
        self.sent
            .lock()
            .expect("poisoned")
            .push((to.to_string(), code.to_string()));
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SmtpTls {
    /// TLS from the first byte (usually port 465).
    Implicit,
    /// Plain connection upgraded with STARTTLS, which is required (usually port 587).
    Starttls,
}

pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub tls: SmtpTls,
    pub username: String,
    pub password: String,
    pub from: String,
    pub subject: String,
}

pub struct SmtpMailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
    subject: String,
}

impl SmtpMailer {
    pub fn new(cfg: SmtpConfig) -> anyhow::Result<Self> {
        let builder = match cfg.tls {
            SmtpTls::Implicit => AsyncSmtpTransport::<Tokio1Executor>::relay(&cfg.host)?,
            SmtpTls::Starttls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.host)?,
        };
        let transport = builder
            .port(cfg.port)
            .credentials(Credentials::new(cfg.username, cfg.password))
            .timeout(Some(Duration::from_secs(15)))
            .build();
        Ok(Self {
            transport,
            from: cfg.from.parse()?,
            subject: cfg.subject,
        })
    }
}

pub fn login_code_body(code: &str, ttl_minutes: u64) -> String {
    format!(
        "你的 AgenTeam 登录验证码是：{code}\n\n\
         验证码 {ttl_minutes} 分钟内有效，只能使用一次。如果不是你本人操作，请忽略这封邮件。\n\n\
         Your AgenTeam sign-in code is {code}. It expires in {ttl_minutes} minutes and can be used once.\n"
    )
}

#[async_trait]
impl MailSender for SmtpMailer {
    async fn send_login_code(
        &self,
        to: &str,
        code: &str,
        ttl_minutes: u64,
    ) -> Result<(), MailError> {
        let to: Mailbox = to
            .parse()
            .map_err(|_| MailError::Delivery("invalid recipient".into()))?;
        let msg = Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(self.subject.clone())
            .header(ContentType::TEXT_PLAIN)
            .body(login_code_body(code, ttl_minutes))
            .map_err(|e| MailError::Delivery(e.to_string()))?;
        self.transport
            .send(msg)
            .await
            .map(|_| ())
            // lettre errors carry SMTP status text, never the message body.
            .map_err(|e| MailError::Delivery(e.to_string()))
    }
}
