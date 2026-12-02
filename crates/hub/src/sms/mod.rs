//! SMS verification. The provider generates, delivers and checks the code; Hub never
//! sees or stores an SMS code except transiently while forwarding a check request.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;

use crate::identity::Identifier;

pub mod acs3;
pub mod aliyun;

pub use aliyun::{AliyunPnvs, AliyunPnvsConfig};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmsCheck {
    Pass,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SmsError {
    /// The provider answered but refused (business error code, e.g. throttling,
    /// insufficient balance). `code` is the provider's code, safe to log.
    #[error("provider rejected request: HTTP {http_status} {code}")]
    Rejected { code: String, http_status: u16 },
    #[error("provider transport error: {0}")]
    Transport(String),
    #[error("SMS is not configured on this server")]
    Disabled,
}

#[async_trait]
pub trait SmsVerifier: Send + Sync {
    /// Ask the provider to generate and send a code to a validated +86 phone.
    async fn send_code(&self, phone: &Identifier) -> Result<(), SmsError>;
    /// Ask the provider whether `code` is the current code for `phone`.
    async fn check_code(&self, phone: &Identifier, code: &str) -> Result<SmsCheck, SmsError>;
    /// How long a delivered code stays valid (reported to clients).
    fn code_ttl_seconds(&self) -> u64;
}

/// Used when no SMS provider is configured: every call fails as upstream-unavailable.
pub struct DisabledSms;

#[async_trait]
impl SmsVerifier for DisabledSms {
    async fn send_code(&self, _: &Identifier) -> Result<(), SmsError> {
        Err(SmsError::Disabled)
    }
    async fn check_code(&self, _: &Identifier, _: &str) -> Result<SmsCheck, SmsError> {
        Err(SmsError::Disabled)
    }
    fn code_ttl_seconds(&self) -> u64 {
        300
    }
}

/// Test double that behaves like the provider: it "generates" a code per phone
/// (deterministic per phone unless overridden) and checks against it.
#[derive(Default)]
pub struct FakeSms {
    state: Mutex<FakeSmsState>,
}

#[derive(Default)]
struct FakeSmsState {
    codes: HashMap<String, String>,
    sent: Vec<String>,
    fail_sends: bool,
    fail_checks: bool,
}

impl FakeSms {
    pub fn new() -> Self {
        Self::default()
    }

    /// Code the fake will "deliver" to the phone on the next send.
    pub fn code_for(&self, phone: &Identifier) -> Option<String> {
        self.state
            .lock()
            .expect("poisoned")
            .codes
            .get(phone.value())
            .cloned()
    }

    /// Normalized phones a code was sent to, in order.
    pub fn sent(&self) -> Vec<String> {
        self.state.lock().expect("poisoned").sent.clone()
    }

    pub fn set_fail_sends(&self, fail: bool) {
        self.state.lock().expect("poisoned").fail_sends = fail;
    }

    /// Make checks fail like a provider outage (e.g. arrears), not a wrong code.
    pub fn set_fail_checks(&self, fail: bool) {
        self.state.lock().expect("poisoned").fail_checks = fail;
    }
}

#[async_trait]
impl SmsVerifier for FakeSms {
    async fn send_code(&self, phone: &Identifier) -> Result<(), SmsError> {
        let mut s = self.state.lock().expect("poisoned");
        if s.fail_sends {
            return Err(SmsError::Rejected {
                code: "isv.FAKE_FAILURE".into(),
                http_status: 400,
            });
        }
        let code = crate::crypto::numeric_code(6);
        s.codes.insert(phone.value().to_string(), code);
        s.sent.push(phone.value().to_string());
        Ok(())
    }

    async fn check_code(&self, phone: &Identifier, code: &str) -> Result<SmsCheck, SmsError> {
        let mut s = self.state.lock().expect("poisoned");
        if s.fail_checks {
            return Err(SmsError::Rejected {
                code: "isv.OUT_OF_SERVICE".into(),
                http_status: 200,
            });
        }
        match s.codes.get(phone.value()) {
            Some(c) if crate::crypto::ct_eq(c.as_bytes(), code.as_bytes()) => {
                // Provider codes are single-use.
                s.codes.remove(phone.value());
                Ok(SmsCheck::Pass)
            }
            _ => Ok(SmsCheck::Fail),
        }
    }

    fn code_ttl_seconds(&self) -> u64 {
        300
    }
}
