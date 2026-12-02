//! Aliyun Phone Number Verification Service (号码认证服务, product `Dypnsapi`,
//! API version `2017-05-25`): SMS verification for individual developers.
//! Aliyun generates, sends and checks the code (`SendSmsVerifyCode` /
//! `CheckSmsVerifyCode`), so Hub never stores SMS codes.
//!
//! Verified against the official SDK `alibabacloud_dypnsapi20170525` 2.0.0
//! (action names, version, RPC style, POST with parameters in the query string,
//! parameter names, response fields `Code` / `Success` / `Model.VerifyResult`) and
//! `alibabacloud_tea_openapi` 0.4.8 (ACS3-HMAC-SHA256 signing, default endpoint
//! `dypnsapi.aliyuncs.com` for the "central" endpoint rule).
//!
//! Code-check semantics follow the Aliyun API reference (2026-12): a wrong code is
//! a *successful* request — `Code=OK` with `Model.VerifyResult=UNKNOWN`; only
//! `VerifyResult=PASS` proves the code. A non-`OK` `Code` means the request itself
//! failed (`isv.OUT_OF_SERVICE` arrears, `isp.QPS_LIMIT`, `isv.BUSINESS_LIMIT_CONTROL`,
//! `biz.FREQUENCY`, missing sign/template, RAM denial, ...). Those are outages, not
//! user mistakes, so they must never count toward a user's failure lockout. The one
//! exception is `isv.ValidateFail`, which the return-code reference documents as
//! "wrong / expired / superseded code".
//! https://help.aliyun.com/zh/pnvs/developer-reference/api-dypnsapi-2017-05-25-checksmsverifycode
//! https://help.aliyun.com/zh/pnvs/developer-reference/api-return-code
//!
//! Still configuration, not code: the preset `SignName` / `TemplateCode` values and
//! the variables their templates expect.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use serde::Deserialize;

use super::acs3;
use super::{SmsCheck, SmsError, SmsVerifier};
use crate::identity::Identifier;

pub const API_VERSION: &str = "2017-05-25";
pub const DEFAULT_ENDPOINT: &str = "https://dypnsapi.aliyuncs.com";
/// The only non-`OK` code that means the user's code was wrong (see module docs).
const WRONG_CODE_ERROR: &str = "isv.ValidateFail";

#[derive(Clone)]
pub struct AliyunPnvsConfig {
    /// Base URL; overridable so tests can point at a loopback server.
    pub endpoint: String,
    pub access_key_id: String,
    pub access_key_secret: String,
    pub sign_name: String,
    pub template_code: String,
    /// JSON with `##code##` where Aliyun substitutes the generated code,
    /// e.g. `{"code":"##code##","min":"5"}`.
    pub template_param: String,
    /// Optional verification scheme name (方案名称); `None` uses the default.
    pub scheme_name: Option<String>,
    pub code_length: u8,
    pub valid_time_seconds: u64,
    /// Aliyun-side resend interval. Hub enforces its own cooldown as well.
    pub interval_seconds: u64,
}

impl std::fmt::Debug for AliyunPnvsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AliyunPnvsConfig")
            .field("endpoint", &self.endpoint)
            .field("access_key_id", &"<redacted>")
            .field("access_key_secret", &"<redacted>")
            .field("sign_name", &self.sign_name)
            .field("template_code", &self.template_code)
            .finish_non_exhaustive()
    }
}

pub struct AliyunPnvs {
    cfg: AliyunPnvsConfig,
    host: String,
    http: reqwest::Client,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ApiResponse {
    code: Option<String>,
    success: Option<bool>,
    request_id: Option<String>,
    model: Option<ApiModel>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ApiModel {
    verify_result: Option<String>,
}

impl AliyunPnvs {
    pub fn new(cfg: AliyunPnvsConfig) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5))
            .build()?;
        Self::with_client(cfg, http)
    }

    /// Use a caller-supplied HTTP client (tests use one that bypasses proxies).
    pub fn with_client(cfg: AliyunPnvsConfig, http: reqwest::Client) -> anyhow::Result<Self> {
        let url = url::Url::parse(&cfg.endpoint)?;
        let host = match (url.host_str(), url.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_string(),
            _ => anyhow::bail!("Aliyun endpoint has no host"),
        };
        Ok(Self { cfg, host, http })
    }

    async fn call(
        &self,
        action: &str,
        query: BTreeMap<String, String>,
    ) -> Result<ApiResponse, SmsError> {
        let payload_hash = acs3::hex_sha256(b"");
        let mut headers = BTreeMap::new();
        headers.insert("host".to_string(), self.host.clone());
        headers.insert("x-acs-action".to_string(), action.to_string());
        headers.insert("x-acs-version".to_string(), API_VERSION.to_string());
        headers.insert(
            "x-acs-date".to_string(),
            Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        );
        headers.insert(
            "x-acs-signature-nonce".to_string(),
            hex::encode(crate::crypto::random_bytes(16)),
        );
        headers.insert("x-acs-content-sha256".to_string(), payload_hash.clone());
        let authorization = acs3::authorization(
            "POST",
            "/",
            &query,
            &headers,
            &payload_hash,
            &self.cfg.access_key_id,
            &self.cfg.access_key_secret,
        );
        let url = format!(
            "{}/?{}",
            self.cfg.endpoint.trim_end_matches('/'),
            acs3::canonical_query(&query)
        );
        let mut req = self
            .http
            .post(url)
            .header("authorization", authorization)
            .header("accept", "application/json");
        for (k, v) in &headers {
            if k != "host" {
                req = req.header(k.as_str(), v.as_str());
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| SmsError::Transport(e.without_url().to_string()))?;
        let status = resp.status();
        let body: ApiResponse = resp
            .json()
            .await
            .map_err(|e| SmsError::Transport(format!("HTTP {status}: {}", e.without_url())))?;
        let code = body.code.clone().unwrap_or_default();
        if code != "OK" || body.success == Some(false) {
            tracing::warn!(
                action,
                http_status = %status,
                provider_code = %code,
                request_id = body.request_id.as_deref().unwrap_or(""),
                "aliyun pnvs rejected request"
            );
            return Err(SmsError::Rejected {
                code,
                http_status: status.as_u16(),
            });
        }
        Ok(body)
    }

    fn base_query(&self, phone: &Identifier) -> Result<BTreeMap<String, String>, SmsError> {
        let national = phone
            .national_phone()
            .ok_or_else(|| SmsError::Transport("not a +86 phone".into()))?;
        let mut q = BTreeMap::new();
        q.insert("PhoneNumber".into(), national.to_string());
        q.insert("CountryCode".into(), "86".into());
        if let Some(s) = &self.cfg.scheme_name {
            q.insert("SchemeName".into(), s.clone());
        }
        Ok(q)
    }
}

#[async_trait]
impl SmsVerifier for AliyunPnvs {
    async fn send_code(&self, phone: &Identifier) -> Result<(), SmsError> {
        let mut q = self.base_query(phone)?;
        q.insert("SignName".into(), self.cfg.sign_name.clone());
        q.insert("TemplateCode".into(), self.cfg.template_code.clone());
        q.insert("TemplateParam".into(), self.cfg.template_param.clone());
        q.insert("CodeLength".into(), self.cfg.code_length.to_string());
        q.insert("CodeType".into(), "1".into()); // digits only
        q.insert("ValidTime".into(), self.cfg.valid_time_seconds.to_string());
        q.insert("Interval".into(), self.cfg.interval_seconds.to_string());
        q.insert("DuplicatePolicy".into(), "1".into()); // new code replaces old
        q.insert("ReturnVerifyCode".into(), "false".into());
        self.call("SendSmsVerifyCode", q).await.map(|_| ())
    }

    async fn check_code(&self, phone: &Identifier, code: &str) -> Result<SmsCheck, SmsError> {
        let mut q = self.base_query(phone)?;
        q.insert("VerifyCode".into(), code.to_string());
        let body = match self.call("CheckSmsVerifyCode", q).await {
            Ok(b) => b,
            // Documented wrong-code business error; every other rejection is an
            // upstream failure (arrears, throttling, configuration) and propagates.
            Err(SmsError::Rejected { code, .. }) if code == WRONG_CODE_ERROR => {
                return Ok(SmsCheck::Fail)
            }
            Err(e) => return Err(e),
        };
        let pass = body
            .model
            .and_then(|m| m.verify_result)
            .is_some_and(|r| r == "PASS");
        Ok(if pass { SmsCheck::Pass } else { SmsCheck::Fail })
    }

    fn code_ttl_seconds(&self) -> u64 {
        self.cfg.valid_time_seconds
    }
}
