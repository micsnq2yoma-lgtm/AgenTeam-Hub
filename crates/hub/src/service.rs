//! Auth business logic, independent of HTTP.
//!
//! Security model:
//! * Open registration is gated by `AuthPolicy::registration_mode` (defaulting to
//!   `invite_only` for safe dark launch; overridable via `HUB_REGISTRATION_MODE`).
//! * `/v1/auth/challenge` issues short-lived one-time SHA-256 PoW challenges with
//!   dynamic difficulty and Ed25519 Device PoP binding.
//! * `/v1/auth/{sms,email}/send` enforces persistent 7-dimension rate limits in
//!   the Store (`auth_rate_buckets`), automatic IP bans (`auth_ip_bans`),
//!   disposable email domain blocking, dual-watermark global SMS protection
//!   (preserving known devices during attack surges without pool splitting), and
//!   safe legacy client transition (`426 upgrade_required` for unchallenged
//!   strangers in open modes).
//! * `/v1/me/delete-code` and `DELETE /v1/me` implement self-service account
//!   deletion with verification, sole-team-owner guard, and anonymous monthly
//!   speech quota tombstones.

use std::net::IpAddr;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use uuid::Uuid;

use crate::api::{
    ChallengeProof, ChallengeRequest, ChallengeResponse, CodeSent, DeviceInput, DeviceView,
    IdentityView, Me, SessionGrant, SpeechQuotaView, TokenPair, UserView,
};
use crate::challenge::{
    self, AuthChallenge, ChallengeKind, ChallengePurpose, CHALLENGE_TTL_SECONDS,
};
use crate::clock::Clock;
use crate::crypto::{self, ACCESS_TOKEN_PREFIX, REFRESH_TOKEN_PREFIX};
use crate::error::{ApiError, ErrorCode};
use crate::identity::{Identifier, IdentityKind};
use crate::mail::MailSender;
use crate::sms::{SmsCheck, SmsVerifier};
use crate::store::{
    DeleteAccountOutcome, Device, EmailCode, LegacyUnchallengedSendPolicy, LoginOutcome, NewAvatar,
    NewTokens, Platform, RegistrationMode, RotateOutcome, Store, User,
};

/// Largest avatar Hub stores (bytes). Mirrors `PUT /v1/me/avatar` in the protocol.
pub const MAX_AVATAR_BYTES: usize = 256 * 1024;
const MAX_DISPLAY_NAME_CHARS: usize = 32;
const DELETE_EMAIL_CODE_PREFIX: &str = "delete:";

/// Validated device registration input.
type DeviceSpec = (String, Platform, Option<Uuid>, Option<[u8; 32]>);

/// Tunables. Defaults preserve dark-launch safety (`invite_only`) and
/// backwards-compatible thresholds while enabling the full anti-abuse stack.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthPolicy {
    pub registration_mode: RegistrationMode,
    pub legacy_unchallenged_send_policy: LegacyUnchallengedSendPolicy,
    pub access_ttl_seconds: i64,
    pub refresh_ttl_seconds: i64,
    pub email_code_ttl_seconds: i64,
    pub email_code_max_attempts: i32,
    /// Minimum gap between two sends to the same identifier.
    pub send_cooldown_seconds: i64,
    /// Sends per email identifier per rolling 24 h.
    pub send_daily_cap: u32,
    /// Sends per normal phone number per rolling 24 h.
    pub sms_send_daily_cap: u32,
    /// Sends per virtual-carrier phone (165/170/171) per rolling 24 h.
    pub sms_virtual_carrier_daily_cap: u32,
    /// Sends (SMS + email) per client IP per hour.
    pub ip_send_hourly_cap: u32,
    /// SMS sends per client IP per hour / per day.
    pub ip_sms_hourly_cap: u32,
    pub ip_sms_daily_cap: u32,
    /// Email sends per client IP per hour / per day.
    pub ip_email_hourly_cap: u32,
    pub ip_email_daily_cap: u32,
    /// Sends per /24 (IPv4) or /48 (IPv6) subnet per hour.
    pub subnet_sms_hourly_cap: u32,
    pub subnet_email_hourly_cap: u32,
    /// Max distinct target identifiers one device_pubkey may send to per 24 h.
    pub device_daily_target_cap: u32,
    /// Verify calls per client IP per hour.
    pub ip_verify_hourly_cap: u32,
    /// Failed verifies per identifier inside `verify_fail_window_seconds` before the
    /// identifier is locked for the remainder of the window.
    pub verify_fail_limit: u32,
    pub verify_fail_window_seconds: i64,
    /// Alert watermark for global SMS sends per 24 h (elevates PoW & throttles
    /// unverified strangers while keeping known devices on the fast lane).
    pub sms_global_soft_cap: u32,
    /// Hard circuit breaker for real SMS sends per 24 h across the whole server.
    pub sms_global_daily_cap: u32,
    /// Hourly cap for unverified strangers once global SMS reaches `sms_global_soft_cap`.
    pub sms_alert_stranger_hourly_cap: u32,
    /// Global email send caps (hourly / daily).
    pub email_global_hourly_cap: u32,
    pub email_global_daily_cap: u32,
    /// When true (default), in `invite_only` mode no SMS is sent to numbers that
    /// are neither registered nor invited; the API response is identical.
    pub sms_require_eligible_before_send: bool,
    /// Same rule for email in `invite_only` mode.
    pub email_require_eligible_before_send: bool,
    /// Challenge TTL and dynamic PoW difficulty bounds.
    pub challenge_ttl_seconds: i64,
    pub pow_base_difficulty: u8,
    pub pow_elevated_difficulty: u8,
    pub pow_max_difficulty: u8,
    /// Hourly subnet activity count that triggers elevated PoW difficulty.
    pub subnet_elevate_threshold_hourly: u32,
    /// Invalid challenge attempts from one IP within `invalid_challenge_ban_window_seconds`
    /// that trigger an automatic IP ban.
    pub invalid_challenge_ban_threshold: u32,
    pub invalid_challenge_ban_window_seconds: i64,
    /// Distinct locked verify targets from one IP within `verify_lock_targets_ban_window_seconds`
    /// that trigger an automatic IP ban.
    pub verify_lock_targets_ban_threshold: u32,
    pub verify_lock_targets_ban_window_seconds: i64,
    /// Automatic IP ban duration.
    pub ip_ban_duration_seconds: i64,
    /// Do not write `last_seen_at` more often than this.
    pub touch_interval_seconds: i64,
    /// Do not refresh `devices.app_version_updated_at` for an unchanged version
    /// more often than this (default: 6 hours).
    pub app_version_refresh_interval_seconds: i64,
}

impl Default for AuthPolicy {
    fn default() -> Self {
        AuthPolicy {
            registration_mode: RegistrationMode::InviteOnly,
            legacy_unchallenged_send_policy: LegacyUnchallengedSendPolicy::ExistingOrInvited,
            access_ttl_seconds: 15 * 60,
            refresh_ttl_seconds: 30 * 24 * 3600,
            email_code_ttl_seconds: 10 * 60,
            email_code_max_attempts: 5,
            send_cooldown_seconds: 60,
            send_daily_cap: 10,
            sms_send_daily_cap: 5,
            sms_virtual_carrier_daily_cap: 3,
            ip_send_hourly_cap: 30,
            ip_sms_hourly_cap: 5,
            ip_sms_daily_cap: 10,
            ip_email_hourly_cap: 10,
            ip_email_daily_cap: 20,
            subnet_sms_hourly_cap: 15,
            subnet_email_hourly_cap: 30,
            device_daily_target_cap: 3,
            ip_verify_hourly_cap: 60,
            verify_fail_limit: 5,
            verify_fail_window_seconds: 15 * 60,
            sms_global_soft_cap: 300,
            sms_global_daily_cap: 1000,
            sms_alert_stranger_hourly_cap: 30,
            email_global_hourly_cap: 300,
            email_global_daily_cap: 2000,
            sms_require_eligible_before_send: true,
            email_require_eligible_before_send: true,
            challenge_ttl_seconds: CHALLENGE_TTL_SECONDS,
            pow_base_difficulty: 18,
            pow_elevated_difficulty: 22,
            pow_max_difficulty: 24,
            subnet_elevate_threshold_hourly: 8,
            invalid_challenge_ban_threshold: 10,
            invalid_challenge_ban_window_seconds: 10 * 60,
            verify_lock_targets_ban_threshold: 3,
            verify_lock_targets_ban_window_seconds: 10 * 60,
            ip_ban_duration_seconds: 24 * 3600,
            touch_interval_seconds: 60,
            app_version_refresh_interval_seconds: 6 * 3600,
        }
    }
}

/// The authenticated caller of a bearer-protected endpoint.
#[derive(Debug, Clone)]
pub struct AuthContext {
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub session_id: Uuid,
}

pub struct AuthService {
    store: Arc<dyn Store>,
    sms: Arc<dyn SmsVerifier>,
    mail: Arc<dyn MailSender>,
    clock: Arc<dyn Clock>,
    policy: AuthPolicy,
    pepper: Vec<u8>,
}

fn secs(n: i64) -> Duration {
    Duration::seconds(n)
}

impl AuthService {
    pub fn new(
        store: Arc<dyn Store>,
        sms: Arc<dyn SmsVerifier>,
        mail: Arc<dyn MailSender>,
        clock: Arc<dyn Clock>,
        policy: AuthPolicy,
        pepper: Vec<u8>,
    ) -> Self {
        AuthService {
            store,
            sms,
            mail,
            clock,
            policy,
            pepper,
        }
    }

    pub fn store(&self) -> &Arc<dyn Store> {
        &self.store
    }

    pub(crate) fn now(&self) -> DateTime<Utc> {
        self.clock.now()
    }

    pub fn policy(&self) -> &AuthPolicy {
        &self.policy
    }

    // -------------------------------------------------------------- challenge

    pub async fn issue_challenge(
        &self,
        req: &ChallengeRequest,
        ip: IpAddr,
    ) -> Result<ChallengeResponse, ApiError> {
        let now = self.clock.now();
        self.ensure_ip_not_banned(ip, now).await?;

        let target_sha = req.target_sha256.trim().to_ascii_lowercase();
        if !challenge::valid_sha256_hex(&target_sha) {
            return Err(ApiError::new(ErrorCode::InvalidRequest));
        }

        let device_pubkey = match req.device_pubkey.as_deref() {
            None => None,
            Some(raw) => {
                let pk = challenge::decode_device_pubkey(raw)
                    .ok_or_else(|| ApiError::new(ErrorCode::InvalidRequest))?;
                Some(pk.to_vec())
            }
        };

        let subnet = challenge::subnet_prefix(ip);
        let subnet_ch_key = format!("challenge:subnet:h:{subnet}");
        let subnet_send_key = format!("send:subnet:{}:h:{subnet}", req.kind.as_str());
        let ch_count = self
            .store
            .rate_bucket_record(&subnet_ch_key, secs(3600), now)
            .await?;
        let send_count = self
            .store
            .rate_bucket_current(&subnet_send_key, now)
            .await?;
        let global_sms = self
            .store
            .rate_bucket_current("send:sms:global:d", now)
            .await?;

        let known_device = match device_pubkey.as_deref() {
            Some(pk) => self.store.has_active_device_pubkey(pk).await?,
            None => false,
        };

        let p = &self.policy;
        let soft_cap = p.sms_global_soft_cap.min(p.sms_global_daily_cap);
        let in_alert = req.kind == ChallengeKind::Sms && global_sms >= soft_cap;
        let subnet_activity = ch_count.max(send_count);

        let difficulty = if known_device && subnet_activity <= p.subnet_elevate_threshold_hourly * 2
        {
            p.pow_base_difficulty
        } else if subnet_activity > p.subnet_elevate_threshold_hourly * 2 {
            p.pow_max_difficulty
        } else if subnet_activity > p.subnet_elevate_threshold_hourly || in_alert {
            p.pow_elevated_difficulty
        } else {
            p.pow_base_difficulty
        };

        let target_hmac =
            challenge::challenge_target_hmac_from_sha256(&self.pepper, req.kind, &target_sha);
        let id = Uuid::new_v4();
        let ttl = p.challenge_ttl_seconds;
        self.store
            .put_auth_challenge(AuthChallenge {
                id,
                purpose: req.purpose,
                kind: req.kind,
                target_hmac,
                subnet_prefix: subnet,
                device_pubkey,
                difficulty,
                expires_at: now + secs(ttl),
                consumed_at: None,
            })
            .await?;

        Ok(ChallengeResponse {
            challenge_id: id,
            nonce: id.simple().to_string(),
            difficulty,
            expires_in: ttl as u64,
        })
    }

    async fn ensure_ip_not_banned(&self, ip: IpAddr, now: DateTime<Utc>) -> Result<(), ApiError> {
        if let Some(retry) = self.store.ip_ban_remaining(ip, now).await? {
            tracing::warn!(ip = %ip, retry_after = retry, "request rejected: ip banned");
            return Err(ApiError::retry_after(ErrorCode::RateLimited, retry));
        }
        Ok(())
    }

    async fn record_invalid_challenge(
        &self,
        ip: IpAddr,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let p = &self.policy;
        let key = format!("challenge:invalid:ip:{ip}");
        let hits = self
            .store
            .rate_bucket_record(&key, secs(p.invalid_challenge_ban_window_seconds), now)
            .await?;
        if hits >= p.invalid_challenge_ban_threshold {
            let until = now + secs(p.ip_ban_duration_seconds);
            self.store
                .ban_ip(ip, "repeated_invalid_challenges", until, now)
                .await?;
            tracing::warn!(ip = %ip, hits, "ip auto-banned for repeated invalid challenges");
        }
        Ok(())
    }

    /// Validate and atomically consume a challenge proof (if present), or apply
    /// legacy unchallenged send policy. Returns `(known_device, device_pubkey)`.
    async fn validate_send_challenge(
        &self,
        kind: ChallengeKind,
        id: &Identifier,
        proof: Option<&ChallengeProof>,
        ip: IpAddr,
        now: DateTime<Utc>,
    ) -> Result<(bool, Option<[u8; 32]>), ApiError> {
        let Some(proof) = proof else {
            return match self.policy.legacy_unchallenged_send_policy {
                LegacyUnchallengedSendPolicy::Deny => {
                    Err(ApiError::new(ErrorCode::ChallengeRequired))
                }
                LegacyUnchallengedSendPolicy::ExistingOrInvited => {
                    let eligible = self.store.is_login_eligible(id).await?;
                    if !eligible && self.policy.registration_mode.allows_open_for(id.kind()) {
                        return Err(ApiError::new(ErrorCode::UpgradeRequired));
                    }
                    Ok((false, None))
                }
            };
        };

        let Some(pubkey) = challenge::decode_device_pubkey(&proof.device_pubkey) else {
            self.record_invalid_challenge(ip, now).await?;
            return Err(ApiError::new(ErrorCode::InvalidChallenge));
        };

        let Some(ch) = self
            .store
            .consume_auth_challenge(proof.challenge_id, now)
            .await?
        else {
            self.record_invalid_challenge(ip, now).await?;
            return Err(ApiError::new(ErrorCode::InvalidChallenge));
        };

        let expected_target = challenge::challenge_target_hmac(&self.pepper, kind, id);
        let subnet = challenge::subnet_prefix(ip);
        let pubkey_matches = ch
            .device_pubkey
            .as_deref()
            .is_none_or(|bound| crypto::ct_eq(bound, &pubkey));

        let valid = ch.purpose == ChallengePurpose::SendCode
            && ch.kind == kind
            && ch.subnet_prefix == subnet
            && crypto::ct_eq(&ch.target_hmac, &expected_target)
            && pubkey_matches
            && challenge::verify_pow(ch.id, proof.counter, ch.difficulty)
            && challenge::verify_device_pop(
                &pubkey,
                ChallengePurpose::SendCode,
                ch.id,
                kind,
                id.value(),
                proof.counter,
                &proof.device_sig,
            );

        if !valid {
            self.record_invalid_challenge(ip, now).await?;
            return Err(ApiError::new(ErrorCode::InvalidChallenge));
        }

        let known_device = self.store.has_active_device_pubkey(&pubkey).await?;
        Ok((known_device, Some(pubkey)))
    }

    // ------------------------------------------------------------------ send

    /// Shared 7-dimension persistent send-side limits. Applied identically to
    /// known and unknown identifiers.
    async fn check_and_record_send_limits(
        &self,
        kind: ChallengeKind,
        id: &Identifier,
        ip: IpAddr,
        device_pubkey: Option<&[u8; 32]>,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let p = &self.policy;
        let tag = challenge::target_bucket_tag(&self.pepper, id);
        let subnet = challenge::subnet_prefix(ip);

        let ip_total_key = format!("send:ip:h:{ip}");
        let ip_kind_h_key = format!("send:ip:{}:h:{ip}", kind.as_str());
        let ip_kind_d_key = format!("send:ip:{}:d:{ip}", kind.as_str());
        let subnet_key = format!("send:subnet:{}:h:{subnet}", kind.as_str());
        let cd_key = format!("send:cd:{}:{tag}", kind.as_str());
        let day_key = format!("send:day:{}:{tag}", kind.as_str());

        let (target_daily_cap, ip_kind_h_cap, ip_kind_d_cap, subnet_h_cap) = match kind {
            ChallengeKind::Sms => {
                let target_cap = if challenge::is_virtual_carrier_phone(id.value()) {
                    p.sms_virtual_carrier_daily_cap
                } else {
                    p.sms_send_daily_cap
                };
                (
                    target_cap,
                    p.ip_sms_hourly_cap.min(p.ip_send_hourly_cap),
                    p.ip_sms_daily_cap,
                    p.subnet_sms_hourly_cap,
                )
            }
            ChallengeKind::Email => (
                p.send_daily_cap,
                p.ip_email_hourly_cap.min(p.ip_send_hourly_cap),
                p.ip_email_daily_cap,
                p.subnet_email_hourly_cap,
            ),
        };

        let limited = |r: Result<(), u64>, what: &str| {
            r.map_err(|retry| {
                tracing::info!(identifier = %id, ip = %ip, limit = what, "send rate limited");
                ApiError::retry_after(ErrorCode::RateLimited, retry)
            })
        };

        limited(
            self.store
                .rate_bucket_check(&ip_total_key, p.ip_send_hourly_cap, now)
                .await?,
            "ip_hourly",
        )?;
        limited(
            self.store
                .rate_bucket_check(&ip_kind_h_key, ip_kind_h_cap, now)
                .await?,
            "ip_kind_hourly",
        )?;
        limited(
            self.store
                .rate_bucket_check(&ip_kind_d_key, ip_kind_d_cap, now)
                .await?,
            "ip_kind_daily",
        )?;
        limited(
            self.store
                .rate_bucket_check(&subnet_key, subnet_h_cap, now)
                .await?,
            "subnet_hourly",
        )?;
        limited(
            self.store.rate_bucket_check(&cd_key, 1, now).await?,
            "cooldown",
        )?;
        limited(
            self.store
                .rate_bucket_check(&day_key, target_daily_cap, now)
                .await?,
            "identifier_daily",
        )?;

        let mut new_device_target: Option<(String, String)> = None;
        if let Some(pk) = device_pubkey {
            let pk_sha = challenge::pubkey_sha256_hex(pk);
            let seen_key = format!("send:dev_seen:{pk_sha}:{tag}");
            let targets_key = format!("send:dev_targets:{pk_sha}");
            if self.store.rate_bucket_current(&seen_key, now).await? == 0 {
                limited(
                    self.store
                        .rate_bucket_check(&targets_key, p.device_daily_target_cap, now)
                        .await?,
                    "device_daily_targets",
                )?;
                new_device_target = Some((seen_key, targets_key));
            }
        }

        // All checks passed — atomically record all buckets.
        self.store
            .rate_bucket_record(&ip_total_key, secs(3600), now)
            .await?;
        self.store
            .rate_bucket_record(&ip_kind_h_key, secs(3600), now)
            .await?;
        self.store
            .rate_bucket_record(&ip_kind_d_key, secs(86_400), now)
            .await?;
        self.store
            .rate_bucket_record(&subnet_key, secs(3600), now)
            .await?;
        self.store
            .rate_bucket_record(&cd_key, secs(p.send_cooldown_seconds), now)
            .await?;
        self.store
            .rate_bucket_record(&day_key, secs(86_400), now)
            .await?;
        if let Some((seen_key, targets_key)) = new_device_target {
            self.store
                .rate_bucket_record(&seen_key, secs(86_400), now)
                .await?;
            self.store
                .rate_bucket_record(&targets_key, secs(86_400), now)
                .await?;
        }
        Ok(())
    }

    pub async fn sms_send(&self, raw_phone: &str, ip: IpAddr) -> Result<CodeSent, ApiError> {
        self.sms_send_with_proof(raw_phone, None, ip).await
    }

    pub async fn sms_send_with_proof(
        &self,
        raw_phone: &str,
        proof: Option<&ChallengeProof>,
        ip: IpAddr,
    ) -> Result<CodeSent, ApiError> {
        let phone = Identifier::phone(raw_phone)?;
        let now = self.clock.now();
        self.ensure_ip_not_banned(ip, now).await?;

        let (known_device, device_pubkey) = self
            .validate_send_challenge(ChallengeKind::Sms, &phone, proof, ip, now)
            .await?;

        self.check_and_record_send_limits(
            ChallengeKind::Sms,
            &phone,
            ip,
            device_pubkey.as_ref(),
            now,
        )
        .await?;

        let sent = CodeSent {
            cooldown_seconds: self.policy.send_cooldown_seconds as u64,
            expires_in_seconds: self.sms.code_ttl_seconds(),
        };

        let open_allowed = self.policy.registration_mode.allows_open_for(phone.kind());
        let eligible = self.store.is_login_eligible(&phone).await?;
        if !open_allowed && self.policy.sms_require_eligible_before_send && !eligible {
            tracing::info!(identifier = %phone, "sms send skipped: not registered or invited");
            return Ok(sent);
        }

        // Global dual-watermark protection (no pool splitting):
        // * `< soft_cap`: normal operation.
        // * `soft_cap..daily_cap`: alert state — known devices and registered
        //   users stay on the guaranteed fast lane; unverified strangers are
        //   throttled by `sms_alert_stranger_hourly_cap`.
        // * `>= daily_cap`: hard circuit breaker across the server.
        let p = &self.policy;
        let global_key = "send:sms:global:d";
        let current_global = self.store.rate_bucket_current(global_key, now).await?;
        let soft_cap = p.sms_global_soft_cap.min(p.sms_global_daily_cap);
        if current_global >= soft_cap && current_global < p.sms_global_daily_cap {
            let is_existing_account = self.store.is_registered(&phone).await?;
            if !known_device && !is_existing_account {
                if let Err(retry) = self
                    .store
                    .rate_bucket_hit(
                        "send:sms:alert:strangers:h",
                        p.sms_alert_stranger_hourly_cap,
                        secs(3600),
                        now,
                    )
                    .await?
                {
                    tracing::warn!(
                        identifier = %phone,
                        "sms throttled in global alert state for unverified stranger"
                    );
                    return Err(ApiError::retry_after(ErrorCode::RateLimited, retry));
                }
            }
        }

        if let Err(retry) = self
            .store
            .rate_bucket_hit(global_key, p.sms_global_daily_cap, secs(86_400), now)
            .await?
        {
            tracing::warn!("global daily SMS budget exhausted");
            return Err(ApiError::retry_after(ErrorCode::RateLimited, retry));
        }

        if let Err(e) = self.sms.send_code(&phone).await {
            tracing::warn!(identifier = %phone, error = %e, "sms send failed");
            return Err(ApiError::new(ErrorCode::UpstreamUnavailable));
        }
        tracing::info!(identifier = %phone, "sms code sent");
        Ok(sent)
    }

    pub async fn email_send(&self, raw_email: &str, ip: IpAddr) -> Result<CodeSent, ApiError> {
        self.email_send_with_proof(raw_email, None, ip).await
    }

    pub async fn email_send_with_proof(
        &self,
        raw_email: &str,
        proof: Option<&ChallengeProof>,
        ip: IpAddr,
    ) -> Result<CodeSent, ApiError> {
        let email = Identifier::email(raw_email)?;
        let now = self.clock.now();
        self.ensure_ip_not_banned(ip, now).await?;

        if let Some(domain) = challenge::email_domain(email.value()) {
            if challenge::is_builtin_disposable_domain(domain)
                || self.store.is_email_domain_blocked(domain).await?
            {
                tracing::info!(identifier = %email, "email send rejected: blocked disposable domain");
                return Err(ApiError::new(ErrorCode::UnsupportedEmailDomain));
            }
        }

        let (_known_device, device_pubkey) = self
            .validate_send_challenge(ChallengeKind::Email, &email, proof, ip, now)
            .await?;

        self.check_and_record_send_limits(
            ChallengeKind::Email,
            &email,
            ip,
            device_pubkey.as_ref(),
            now,
        )
        .await?;

        let sent = CodeSent {
            cooldown_seconds: self.policy.send_cooldown_seconds as u64,
            expires_in_seconds: self.policy.email_code_ttl_seconds as u64,
        };

        let open_allowed = self.policy.registration_mode.allows_open_for(email.kind());
        if !open_allowed
            && self.policy.email_require_eligible_before_send
            && !self.store.is_login_eligible(&email).await?
        {
            tracing::info!(identifier = %email, "email send skipped: not registered or invited");
            return Ok(sent);
        }

        let p = &self.policy;
        if let Err(retry) = self
            .store
            .rate_bucket_hit(
                "send:email:global:h",
                p.email_global_hourly_cap,
                secs(3600),
                now,
            )
            .await?
        {
            tracing::warn!("global hourly email budget exhausted");
            return Err(ApiError::retry_after(ErrorCode::RateLimited, retry));
        }
        if let Err(retry) = self
            .store
            .rate_bucket_hit(
                "send:email:global:d",
                p.email_global_daily_cap,
                secs(86_400),
                now,
            )
            .await?
        {
            tracing::warn!("global daily email budget exhausted");
            return Err(ApiError::retry_after(ErrorCode::RateLimited, retry));
        }

        let code = crypto::numeric_code(6);
        let salt = crypto::random_salt();
        let code_hash = crypto::email_code_hash(&self.pepper, &salt, email.value(), &code);
        self.store
            .put_email_code(EmailCode {
                email: email.value().to_string(),
                salt,
                code_hash,
                expires_at: now + secs(self.policy.email_code_ttl_seconds),
                attempts: 0,
                created_at: now,
            })
            .await?;
        let ttl_min = (self.policy.email_code_ttl_seconds as u64).div_ceil(60);
        if let Err(e) = self
            .mail
            .send_login_code(email.value(), &code, ttl_min)
            .await
        {
            let msg = e.to_string().replace(email.value(), &email.masked());
            tracing::warn!(identifier = %email, error = %msg, "email send failed");
            self.store.delete_email_code(email.value()).await?;
            return Err(ApiError::new(ErrorCode::UpstreamUnavailable));
        }
        tracing::info!(identifier = %email, "email code sent");
        Ok(sent)
    }

    // ---------------------------------------------------------------- verify

    fn fail_key(&self, id: &Identifier) -> String {
        let tag = challenge::target_bucket_tag(&self.pepper, id);
        format!("verify:fail:{}:{tag}", id.kind().as_str())
    }

    /// Per-IP verify cap and per-identifier failure lockout, checked before any code
    /// comparison.
    async fn check_verify_limits(
        &self,
        id: &Identifier,
        ip: IpAddr,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        self.ensure_ip_not_banned(ip, now).await?;
        let p = &self.policy;
        if let Err(r) = self
            .store
            .rate_bucket_hit(
                &format!("verify:ip:{ip}"),
                p.ip_verify_hourly_cap,
                secs(3600),
                now,
            )
            .await?
        {
            tracing::info!(ip = %ip, "verify rate limited");
            return Err(ApiError::retry_after(ErrorCode::RateLimited, r));
        }
        if let Err(r) = self
            .store
            .rate_bucket_check(&self.fail_key(id), p.verify_fail_limit, now)
            .await?
        {
            tracing::info!(identifier = %id, "verify locked after repeated failures");
            return Err(ApiError::retry_after(ErrorCode::TooManyAttempts, r));
        }
        Ok(())
    }

    async fn record_failure(
        &self,
        id: &Identifier,
        ip: IpAddr,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let p = &self.policy;
        let fails = self
            .store
            .rate_bucket_record(&self.fail_key(id), secs(p.verify_fail_window_seconds), now)
            .await?;
        tracing::info!(identifier = %id, "verify failed: wrong code");
        if fails == p.verify_fail_limit {
            let tag = challenge::target_bucket_tag(&self.pepper, id);
            let seen_key = format!("verify:lock_seen:{ip}:{tag}");
            if self.store.rate_bucket_current(&seen_key, now).await? == 0 {
                self.store
                    .rate_bucket_record(
                        &seen_key,
                        secs(p.verify_lock_targets_ban_window_seconds),
                        now,
                    )
                    .await?;
                let locked_targets = self
                    .store
                    .rate_bucket_record(
                        &format!("verify:lock_targets:{ip}"),
                        secs(p.verify_lock_targets_ban_window_seconds),
                        now,
                    )
                    .await?;
                if locked_targets >= p.verify_lock_targets_ban_threshold {
                    let until = now + secs(p.ip_ban_duration_seconds);
                    self.store
                        .ban_ip(ip, "repeated_verify_lockouts", until, now)
                        .await?;
                    tracing::warn!(ip = %ip, locked_targets, "ip auto-banned for repeated verify lockouts");
                }
            }
        }
        Ok(())
    }

    fn validate_device(input: &DeviceInput) -> Result<DeviceSpec, ApiError> {
        let invalid = || ApiError::new(ErrorCode::InvalidDevice);
        let name = input.name.trim();
        let platform = Platform::parse(&input.platform);
        let name_ok =
            !name.is_empty() && name.chars().count() <= 64 && !name.chars().any(char::is_control);
        let client_id = match input.client_id.as_deref() {
            None => None,
            Some(raw) => Some(Uuid::parse_str(raw).map_err(|_| invalid())?),
        };
        let device_pubkey = match input.device_pubkey.as_deref() {
            None => None,
            Some(raw) => Some(challenge::decode_device_pubkey(raw).ok_or_else(invalid)?),
        };
        match (name_ok, platform) {
            (true, Some(p)) => Ok((name.to_string(), p, client_id, device_pubkey)),
            _ => Err(invalid()),
        }
    }

    pub async fn sms_verify(
        &self,
        raw_phone: &str,
        code: &str,
        device: &DeviceInput,
        ip: IpAddr,
    ) -> Result<SessionGrant, ApiError> {
        let phone = Identifier::phone(raw_phone)?;
        let dev = Self::validate_device(device)?;
        let now = self.clock.now();
        self.check_verify_limits(&phone, ip, now).await?;
        let well_formed = (4..=8).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_digit());
        let open_allowed = self.policy.registration_mode.allows_open_for(phone.kind());
        let eligible = open_allowed
            || !self.policy.sms_require_eligible_before_send
            || self.store.is_login_eligible(&phone).await?;
        let pass = if well_formed && eligible {
            match self.sms.check_code(&phone, code).await {
                Ok(r) => r == SmsCheck::Pass,
                Err(e) => {
                    tracing::warn!(identifier = %phone, error = %e, "sms check failed");
                    return Err(ApiError::new(ErrorCode::UpstreamUnavailable));
                }
            }
        } else {
            false
        };
        if !pass {
            self.record_failure(&phone, ip, now).await?;
            return Err(ApiError::new(ErrorCode::InvalidCode));
        }
        self.store.rate_bucket_clear(&self.fail_key(&phone)).await?;
        self.complete_login(&phone, dev, now).await
    }

    pub async fn email_verify(
        &self,
        raw_email: &str,
        code: &str,
        device: &DeviceInput,
        ip: IpAddr,
    ) -> Result<SessionGrant, ApiError> {
        let email = Identifier::email(raw_email)?;
        let dev = Self::validate_device(device)?;
        let now = self.clock.now();
        self.check_verify_limits(&email, ip, now).await?;
        let well_formed = code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit());
        let Some(rec) = self.store.bump_email_code_attempts(email.value()).await? else {
            self.record_failure(&email, ip, now).await?;
            return Err(ApiError::new(ErrorCode::InvalidCode));
        };
        if rec.expires_at <= now {
            self.store.delete_email_code(email.value()).await?;
            self.record_failure(&email, ip, now).await?;
            return Err(ApiError::new(ErrorCode::InvalidCode));
        }
        if rec.attempts > self.policy.email_code_max_attempts {
            self.store.delete_email_code(email.value()).await?;
            tracing::info!(identifier = %email, "email code burned: attempt limit");
            return Err(ApiError::new(ErrorCode::TooManyAttempts));
        }
        let candidate = crypto::email_code_hash(&self.pepper, &rec.salt, email.value(), code);
        let matches = well_formed && crypto::ct_eq(&candidate, &rec.code_hash);
        if !matches
            || !self
                .store
                .consume_email_code(email.value(), &rec.code_hash)
                .await?
        {
            self.record_failure(&email, ip, now).await?;
            return Err(ApiError::new(ErrorCode::InvalidCode));
        }
        self.store.rate_bucket_clear(&self.fail_key(&email)).await?;
        self.complete_login(&email, dev, now).await
    }

    async fn complete_login(
        &self,
        id: &Identifier,
        (name, platform, client_id, device_pubkey): DeviceSpec,
        now: DateTime<Utc>,
    ) -> Result<SessionGrant, ApiError> {
        let tombstone = challenge::tombstone_hmac(&self.pepper, id);
        let (user, new_account): (User, bool) = match self
            .store
            .login_identity_with_mode(id, self.policy.registration_mode, Some(&tombstone), now)
            .await?
        {
            LoginOutcome::Existing(u) => (u, false),
            LoginOutcome::Created(u) => {
                tracing::info!(identifier = %id, user_id = %u.id, "account created");
                (u, true)
            }
            LoginOutcome::NotInvited => {
                tracing::info!(identifier = %id, "login rejected: not invited");
                return Err(ApiError::new(ErrorCode::NotInvited));
            }
            LoginOutcome::Disabled => {
                tracing::info!(identifier = %id, "login rejected: account disabled");
                return Err(ApiError::new(ErrorCode::AccountDisabled));
            }
        };
        let device = self
            .store
            .create_device_with_pubkey(
                user.id,
                &name,
                platform,
                client_id,
                device_pubkey.as_ref().map(|k| k.as_slice()),
                now,
            )
            .await?;
        let (tokens, pair) = self.mint_tokens(now);
        self.store
            .insert_session(user.id, device.id, tokens)
            .await?;
        tracing::info!(identifier = %id, user_id = %user.id, device_id = %device.id, "login succeeded");
        let profile = self.store.get_profile(user.id).await?;
        Ok(SessionGrant {
            tokens: pair,
            user: UserView::new(&user, &profile),
            device: DeviceView::from_device(&device, device.id),
            new_account,
        })
    }

    fn mint_tokens(&self, now: DateTime<Utc>) -> (NewTokens, TokenPair) {
        let access = crypto::random_token(ACCESS_TOKEN_PREFIX);
        let refresh = crypto::random_token(REFRESH_TOKEN_PREFIX);
        let p = &self.policy;
        let tokens = NewTokens {
            session_id: Uuid::new_v4(),
            access_hash: crypto::token_digest(&access),
            access_expires_at: now + secs(p.access_ttl_seconds),
            refresh_hash: crypto::token_digest(&refresh),
            refresh_expires_at: now + secs(p.refresh_ttl_seconds),
            created_at: now,
        };
        let pair = TokenPair {
            token_type: "Bearer".into(),
            access_token: access,
            access_expires_in: p.access_ttl_seconds as u64,
            refresh_token: refresh,
            refresh_expires_in: p.refresh_ttl_seconds as u64,
        };
        (tokens, pair)
    }

    // --------------------------------------------------------------- session

    pub async fn refresh(&self, refresh_token: &str) -> Result<TokenPair, ApiError> {
        self.refresh_with_app_version(refresh_token, None).await
    }

    pub async fn refresh_with_app_version(
        &self,
        refresh_token: &str,
        app_version: Option<&str>,
    ) -> Result<TokenPair, ApiError> {
        if !refresh_token.starts_with(REFRESH_TOKEN_PREFIX) || refresh_token.len() > 128 {
            return Err(ApiError::new(ErrorCode::InvalidToken));
        }
        let now = self.clock.now();
        let (tokens, pair) = self.mint_tokens(now);
        match self
            .store
            .rotate_refresh(&crypto::token_digest(refresh_token), tokens, now)
            .await?
        {
            RotateOutcome::Rotated(s) => {
                self.store.touch_device(s.device_id, now).await?;
                self.observe_device_app_version_at(s.device_id, app_version, now)
                    .await;
                Ok(pair)
            }
            RotateOutcome::Reused { device_id } => {
                tracing::warn!(device_id = %device_id, "refresh token reuse detected; device sessions revoked");
                Err(ApiError::new(ErrorCode::RefreshTokenReused))
            }
            RotateOutcome::Invalid => Err(ApiError::new(ErrorCode::InvalidToken)),
        }
    }

    pub async fn authenticate(&self, access_token: &str) -> Result<AuthContext, ApiError> {
        self.authenticate_with_app_version(access_token, None).await
    }

    pub async fn authenticate_with_app_version(
        &self,
        access_token: &str,
        app_version: Option<&str>,
    ) -> Result<AuthContext, ApiError> {
        let invalid = || ApiError::new(ErrorCode::InvalidToken);
        if !access_token.starts_with(ACCESS_TOKEN_PREFIX) || access_token.len() > 128 {
            return Err(invalid());
        }
        let now = self.clock.now();
        let s = self
            .store
            .find_session_by_access(&crypto::token_digest(access_token))
            .await?
            .ok_or_else(invalid)?;
        if s.revoked_at.is_some() || s.access_expires_at <= now {
            return Err(invalid());
        }
        let user = self.store.get_user(s.user_id).await?.ok_or_else(invalid)?;
        if user.disabled_at.is_some() {
            return Err(ApiError::new(ErrorCode::AccountDisabled));
        }
        let device = self
            .store
            .get_device(s.device_id)
            .await?
            .ok_or_else(invalid)?;
        if device.revoked_at.is_some() {
            return Err(invalid());
        }
        if now - device.last_seen_at >= secs(self.policy.touch_interval_seconds) {
            self.store.touch_device(device.id, now).await?;
        }
        if let Some(version) = app_version {
            self.maybe_record_device_app_version(&device, version, now)
                .await;
        }
        Ok(AuthContext {
            user_id: s.user_id,
            device_id: s.device_id,
            session_id: s.id,
        })
    }

    /// Best-effort observation of a validated desktop `app_version` for a device.
    /// Never fails the caller; store errors are logged as warnings.
    pub async fn observe_device_app_version(&self, device_id: Uuid, app_version: Option<&str>) {
        self.observe_device_app_version_at(device_id, app_version, self.clock.now())
            .await;
    }

    async fn observe_device_app_version_at(
        &self,
        device_id: Uuid,
        app_version: Option<&str>,
        now: DateTime<Utc>,
    ) {
        let Some(version) = app_version else {
            return;
        };
        let interval = secs(self.policy.app_version_refresh_interval_seconds.max(0));
        if let Err(e) = self
            .store
            .record_device_app_version(device_id, version, now, interval)
            .await
        {
            tracing::warn!(
                device_id = %device_id,
                error = %e,
                "failed to record device app_version"
            );
        }
    }

    async fn maybe_record_device_app_version(
        &self,
        device: &Device,
        version: &str,
        now: DateTime<Utc>,
    ) {
        let interval = secs(self.policy.app_version_refresh_interval_seconds.max(0));
        let stale_before = now - interval;
        let needs_update = device.app_version.as_deref() != Some(version)
            || match device.app_version_updated_at {
                None => true,
                Some(ts) => ts <= stale_before && ts < now,
            };
        if !needs_update {
            return;
        }
        if let Err(e) = self
            .store
            .record_device_app_version(device.id, version, now, interval)
            .await
        {
            tracing::warn!(
                device_id = %device.id,
                error = %e,
                "failed to record device app_version"
            );
        }
    }

    pub async fn logout(&self, ctx: &AuthContext) -> Result<(), ApiError> {
        self.store
            .revoke_device(ctx.device_id, self.clock.now())
            .await?;
        tracing::info!(user_id = %ctx.user_id, device_id = %ctx.device_id, "logout");
        Ok(())
    }

    pub async fn me(&self, ctx: &AuthContext) -> Result<Me, ApiError> {
        let user = self
            .store
            .get_user(ctx.user_id)
            .await?
            .ok_or_else(|| ApiError::new(ErrorCode::InvalidToken))?;
        let identities = self
            .store
            .list_identities(ctx.user_id)
            .await?
            .into_iter()
            .map(|r| IdentityView {
                kind: r.identifier.kind(),
                value: r.identifier.value().to_string(),
                verified: r.verified,
            })
            .collect();
        let profile = self.store.get_profile(ctx.user_id).await?;
        let teams = self.store.list_user_teams(ctx.user_id).await?;
        let limits = self.store.effective_speech_limits(ctx.user_id).await?;
        let speech_quota = SpeechQuotaView {
            enabled: !limits.is_zero(),
            daily_minutes: limits.daily_ms / 60_000,
            monthly_minutes: limits.monthly_ms / 60_000,
        };
        Ok(Me {
            user: UserView::new(&user, &profile),
            identities,
            device_id: ctx.device_id,
            teams,
            speech_quota,
        })
    }

    // --------------------------------------------------- self-service delete

    async fn resolve_delete_identity(
        &self,
        user_id: Uuid,
        channel: Option<IdentityKind>,
    ) -> Result<Identifier, ApiError> {
        let identities = self.store.list_identities(user_id).await?;
        let chosen = match channel {
            Some(kind) => identities
                .into_iter()
                .find(|r| r.identifier.kind() == kind)
                .map(|r| r.identifier),
            None => identities.into_iter().next().map(|r| r.identifier),
        };
        chosen.ok_or_else(|| ApiError::new(ErrorCode::InvalidRequest))
    }

    pub async fn send_delete_code(
        &self,
        ctx: &AuthContext,
        channel: Option<IdentityKind>,
        ip: IpAddr,
    ) -> Result<CodeSent, ApiError> {
        let now = self.clock.now();
        self.ensure_ip_not_banned(ip, now).await?;
        let id = self.resolve_delete_identity(ctx.user_id, channel).await?;

        let cd_key = format!("delete:cd:{}", ctx.user_id);
        if let Err(retry) = self
            .store
            .rate_bucket_hit(&cd_key, 1, secs(self.policy.send_cooldown_seconds), now)
            .await?
        {
            return Err(ApiError::retry_after(ErrorCode::RateLimited, retry));
        }

        match id.kind() {
            IdentityKind::Phone => {
                if let Err(e) = self.sms.send_code(&id).await {
                    tracing::warn!(user_id = %ctx.user_id, error = %e, "delete sms send failed");
                    return Err(ApiError::new(ErrorCode::UpstreamUnavailable));
                }
                tracing::info!(user_id = %ctx.user_id, "account deletion sms code sent");
                Ok(CodeSent {
                    cooldown_seconds: self.policy.send_cooldown_seconds as u64,
                    expires_in_seconds: self.sms.code_ttl_seconds(),
                })
            }
            IdentityKind::Email => {
                let code = crypto::numeric_code(6);
                let salt = crypto::random_salt();
                let storage_key = format!("{DELETE_EMAIL_CODE_PREFIX}{}", id.value());
                let code_hash = crypto::email_code_hash(&self.pepper, &salt, &storage_key, &code);
                self.store
                    .put_email_code(EmailCode {
                        email: storage_key.clone(),
                        salt,
                        code_hash,
                        expires_at: now + secs(self.policy.email_code_ttl_seconds),
                        attempts: 0,
                        created_at: now,
                    })
                    .await?;
                let ttl_min = (self.policy.email_code_ttl_seconds as u64).div_ceil(60);
                if let Err(e) = self.mail.send_login_code(id.value(), &code, ttl_min).await {
                    let msg = e.to_string().replace(id.value(), &id.masked());
                    tracing::warn!(user_id = %ctx.user_id, error = %msg, "delete email send failed");
                    self.store.delete_email_code(&storage_key).await?;
                    return Err(ApiError::new(ErrorCode::UpstreamUnavailable));
                }
                tracing::info!(user_id = %ctx.user_id, "account deletion email code sent");
                Ok(CodeSent {
                    cooldown_seconds: self.policy.send_cooldown_seconds as u64,
                    expires_in_seconds: self.policy.email_code_ttl_seconds as u64,
                })
            }
        }
    }

    /// Verify the deletion code and permanently erase the account, returning
    /// any speech job ids whose on-disk spool files must be stopped and purged.
    pub async fn delete_me(
        &self,
        ctx: &AuthContext,
        code: &str,
        channel: Option<IdentityKind>,
        ip: IpAddr,
    ) -> Result<Vec<Uuid>, ApiError> {
        let now = self.clock.now();
        self.ensure_ip_not_banned(ip, now).await?;
        let id = self.resolve_delete_identity(ctx.user_id, channel).await?;

        let fail_key = format!("delete:fail:{}", ctx.user_id);
        if let Err(r) = self
            .store
            .rate_bucket_check(&fail_key, self.policy.verify_fail_limit, now)
            .await?
        {
            return Err(ApiError::retry_after(ErrorCode::TooManyAttempts, r));
        }

        let verified = match id.kind() {
            IdentityKind::Phone => {
                let well_formed =
                    (4..=8).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_digit());
                if !well_formed {
                    false
                } else {
                    match self.sms.check_code(&id, code).await {
                        Ok(r) => r == SmsCheck::Pass,
                        Err(e) => {
                            tracing::warn!(user_id = %ctx.user_id, error = %e, "delete sms verify failed");
                            return Err(ApiError::new(ErrorCode::UpstreamUnavailable));
                        }
                    }
                }
            }
            IdentityKind::Email => {
                let well_formed = code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit());
                let storage_key = format!("{DELETE_EMAIL_CODE_PREFIX}{}", id.value());
                let Some(rec) = self.store.bump_email_code_attempts(&storage_key).await? else {
                    self.store
                        .rate_bucket_record(
                            &fail_key,
                            secs(self.policy.verify_fail_window_seconds),
                            now,
                        )
                        .await?;
                    return Err(ApiError::new(ErrorCode::InvalidCode));
                };
                if rec.expires_at <= now {
                    self.store.delete_email_code(&storage_key).await?;
                    self.store
                        .rate_bucket_record(
                            &fail_key,
                            secs(self.policy.verify_fail_window_seconds),
                            now,
                        )
                        .await?;
                    return Err(ApiError::new(ErrorCode::InvalidCode));
                }
                if rec.attempts > self.policy.email_code_max_attempts {
                    self.store.delete_email_code(&storage_key).await?;
                    return Err(ApiError::new(ErrorCode::TooManyAttempts));
                }
                let candidate =
                    crypto::email_code_hash(&self.pepper, &rec.salt, &storage_key, code);
                let ok = well_formed
                    && crypto::ct_eq(&candidate, &rec.code_hash)
                    && self
                        .store
                        .consume_email_code(&storage_key, &rec.code_hash)
                        .await?;
                ok
            }
        };

        if !verified {
            self.store
                .rate_bucket_record(&fail_key, secs(self.policy.verify_fail_window_seconds), now)
                .await?;
            return Err(ApiError::new(ErrorCode::InvalidCode));
        }
        self.store.rate_bucket_clear(&fail_key).await?;

        let identities = self.store.list_identities(ctx.user_id).await?;
        let tombstones: Vec<Vec<u8>> = identities
            .iter()
            .map(|r| challenge::tombstone_hmac(&self.pepper, &r.identifier))
            .collect();

        match self
            .store
            .delete_account(ctx.user_id, &tombstones, now)
            .await?
        {
            DeleteAccountOutcome::Deleted { speech_job_ids } => {
                tracing::info!(user_id = %ctx.user_id, "account self-deleted");
                Ok(speech_job_ids)
            }
            DeleteAccountOutcome::SoleTeamOwner => Err(ApiError::new(ErrorCode::SoleTeamOwner)),
            DeleteAccountOutcome::NotFound => Err(ApiError::new(ErrorCode::InvalidToken)),
        }
    }

    // --------------------------------------------------------------- profile

    /// Trim; blank clears. Otherwise 1–32 characters, no control characters.
    fn normalize_display_name(raw: Option<&str>) -> Result<Option<String>, ApiError> {
        let Some(name) = raw.map(str::trim).filter(|n| !n.is_empty()) else {
            return Ok(None);
        };
        if name.chars().count() > MAX_DISPLAY_NAME_CHARS || name.chars().any(char::is_control) {
            return Err(ApiError::new(ErrorCode::InvalidProfile));
        }
        Ok(Some(name.to_string()))
    }

    pub async fn update_profile(
        &self,
        ctx: &AuthContext,
        display_name: Option<&str>,
    ) -> Result<Me, ApiError> {
        let name = Self::normalize_display_name(display_name)?;
        self.store
            .set_display_name(ctx.user_id, name.as_deref())
            .await?;
        tracing::info!(user_id = %ctx.user_id, "profile updated");
        self.me(ctx).await
    }

    /// Accept only the three supported types, and only when the bytes match the
    /// declared type. Hub never decodes or transcodes the image.
    fn validate_avatar(content_type: Option<&str>, bytes: &[u8]) -> Result<NewAvatar, ApiError> {
        use sha2::{Digest, Sha256};
        if bytes.len() > MAX_AVATAR_BYTES {
            return Err(ApiError::new(ErrorCode::PayloadTooLarge));
        }
        let declared = content_type
            .and_then(|v| v.split(';').next())
            .map(|v| v.trim().to_ascii_lowercase());
        let mime: &'static str = match declared.as_deref() {
            Some("image/webp")
                if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" =>
            {
                "image/webp"
            }
            Some("image/png")
                if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) =>
            {
                "image/png"
            }
            Some("image/jpeg") if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) => "image/jpeg",
            _ => return Err(ApiError::new(ErrorCode::InvalidAvatar)),
        };
        Ok(NewAvatar {
            mime,
            bytes: bytes.to_vec(),
            sha256: Sha256::digest(bytes).to_vec(),
        })
    }

    pub async fn set_avatar(
        &self,
        ctx: &AuthContext,
        content_type: Option<&str>,
        bytes: &[u8],
    ) -> Result<Me, ApiError> {
        let avatar = Self::validate_avatar(content_type, bytes)?;
        self.store
            .put_avatar(ctx.user_id, &avatar, self.clock.now())
            .await?;
        tracing::info!(user_id = %ctx.user_id, bytes = avatar.bytes.len(), "avatar updated");
        self.me(ctx).await
    }

    pub async fn avatar(&self, ctx: &AuthContext) -> Result<(String, Vec<u8>), ApiError> {
        self.store
            .get_avatar(ctx.user_id)
            .await?
            .ok_or_else(|| ApiError::new(ErrorCode::NotFound))
    }

    pub async fn clear_avatar(&self, ctx: &AuthContext) -> Result<Me, ApiError> {
        self.store.delete_avatar(ctx.user_id).await?;
        tracing::info!(user_id = %ctx.user_id, "avatar removed");
        self.me(ctx).await
    }

    pub async fn devices(&self, ctx: &AuthContext) -> Result<Vec<DeviceView>, ApiError> {
        Ok(self
            .store
            .list_devices(ctx.user_id)
            .await?
            .iter()
            .map(|d| DeviceView::from_device(d, ctx.device_id))
            .collect())
    }

    pub async fn revoke_device(&self, ctx: &AuthContext, device_id: Uuid) -> Result<(), ApiError> {
        match self.store.get_device(device_id).await? {
            Some(d) if d.user_id == ctx.user_id => {
                self.store
                    .revoke_device(device_id, self.clock.now())
                    .await?;
                tracing::info!(user_id = %ctx.user_id, device_id = %device_id, "device revoked");
                Ok(())
            }
            _ => Err(ApiError::new(ErrorCode::NotFound)),
        }
    }
}
