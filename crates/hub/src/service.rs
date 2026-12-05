//! Auth business logic, independent of HTTP.
//!
//! Enumeration resistance: `send` performs format validation and rate limiting
//! *before* looking at whether the identifier is known, records the attempt either
//! way, and returns the same body. By default neither SMS nor email is delivered to
//! an identifier that is neither registered nor invited (cost, abuse and sender
//! reputation); `not_invited` remains for an invite revoked after the code was sent.

use std::net::IpAddr;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use uuid::Uuid;

use crate::api::{
    CodeSent, DeviceInput, DeviceView, IdentityView, Me, SessionGrant, TokenPair, UserView,
};
use crate::clock::Clock;
use crate::crypto::{self, ACCESS_TOKEN_PREFIX, REFRESH_TOKEN_PREFIX};
use crate::error::{ApiError, ErrorCode};
use crate::identity::Identifier;
use crate::mail::MailSender;
use crate::ratelimit::{Limit, RateLimiter};
use crate::sms::{SmsCheck, SmsVerifier};
use crate::store::{
    EmailCode, LoginOutcome, NewAvatar, NewTokens, Platform, RotateOutcome, Store, User,
};

/// Largest avatar Hub stores (bytes). Mirrors `PUT /v1/me/avatar` in the protocol.
pub const MAX_AVATAR_BYTES: usize = 256 * 1024;
const MAX_DISPLAY_NAME_CHARS: usize = 32;

/// Validated device registration input.
type DeviceSpec = (String, Platform, Option<Uuid>);

/// Tunables. Defaults follow the account plan (§10.2) and the Hub slice spec.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthPolicy {
    pub access_ttl_seconds: i64,
    pub refresh_ttl_seconds: i64,
    pub email_code_ttl_seconds: i64,
    pub email_code_max_attempts: i32,
    /// Minimum gap between two sends to the same identifier.
    pub send_cooldown_seconds: i64,
    /// Sends per identifier per rolling 24 h.
    pub send_daily_cap: u32,
    /// Sends (SMS + email) per client IP per rolling hour.
    pub ip_send_hourly_cap: u32,
    /// Verify calls per client IP per rolling hour.
    pub ip_verify_hourly_cap: u32,
    /// Failed verifies per identifier inside `verify_fail_window_seconds` before the
    /// identifier is locked for the remainder of the window.
    pub verify_fail_limit: u32,
    pub verify_fail_window_seconds: i64,
    /// Real SMS sends per rolling 24 h across the whole server (cost circuit breaker).
    pub sms_global_daily_cap: u32,
    /// When true (default), no SMS is sent to numbers that are neither registered
    /// nor invited; the API response is identical. Prevents paying for and
    /// SMS-bombing arbitrary numbers. Such numbers can never verify.
    pub sms_require_eligible_before_send: bool,
    /// Same rule for email (default true): an address that is neither registered
    /// nor invited gets the identical 202 but no email. Prevents using Hub to send
    /// login mail to strangers, which costs sender-domain reputation. Such an
    /// address holds no code, so its verify is always `invalid_code`.
    pub email_require_eligible_before_send: bool,
    /// Do not write `last_seen_at` more often than this.
    pub touch_interval_seconds: i64,
}

impl Default for AuthPolicy {
    fn default() -> Self {
        AuthPolicy {
            access_ttl_seconds: 15 * 60,
            refresh_ttl_seconds: 30 * 24 * 3600,
            email_code_ttl_seconds: 10 * 60,
            email_code_max_attempts: 5,
            send_cooldown_seconds: 60,
            send_daily_cap: 10,
            ip_send_hourly_cap: 30,
            ip_verify_hourly_cap: 60,
            verify_fail_limit: 5,
            verify_fail_window_seconds: 15 * 60,
            sms_global_daily_cap: 300,
            sms_require_eligible_before_send: true,
            email_require_eligible_before_send: true,
            touch_interval_seconds: 60,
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
    limiter: RateLimiter,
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
            limiter: RateLimiter::new(),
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

    // ------------------------------------------------------------------ send

    /// Shared send-side limits. Applied identically to known and unknown identifiers.
    fn check_send_limits(
        &self,
        id: &Identifier,
        ip: IpAddr,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let p = &self.policy;
        let ip_key = format!("send:ip:{ip}");
        let cd_key = format!("send:cd:{}:{}", id.kind().as_str(), id.value());
        let day_key = format!("send:day:{}:{}", id.kind().as_str(), id.value());
        let ip_lim = Limit::new(p.ip_send_hourly_cap, secs(3600));
        let cd_lim = Limit::new(1, secs(p.send_cooldown_seconds));
        let day_lim = Limit::new(p.send_daily_cap, secs(86_400));
        let limited = |r: Result<(), u64>, what: &str| {
            r.map_err(|retry| {
                tracing::info!(identifier = %id, ip = %ip, limit = what, "send rate limited");
                ApiError::retry_after(ErrorCode::RateLimited, retry)
            })
        };
        limited(self.limiter.check(&ip_key, ip_lim, now), "ip_hourly")?;
        limited(self.limiter.check(&cd_key, cd_lim, now), "cooldown")?;
        limited(
            self.limiter.check(&day_key, day_lim, now),
            "identifier_daily",
        )?;
        self.limiter.record(&ip_key, now);
        self.limiter.record(&cd_key, now);
        self.limiter.record(&day_key, now);
        Ok(())
    }

    pub async fn sms_send(&self, raw_phone: &str, ip: IpAddr) -> Result<CodeSent, ApiError> {
        let phone = Identifier::phone(raw_phone)?;
        let now = self.clock.now();
        self.check_send_limits(&phone, ip, now)?;
        let sent = CodeSent {
            cooldown_seconds: self.policy.send_cooldown_seconds as u64,
            expires_in_seconds: self.sms.code_ttl_seconds(),
        };
        if self.policy.sms_require_eligible_before_send
            && !self.store.is_login_eligible(&phone).await?
        {
            tracing::info!(identifier = %phone, "sms send skipped: not registered or invited");
            return Ok(sent);
        }
        if let Err(retry) = self.limiter.hit(
            "send:sms:global",
            Limit::new(self.policy.sms_global_daily_cap, secs(86_400)),
            now,
        ) {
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
        let email = Identifier::email(raw_email)?;
        let now = self.clock.now();
        self.check_send_limits(&email, ip, now)?;
        let sent = CodeSent {
            cooldown_seconds: self.policy.send_cooldown_seconds as u64,
            expires_in_seconds: self.policy.email_code_ttl_seconds as u64,
        };
        // Limits are recorded above for every address, so a skipped send is
        // indistinguishable from a real one in both response and cooldown.
        if self.policy.email_require_eligible_before_send
            && !self.store.is_login_eligible(&email).await?
        {
            tracing::info!(identifier = %email, "email send skipped: not registered or invited");
            return Ok(sent);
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
            // SMTP replies can echo the recipient; scrub it before logging.
            let msg = e.to_string().replace(email.value(), &email.masked());
            tracing::warn!(identifier = %email, error = %msg, "email send failed");
            self.store.delete_email_code(email.value()).await?;
            return Err(ApiError::new(ErrorCode::UpstreamUnavailable));
        }
        tracing::info!(identifier = %email, "email code sent");
        Ok(sent)
    }

    // ---------------------------------------------------------------- verify

    fn fail_key(id: &Identifier) -> String {
        format!("verify:fail:{}:{}", id.kind().as_str(), id.value())
    }

    /// Per-IP verify cap and per-identifier failure lockout, checked before any code
    /// comparison.
    fn check_verify_limits(
        &self,
        id: &Identifier,
        ip: IpAddr,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let p = &self.policy;
        self.limiter
            .hit(
                &format!("verify:ip:{ip}"),
                Limit::new(p.ip_verify_hourly_cap, secs(3600)),
                now,
            )
            .map_err(|r| {
                tracing::info!(ip = %ip, "verify rate limited");
                ApiError::retry_after(ErrorCode::RateLimited, r)
            })?;
        self.limiter
            .check(
                &Self::fail_key(id),
                Limit::new(p.verify_fail_limit, secs(p.verify_fail_window_seconds)),
                now,
            )
            .map_err(|r| {
                tracing::info!(identifier = %id, "verify locked after repeated failures");
                ApiError::retry_after(ErrorCode::TooManyAttempts, r)
            })
    }

    fn record_failure(&self, id: &Identifier, now: DateTime<Utc>) {
        self.limiter.record(&Self::fail_key(id), now);
        tracing::info!(identifier = %id, "verify failed: wrong code");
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
        match (name_ok, platform) {
            (true, Some(p)) => Ok((name.to_string(), p, client_id)),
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
        self.check_verify_limits(&phone, ip, now)?;
        let well_formed = (4..=8).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_digit());
        // A number that was never eligible never received an SMS (see policy), so
        // there is nothing to check; answer exactly like a wrong code.
        let eligible = !self.policy.sms_require_eligible_before_send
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
            self.record_failure(&phone, now);
            return Err(ApiError::new(ErrorCode::InvalidCode));
        }
        self.limiter.clear(&Self::fail_key(&phone));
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
        self.check_verify_limits(&email, ip, now)?;
        let well_formed = code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit());
        let Some(rec) = self.store.bump_email_code_attempts(email.value()).await? else {
            self.record_failure(&email, now);
            return Err(ApiError::new(ErrorCode::InvalidCode));
        };
        if rec.expires_at <= now {
            self.store.delete_email_code(email.value()).await?;
            self.record_failure(&email, now);
            return Err(ApiError::new(ErrorCode::InvalidCode));
        }
        if rec.attempts > self.policy.email_code_max_attempts {
            self.store.delete_email_code(email.value()).await?;
            tracing::info!(identifier = %email, "email code burned: attempt limit");
            return Err(ApiError::new(ErrorCode::TooManyAttempts));
        }
        let candidate = crypto::email_code_hash(&self.pepper, &rec.salt, email.value(), code);
        let matches = well_formed && crypto::ct_eq(&candidate, &rec.code_hash);
        // `consume` deletes only if the stored hash is unchanged, so of two racing
        // correct verifies exactly one wins.
        if !matches
            || !self
                .store
                .consume_email_code(email.value(), &rec.code_hash)
                .await?
        {
            self.record_failure(&email, now);
            return Err(ApiError::new(ErrorCode::InvalidCode));
        }
        self.limiter.clear(&Self::fail_key(&email));
        self.complete_login(&email, dev, now).await
    }

    async fn complete_login(
        &self,
        id: &Identifier,
        (name, platform, client_id): DeviceSpec,
        now: DateTime<Utc>,
    ) -> Result<SessionGrant, ApiError> {
        let (user, new_account): (User, bool) = match self.store.login_identity(id, now).await? {
            LoginOutcome::Existing(u) => (u, false),
            LoginOutcome::Created(u) => {
                tracing::info!(identifier = %id, user_id = %u.id, "account created from invite");
                (u, true)
            }
            LoginOutcome::NotInvited => {
                tracing::info!(identifier = %id, "login rejected: not invited");
                return Err(ApiError::new(ErrorCode::NotInvited));
            }
        };
        let device = self
            .store
            .create_device(user.id, &name, platform, client_id, now)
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
        Ok(AuthContext {
            user_id: s.user_id,
            device_id: s.device_id,
            session_id: s.id,
        })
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
        Ok(Me {
            user: UserView::new(&user, &profile),
            identities,
            device_id: ctx.device_id,
        })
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
            // Someone else's device is indistinguishable from a missing one.
            _ => Err(ApiError::new(ErrorCode::NotFound)),
        }
    }
}
