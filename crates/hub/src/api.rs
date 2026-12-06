//! Wire types for `hub-api/auth.openapi.yaml` (AgenTeam-Protocol).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::challenge::{ChallengeKind, ChallengePurpose};
use crate::error::{ApiError, ErrorCode};
use crate::identity::IdentityKind;
use crate::store::{AvatarMeta, Device, Platform, Profile, User};
use crate::teams::TeamMembershipSummary;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeRequest {
    pub purpose: ChallengePurpose,
    pub kind: ChallengeKind,
    /// Lowercase hex SHA-256 of the normalized identifier.
    pub target_sha256: String,
    #[serde(default)]
    pub device_pubkey: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChallengeResponse {
    pub challenge_id: Uuid,
    pub nonce: String,
    pub difficulty: u8,
    pub expires_in: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ChallengeProof {
    pub challenge_id: Uuid,
    pub counter: u64,
    pub device_pubkey: String,
    pub device_sig: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmsSendRequest {
    pub phone: String,
    #[serde(default)]
    pub challenge_id: Option<Uuid>,
    #[serde(default)]
    pub counter: Option<u64>,
    #[serde(default)]
    pub device_pubkey: Option<String>,
    #[serde(default)]
    pub device_sig: Option<String>,
}

impl SmsSendRequest {
    pub fn challenge_proof(&self) -> Result<Option<ChallengeProof>, ApiError> {
        extract_proof(
            self.challenge_id,
            self.counter,
            self.device_pubkey.as_deref(),
            self.device_sig.as_deref(),
        )
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailSendRequest {
    pub email: String,
    #[serde(default)]
    pub challenge_id: Option<Uuid>,
    #[serde(default)]
    pub counter: Option<u64>,
    #[serde(default)]
    pub device_pubkey: Option<String>,
    #[serde(default)]
    pub device_sig: Option<String>,
}

impl EmailSendRequest {
    pub fn challenge_proof(&self) -> Result<Option<ChallengeProof>, ApiError> {
        extract_proof(
            self.challenge_id,
            self.counter,
            self.device_pubkey.as_deref(),
            self.device_sig.as_deref(),
        )
    }
}

fn extract_proof(
    challenge_id: Option<Uuid>,
    counter: Option<u64>,
    device_pubkey: Option<&str>,
    device_sig: Option<&str>,
) -> Result<Option<ChallengeProof>, ApiError> {
    match (challenge_id, counter, device_pubkey, device_sig) {
        (None, None, None, None) => Ok(None),
        (Some(challenge_id), Some(counter), Some(device_pubkey), Some(device_sig)) => {
            Ok(Some(ChallengeProof {
                challenge_id,
                counter,
                device_pubkey: device_pubkey.to_string(),
                device_sig: device_sig.to_string(),
            }))
        }
        _ => Err(ApiError::new(ErrorCode::InvalidRequest)),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmsVerifyRequest {
    pub phone: String,
    pub code: String,
    pub device: DeviceInput,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailVerifyRequest {
    pub email: String,
    pub code: String,
    pub device: DeviceInput,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceInput {
    pub name: String,
    /// Kept as a string so an unknown value maps to `invalid_device`, not a
    /// generic deserialization error.
    pub platform: String,
    /// Stable client installation id (uuid). Kept as a string so a malformed
    /// value maps to `invalid_device`.
    #[serde(default)]
    pub client_id: Option<String>,
    /// Optional base64-encoded 32-byte Ed25519 public key for Device PoP.
    #[serde(default)]
    pub device_pubkey: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteCodeRequest {
    #[serde(default)]
    pub kind: Option<ChallengeKind>,
    #[serde(default)]
    pub channel: Option<IdentityKind>,
    #[serde(default)]
    pub challenge_id: Option<Uuid>,
    #[serde(default)]
    pub counter: Option<u64>,
    #[serde(default)]
    pub device_pubkey: Option<String>,
    #[serde(default)]
    pub device_sig: Option<String>,
}

impl DeleteCodeRequest {
    pub fn identity_kind(&self) -> Option<IdentityKind> {
        self.kind
            .map(ChallengeKind::identity_kind)
            .or(self.channel)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteAccountRequest {
    pub code: String,
    #[serde(default)]
    pub kind: Option<ChallengeKind>,
    #[serde(default)]
    pub channel: Option<IdentityKind>,
}

impl DeleteAccountRequest {
    pub fn identity_kind(&self) -> Option<IdentityKind> {
        self.kind
            .map(ChallengeKind::identity_kind)
            .or(self.channel)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileUpdate {
    /// The key is required (outer `None` = missing); inner `null` or a blank
    /// string clears the name.
    #[serde(default, deserialize_with = "present")]
    pub display_name: Option<Option<String>>,
}

/// Distinguish a missing key (`None`) from an explicit `null` (`Some(None)`).
fn present<'de, D>(d: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(d).map(Some)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CodeSent {
    pub cooldown_seconds: u64,
    pub expires_in_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenPair {
    pub token_type: String,
    pub access_token: String,
    pub access_expires_in: u64,
    pub refresh_token: String,
    pub refresh_expires_in: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AvatarView {
    /// Lowercase hex SHA-256 of the stored bytes.
    pub sha256: String,
    pub updated_at: DateTime<Utc>,
}

impl From<&AvatarMeta> for AvatarView {
    fn from(a: &AvatarMeta) -> Self {
        AvatarView {
            sha256: hex::encode(&a.sha256),
            updated_at: a.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserView {
    pub id: Uuid,
    pub created_at: DateTime<Utc>,
    pub display_name: Option<String>,
    pub avatar: Option<AvatarView>,
}

impl UserView {
    pub fn new(u: &User, profile: &Profile) -> Self {
        UserView {
            id: u.id,
            created_at: u.created_at,
            display_name: profile.display_name.clone(),
            avatar: profile.avatar.as_ref().map(AvatarView::from),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceView {
    pub id: Uuid,
    pub name: String,
    pub platform: Platform,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub revoked: bool,
    pub current: bool,
}

impl DeviceView {
    pub fn from_device(d: &Device, current_device: Uuid) -> Self {
        DeviceView {
            id: d.id,
            name: d.name.clone(),
            platform: d.platform,
            created_at: d.created_at,
            last_seen_at: d.last_seen_at,
            revoked: d.revoked_at.is_some(),
            current: d.id == current_device,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionGrant {
    #[serde(flatten)]
    pub tokens: TokenPair,
    pub user: UserView,
    pub device: DeviceView,
    pub new_account: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityView {
    pub kind: IdentityKind,
    pub value: String,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpeechQuotaView {
    pub enabled: bool,
    pub daily_minutes: i64,
    pub monthly_minutes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Me {
    pub user: UserView,
    pub identities: Vec<IdentityView>,
    pub device_id: Uuid,
    pub teams: Vec<TeamMembershipSummary>,
    pub speech_quota: SpeechQuotaView,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceList {
    pub devices: Vec<DeviceView>,
}
