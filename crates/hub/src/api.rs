//! Wire types for `hub-api/auth.openapi.yaml` (AgenTeam-Protocol).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::identity::IdentityKind;
use crate::store::{Device, Platform, User};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmsSendRequest {
    pub phone: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailSendRequest {
    pub email: String,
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
pub struct UserView {
    pub id: Uuid,
    pub created_at: DateTime<Utc>,
}

impl From<&User> for UserView {
    fn from(u: &User) -> Self {
        UserView {
            id: u.id,
            created_at: u.created_at,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Me {
    pub user: UserView,
    pub identities: Vec<IdentityView>,
    pub device_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceList {
    pub devices: Vec<DeviceView>,
}
