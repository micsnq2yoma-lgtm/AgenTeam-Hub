//! Login identifiers (phone / email): parsing, normalization and masking.
//!
//! `Identifier`'s `Debug` and `Display` print the **masked** form, so an identifier
//! that slips into a `tracing` field or an error message never leaks the raw value.
//! The raw value is only reachable through [`Identifier::value`].

use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentityKind {
    Phone,
    Email,
}

impl IdentityKind {
    pub fn as_str(self) -> &'static str {
        match self {
            IdentityKind::Phone => "phone",
            IdentityKind::Email => "email",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "phone" => Some(IdentityKind::Phone),
            "email" => Some(IdentityKind::Email),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IdentifierError {
    #[error("not a valid mobile number")]
    InvalidPhone,
    #[error("only mainland China (+86) mobile numbers are supported")]
    UnsupportedPhoneRegion,
    #[error("not a valid email address")]
    InvalidEmail,
}

/// A normalized login identifier: E.164 for phones (`+8613812345678`), lowercase
/// ASCII for email.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Identifier {
    kind: IdentityKind,
    value: String,
}

impl Identifier {
    pub fn phone(raw: &str) -> Result<Self, IdentifierError> {
        normalize_phone(raw).map(|value| Identifier {
            kind: IdentityKind::Phone,
            value,
        })
    }

    pub fn email(raw: &str) -> Result<Self, IdentifierError> {
        normalize_email(raw).map(|value| Identifier {
            kind: IdentityKind::Email,
            value,
        })
    }

    /// For the admin CLI: anything containing `@` is an email, otherwise a phone.
    pub fn parse_any(raw: &str) -> Result<Self, IdentifierError> {
        if raw.contains('@') {
            Self::email(raw)
        } else {
            Self::phone(raw)
        }
    }

    /// Rebuild from trusted, already-normalized storage.
    pub fn from_stored(kind: IdentityKind, value: String) -> Self {
        Identifier { kind, value }
    }

    pub fn kind(&self) -> IdentityKind {
        self.kind
    }

    /// The raw normalized value. Never log this; log `self` (masked) instead.
    pub fn value(&self) -> &str {
        &self.value
    }

    /// The 11-digit national number of a +86 phone (what Aliyun expects).
    pub fn national_phone(&self) -> Option<&str> {
        match self.kind {
            IdentityKind::Phone => self.value.strip_prefix("+86"),
            IdentityKind::Email => None,
        }
    }

    pub fn masked(&self) -> String {
        match self.kind {
            IdentityKind::Phone => mask_phone(&self.value),
            IdentityKind::Email => mask_email(&self.value),
        }
    }
}

impl fmt::Debug for Identifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.kind.as_str(), self.masked())
    }
}

impl fmt::Display for Identifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.masked())
    }
}

fn is_mainland_mobile(national: &str) -> bool {
    let b = national.as_bytes();
    b.len() == 11
        && b[0] == b'1'
        && (b'3'..=b'9').contains(&b[1])
        && b.iter().all(u8::is_ascii_digit)
}

fn normalize_phone(raw: &str) -> Result<String, IdentifierError> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 32 {
        return Err(IdentifierError::InvalidPhone);
    }
    let mut international = false;
    let mut digits = String::with_capacity(raw.len());
    for (i, c) in raw.chars().enumerate() {
        match c {
            '+' if i == 0 => international = true,
            '0'..='9' => digits.push(c),
            ' ' | '-' | '(' | ')' | '.' => {}
            _ => return Err(IdentifierError::InvalidPhone),
        }
    }
    if !international {
        if let Some(rest) = digits.strip_prefix("00") {
            digits = rest.to_string();
            international = true;
        }
    }
    let national = if international {
        match digits.strip_prefix("86") {
            Some(n) => n,
            None if (8..=15).contains(&digits.len()) => {
                return Err(IdentifierError::UnsupportedPhoneRegion)
            }
            None => return Err(IdentifierError::InvalidPhone),
        }
    } else if digits.len() == 13 && digits.starts_with("86") {
        &digits[2..]
    } else {
        digits.as_str()
    };
    if is_mainland_mobile(national) {
        Ok(format!("+86{national}"))
    } else {
        Err(IdentifierError::InvalidPhone)
    }
}

fn normalize_email(raw: &str) -> Result<String, IdentifierError> {
    let email = raw.trim().to_ascii_lowercase();
    if email.len() > 254 || !email.is_ascii() {
        return Err(IdentifierError::InvalidEmail);
    }
    let (local, domain) = email.split_once('@').ok_or(IdentifierError::InvalidEmail)?;
    let local_ok = !local.is_empty()
        && local.len() <= 64
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~.".contains(&b));
    let labels: Vec<&str> = domain.split('.').collect();
    let domain_ok = labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && labels
            .last()
            .is_some_and(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()));
    if local_ok && domain_ok {
        Ok(email)
    } else {
        Err(IdentifierError::InvalidEmail)
    }
}

/// `+8613812345678` → `+86 138****5678`. Anything unexpected is fully masked.
pub fn mask_phone(e164: &str) -> String {
    match e164.strip_prefix("+86") {
        Some(n) if n.len() == 11 && n.is_ascii() => format!("+86 {}****{}", &n[..3], &n[7..]),
        _ => "***".to_string(),
    }
}

/// `alice@example.com` → `a***@example.com`. The domain is kept because it is
/// needed to diagnose deliverability and does not identify a person on its own.
pub fn mask_email(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) if !local.is_empty() && local.is_ascii() => {
            format!("{}***@{}", &local[..1], domain)
        }
        _ => "***".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phone_normalization_accepts_common_mainland_forms() {
        for raw in [
            "13812345678",
            "+8613812345678",
            "86 138-1234-5678",
            "+86 (138) 1234 5678",
            "008613812345678",
            " 8613812345678 ",
        ] {
            assert_eq!(
                Identifier::phone(raw).unwrap().value(),
                "+8613812345678",
                "{raw}"
            );
        }
    }

    #[test]
    fn phone_normalization_rejects_others() {
        assert_eq!(
            Identifier::phone("+14155552671"),
            Err(IdentifierError::UnsupportedPhoneRegion)
        );
        assert_eq!(
            Identifier::phone("+85291234567"),
            Err(IdentifierError::UnsupportedPhoneRegion)
        );
        for raw in [
            "",
            "12345",
            "12812345678",
            "+8601012345678",
            "1381234567a",
            "+86+138",
        ] {
            assert_eq!(
                Identifier::phone(raw),
                Err(IdentifierError::InvalidPhone),
                "{raw}"
            );
        }
    }

    #[test]
    fn email_normalization() {
        assert_eq!(
            Identifier::email("  Alice.B+tag@Example.COM ")
                .unwrap()
                .value(),
            "alice.b+tag@example.com"
        );
        for raw in [
            "",
            "alice",
            "@example.com",
            "alice@",
            "alice@localhost",
            "alice@exa mple.com",
            "a..b@example.com",
            "alice@-example.com",
            "alice@example.c0m",
            "álice@example.com",
            "a@b@example.com",
        ] {
            assert_eq!(
                Identifier::email(raw),
                Err(IdentifierError::InvalidEmail),
                "{raw}"
            );
        }
    }

    #[test]
    fn masking_hides_the_identifying_part() {
        let p = Identifier::phone("13812345678").unwrap();
        assert_eq!(p.masked(), "+86 138****5678");
        assert_eq!(format!("{p}"), "+86 138****5678");
        assert_eq!(format!("{p:?}"), "phone:+86 138****5678");
        assert!(!format!("{p:?}").contains("13812345678"));

        let e = Identifier::email("alice@example.com").unwrap();
        assert_eq!(e.masked(), "a***@example.com");
        assert!(!format!("{e:?}").contains("alice"));

        assert_eq!(mask_phone("garbage"), "***");
        assert_eq!(mask_email("garbage"), "***");
    }

    #[test]
    fn parse_any_dispatches_on_at_sign() {
        assert_eq!(
            Identifier::parse_any("a@b.cn").unwrap().kind(),
            IdentityKind::Email
        );
        assert_eq!(
            Identifier::parse_any("13812345678").unwrap().kind(),
            IdentityKind::Phone
        );
        assert_eq!(
            Identifier::phone("13812345678").unwrap().national_phone(),
            Some("13812345678")
        );
    }
}
