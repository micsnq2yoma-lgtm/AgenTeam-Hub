//! Strict, fault-tolerant `User-Agent` parsing for AgenTeam desktop clients.
//!
//! Clients send `User-Agent: AgenTeam/<semver> (<platform>)` (for example
//! `AgenTeam/0.8.19 (windows-x86_64)`). Parsing is best-effort and never
//! rejects a request: missing, unrecognized, or malformed headers yield `None`.

use axum::http::{header, HeaderMap};

/// Prefix required for AgenTeam desktop client `User-Agent` headers.
pub const AGENTEAM_UA_PREFIX: &str = "AgenTeam/";

/// Maximum accepted length of the parsed `app_version` string.
pub const MAX_APP_VERSION_LEN: usize = 32;

/// Extract and validate the AgenTeam desktop version from an HTTP `HeaderMap`.
pub fn extract_app_version(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::USER_AGENT)?.to_str().ok()?;
    parse_agenteam_app_version(raw)
}

/// Parse an AgenTeam `User-Agent` header value and return the validated SemVer
/// version slice (for example `"0.8.19"` or `"0.8.19-beta.1"`).
///
/// Rules:
/// * Must start with `AgenTeam/`.
/// * The version token is delimited by an ASCII space `' '` (if followed by
///   platform metadata such as ` (windows-x86_64)`) or end-of-string.
/// * Any control character anywhere in the header value is rejected.
/// * The version token must be `1..=32` bytes, contain only `[0-9A-Za-z.-]`,
///   have a strict 3-part `MAJOR.MINOR.PATCH` core (non-negative integers
///   without leading zeroes), and an optional valid SemVer pre-release suffix.
pub fn parse_agenteam_app_version(user_agent: &str) -> Option<&str> {
    if user_agent.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    let rest = user_agent.strip_prefix(AGENTEAM_UA_PREFIX)?;
    let version = match rest.split_once(' ') {
        Some((ver, _tail)) => ver,
        None => rest,
    };
    if is_valid_app_version(version) {
        Some(version)
    } else {
        None
    }
}

/// Validate a parsed `app_version` token against our strict SemVer subset.
pub fn is_valid_app_version(version: &str) -> bool {
    if version.is_empty() || version.len() > MAX_APP_VERSION_LEN {
        return false;
    }
    if !version
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return false;
    }

    let (core, prerelease) = match version.split_once('-') {
        Some((c, pre)) => (c, Some(pre)),
        None => (version, None),
    };

    if !is_valid_core(core) {
        return false;
    }

    prerelease.is_none_or(is_valid_prerelease)
}

fn is_valid_core(core: &str) -> bool {
    let mut parts = core.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    let Some(patch) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    is_valid_numeric_ident(major)
        && is_valid_numeric_ident(minor)
        && is_valid_numeric_ident(patch)
}

fn is_valid_numeric_ident(part: &str) -> bool {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if part.len() > 1 && part.starts_with('0') {
        return false;
    }
    part.parse::<u64>().is_ok()
}

fn is_valid_prerelease(pre: &str) -> bool {
    if pre.is_empty() {
        return false;
    }
    for ident in pre.split('.') {
        if ident.is_empty() {
            return false;
        }
        let all_digits = ident.bytes().all(|b| b.is_ascii_digit());
        if all_digits && ident.len() > 1 && ident.starts_with('0') {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn parses_standard_and_prerelease_versions() {
        let cases = [
            ("AgenTeam/0.8.19", "0.8.19"),
            ("AgenTeam/0.8.19 (windows-x86_64)", "0.8.19"),
            ("AgenTeam/1.2.3 (macos-aarch64; darwin 24.0)", "1.2.3"),
            ("AgenTeam/0.8.20-beta.1 (windows-x86_64)", "0.8.20-beta.1"),
            ("AgenTeam/0.0.0-rc.0", "0.0.0-rc.0"),
            ("AgenTeam/10.20.30-alpha-1.2", "10.20.30-alpha-1.2"),
            (
                "AgenTeam/0.8.19-abcdefghijklmnopqrstuvwxy",
                "0.8.19-abcdefghijklmnopqrstuvwxy",
            ),
        ];
        for (ua, expected) in cases {
            assert_eq!(parse_agenteam_app_version(ua), Some(expected), "ua={ua}");
        }
    }

    #[test]
    fn rejects_missing_prefix_or_other_clients() {
        let cases = [
            "",
            "curl/8.7.1",
            "agenteam/0.8.19",
            "Mozilla/5.0 AgenTeam/0.8.19",
            " AgenTeam/0.8.19",
        ];
        for ua in cases {
            assert_eq!(parse_agenteam_app_version(ua), None, "ua={ua}");
        }
    }

    #[test]
    fn rejects_malformed_semver_and_dirty_inputs() {
        let cases = [
            // Missing or extra core segments
            "AgenTeam/",
            "AgenTeam/0.8",
            "AgenTeam/0.8.19.1",
            // Leading zeroes in numeric identifiers
            "AgenTeam/01.8.19",
            "AgenTeam/0.08.19",
            "AgenTeam/0.8.019",
            "AgenTeam/0.8.19-01",
            // Malformed prerelease
            "AgenTeam/0.8.19-",
            "AgenTeam/0.8.19-beta..1",
            "AgenTeam/0.8.19-.beta",
            // Disallowed characters (build metadata '+', injection, whitespace, control)
            "AgenTeam/0.8.19+build.1",
            "AgenTeam/0.8.19;DROP",
            "AgenTeam/0.8.19/extra",
            "AgenTeam/0.8.19\t(win)",
            "AgenTeam/0.8.19\r\nEvil: 1",
            "AgenTeam/0.8.19 (win\x00)",
            // Overlong (33 chars > MAX_APP_VERSION_LEN = 32)
            "AgenTeam/0.8.19-abcdefghijklmnopqrstuvwxyz",
        ];
        for ua in cases {
            assert_eq!(parse_agenteam_app_version(ua), None, "ua={ua:?}");
        }
    }

    #[test]
    fn extracts_from_header_map() {
        let mut headers = HeaderMap::new();
        assert_eq!(extract_app_version(&headers), None);

        headers.insert(
            header::USER_AGENT,
            HeaderValue::from_static("AgenTeam/0.8.19 (windows-x86_64)"),
        );
        assert_eq!(extract_app_version(&headers), Some("0.8.19"));

        headers.insert(
            header::USER_AGENT,
            HeaderValue::from_static("BadClient/1.0.0"),
        );
        assert_eq!(extract_app_version(&headers), None);

        headers.insert(
            header::USER_AGENT,
            HeaderValue::from_bytes(b"AgenTeam/0.8.19 (\xff)").unwrap(),
        );
        assert_eq!(extract_app_version(&headers), None);
    }
}
