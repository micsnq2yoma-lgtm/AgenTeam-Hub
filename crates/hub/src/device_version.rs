//! Untrusted telemetry only. Never use this value to authorize a request.
use axum::http::{header::USER_AGENT, HeaderMap};

pub(crate) fn from_headers(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(USER_AGENT).iter();
    let ua = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    parse(ua)
}

fn parse(ua: &str) -> Option<&str> {
    if ua.len() > 512 || !ua.is_ascii() || ua.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    let version = ua
        .strip_prefix("AgenTeam/")
        .or_else(|| ua.strip_prefix("AgenTeam-Updater/"))?
        .split(' ')
        .next()?;
    // Accept prereleases but exclude build metadata and never store the UA tail.
    if version.len() > 32 || version.contains('+') {
        return None;
    }
    semver::Version::parse(version).ok()?;
    Some(version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_bounded_product_versions() {
        for value in [
            "0.0.0",
            "0.8.19",
            "1.2.3-rc.1",
            "1.0.0-alpha-2.0",
            "1.2.3-abcdefghijklmnopqrstuvwxyz",
        ] {
            for tail in ["", " (windows-x86_64)", " Other/1.0"] {
                assert_eq!(parse(&format!("AgenTeam/{value}{tail}")), Some(value));
                assert_eq!(
                    parse(&format!("AgenTeam-Updater/{value}{tail}")),
                    Some(value)
                );
            }
        }
        for value in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.2.03",
            "1.2.3-01",
            "1.2.3-x..y",
            "1.2.3-",
            "1.2.3+build",
            "1.2.3-abc_def",
            "1.2.3';",
            "1. 2.3",
            " 1.2.3",
            "1.2.3 (x)\n",
            "1.2.3\t",
            "1.2.3-abcdefghijklmnopqrstuvwxyz1",
        ] {
            assert_eq!(parse(&format!("AgenTeam/{value}")), None);
            assert_eq!(parse(&format!("AgenTeam-Updater/{value}")), None);
        }
        assert_eq!(parse("Other/1 AgenTeam/1.2.3"), None);
        assert_eq!(parse(&format!("AgenTeam/1.2.3 {}", "x".repeat(512))), None);
        let mut headers = HeaderMap::new();
        assert_eq!(from_headers(&headers), None);
        headers.append(USER_AGENT, "AgenTeam/1.2.3".parse().unwrap());
        headers.append(USER_AGENT, "AgenTeam/2.0.0".parse().unwrap());
        assert_eq!(from_headers(&headers), None);
    }
}
