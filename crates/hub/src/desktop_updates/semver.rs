//! Strict 3-part numeric SemVer (`MAJOR.MINOR.PATCH`) used by the developer
//! desktop beta channel. Pre-release suffixes, build metadata, whitespace and
//! leading zeros are rejected; versions are compared as numeric tuples.

use std::fmt;

/// Parsed strict three-part numeric version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct StrictVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl fmt::Display for StrictVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

fn parse_component(part: &str) -> Option<u64> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if part.len() > 1 && part.starts_with('0') {
        return None;
    }
    part.parse::<u64>().ok()
}

/// Parse a strict `MAJOR.MINOR.PATCH` numeric version.
pub fn parse_strict_version(input: &str) -> Option<StrictVersion> {
    let mut parts = input.split('.');
    let major = parse_component(parts.next()?)?;
    let minor = parse_component(parts.next()?)?;
    let patch = parse_component(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some(StrictVersion {
        major,
        minor,
        patch,
    })
}

pub fn is_strict_version(input: &str) -> bool {
    parse_strict_version(input).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_strict_numeric_versions() {
        assert_eq!(
            parse_strict_version("0.8.16"),
            Some(StrictVersion {
                major: 0,
                minor: 8,
                patch: 16
            })
        );
        assert_eq!(
            parse_strict_version("12.0.0"),
            Some(StrictVersion {
                major: 12,
                minor: 0,
                patch: 0
            })
        );
        assert!(is_strict_version("0.0.0"));
    }

    #[test]
    fn rejects_non_strict_versions() {
        for bad in [
            "",
            "0.8",
            "0.8.16.1",
            "0.8.16-beta.1",
            "0.8.16+build.1",
            "00.8.16",
            "0.08.16",
            "0.8.016",
            " 0.8.16",
            "0.8.16 ",
            "v0.8.16",
            "0.8.-1",
            "0.8.a",
            "١.٢.٣",
            "999999999999999999999999999999.0.0",
        ] {
            assert!(parse_strict_version(bad).is_none(), "accepted {bad:?}");
        }
    }

    #[test]
    fn orders_versions_numerically() {
        let v = |s: &str| parse_strict_version(s).unwrap();
        assert!(v("0.8.9") < v("0.8.10"));
        assert!(v("0.9.0") < v("0.10.0"));
        assert!(v("0.8.16") < v("0.8.17"));
        assert_eq!(v("1.2.3"), v("1.2.3"));
    }
}
