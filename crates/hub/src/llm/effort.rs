//! Reasoning-effort ordering, policy enforcement and request rewriting.
//!
//! Anthropic Messages accepts `output_config.effort`. The gateway supports the
//! five levels below (low < medium < high < xhigh < max) and may hide the field
//! from end users or clamp out-of-policy values without breaking older clients.

use serde_json::Value;

/// Canonical ascending order of reasoning effort levels.
pub const LEVELS: [&str; 5] = ["low", "medium", "high", "xhigh", "max"];

/// Rank of a canonical level (`low` = 0 … `max` = 4).
pub fn rank(level: &str) -> Option<usize> {
    LEVELS.iter().position(|l| *l == level)
}

/// Validate a non-empty subset and return it deduplicated in canonical order.
pub fn canonical_subset(input: &[String]) -> Option<Vec<String>> {
    if input.is_empty() {
        return None;
    }
    let mut seen = [false; LEVELS.len()];
    for item in input {
        seen[rank(item)?] = true;
    }
    Some(
        LEVELS
            .iter()
            .enumerate()
            .filter(|(i, _)| seen[*i])
            .map(|(_, level)| (*level).to_string())
            .collect(),
    )
}

/// Highest allowed level not above `requested`; when `requested` is below the
/// lowest allowed level (or unknown), the lowest allowed level is chosen.
/// Never escalates above `requested`.
pub fn clamp(requested: &str, allowed: &[String]) -> Option<String> {
    let allowed = canonical_subset(allowed)?;
    match rank(requested) {
        Some(want) => allowed
            .iter()
            .rev()
            .find(|level| rank(level).is_some_and(|r| r <= want))
            .cloned()
            .or_else(|| allowed.first().cloned()),
        None => allowed.first().cloned(),
    }
}

fn set_effort(payload: &mut Value, level: &str) -> bool {
    if payload
        .get("output_config")
        .and_then(|c| c.get("effort"))
        .and_then(Value::as_str)
        == Some(level)
    {
        return false;
    }
    match payload.get_mut("output_config") {
        Some(Value::Object(map)) => {
            map.insert("effort".into(), Value::String(level.into()));
        }
        _ => {
            payload["output_config"] = serde_json::json!({"effort": level});
        }
    }
    true
}

fn remove_effort(payload: &mut Value) -> bool {
    let Some(Value::Object(map)) = payload.get_mut("output_config") else {
        return false;
    };
    let removed = map.remove("effort").is_some();
    if removed && map.is_empty() {
        if let Some(root) = payload.as_object_mut() {
            root.remove("output_config");
        }
    }
    removed
}

/// Apply the effective policy to a request payload in place.
///
/// * `hide == true`: client effort is ignored. A configured `default` is forced;
///   otherwise the client effort is stripped and an empty `output_config` is
///   removed.
/// * `hide == false` with a configured allowed subset: an out-of-policy client
///   effort is clamped (never rejected, never escalated above the request).
///
/// Returns `true` when the payload was modified.
pub fn enforce(
    payload: &mut Value,
    hide: bool,
    allowed: Option<&[String]>,
    default: Option<&str>,
) -> bool {
    if hide {
        return match default {
            Some(level) => set_effort(payload, level),
            None => remove_effort(payload),
        };
    }
    let Some(allowed) = allowed.and_then(canonical_subset) else {
        return false;
    };
    let Some(effort) = payload.get("output_config").and_then(|c| c.get("effort")) else {
        return false;
    };
    if let Some(current) = effort.as_str() {
        if allowed.iter().any(|a| a == current) {
            return false;
        }
        return match clamp(current, &allowed) {
            Some(level) => set_effort(payload, &level),
            None => false,
        };
    }
    // Non-string effort values are treated as out of policy.
    match allowed.first() {
        Some(level) => set_effort(payload, level),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn clamps_without_escalating() {
        let allowed = v(&["medium", "low"]);
        assert_eq!(clamp("high", &allowed).as_deref(), Some("medium"));
        assert_eq!(clamp("max", &allowed).as_deref(), Some("medium"));
        assert_eq!(clamp("low", &allowed).as_deref(), Some("low"));
        assert_eq!(clamp("medium", &allowed).as_deref(), Some("medium"));
        assert_eq!(canonical_subset(&allowed).unwrap(), v(&["low", "medium"]));
    }

    #[test]
    fn requested_below_lowest_uses_lowest_allowed() {
        let allowed = v(&["high", "max"]);
        assert_eq!(clamp("low", &allowed).as_deref(), Some("high"));
        assert_eq!(clamp("medium", &allowed).as_deref(), Some("high"));
    }

    #[test]
    fn reject_invalid_and_empty_subsets() {
        assert!(canonical_subset(&[]).is_none());
        assert!(canonical_subset(&v(&["low", "turbo"])).is_none());
    }

    #[test]
    fn hidden_forces_default_or_strips_client_effort() {
        let mut body = json!({"model": "m", "output_config": {"effort": "max", "format": "json"}});
        assert!(enforce(&mut body, true, None, Some("medium")));
        assert_eq!(body["output_config"]["effort"], "medium");
        assert_eq!(body["output_config"]["format"], "json");

        let mut body = json!({"model": "m", "output_config": {"effort": "max"}});
        assert!(enforce(&mut body, true, None, None));
        assert!(body.get("output_config").is_none());

        let mut body = json!({"model": "m", "output_config": {"effort": "max", "format": "json"}});
        assert!(enforce(&mut body, true, None, None));
        assert!(body["output_config"].get("effort").is_none());
        assert_eq!(body["output_config"]["format"], "json");

        // No client effort and a forced default still writes the field.
        let mut body = json!({"model": "m"});
        assert!(enforce(&mut body, true, None, Some("low")));
        assert_eq!(body["output_config"]["effort"], "low");

        // Absent client effort with no default is untouched.
        let mut body = json!({"model": "m"});
        assert!(!enforce(&mut body, true, None, None));
        assert_eq!(body, json!({"model": "m"}));
    }

    #[test]
    fn clamps_out_of_policy_effort_and_keeps_valid() {
        let allowed = v(&["low", "medium"]);
        let mut body = json!({"model": "m", "output_config": {"effort": "max"}});
        assert!(enforce(&mut body, false, Some(&allowed), None));
        assert_eq!(body["output_config"]["effort"], "medium");

        let mut body = json!({"model": "m", "output_config": {"effort": "low"}});
        assert!(!enforce(&mut body, false, Some(&allowed), None));
        assert_eq!(body["output_config"]["effort"], "low");

        // Unrestricted keeps any client effort untouched.
        let mut body = json!({"model": "m", "output_config": {"effort": "xhigh"}});
        assert!(!enforce(&mut body, false, None, None));
        assert_eq!(body["output_config"]["effort"], "xhigh");
    }
}
