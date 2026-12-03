/// A provider segment on the normalized job timeline. Transcript text must
/// never become part of an error or diagnostic.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Segment {
    pub text: String,
    pub start_ms: u64,
    pub end_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speaker: Option<String>,
}

#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("transcription failed")]
pub struct InvalidSegments;

#[derive(Default)]
struct OverlapBounds {
    latest_end: u64,
    latest_start_for_prior_half: u64,
}

impl OverlapBounds {
    fn observe(&mut self, s: &Segment) {
        let half = (s.end_ms - s.start_ms) / 2;
        self.latest_end = self.latest_end.max(s.end_ms);
        self.latest_start_for_prior_half = self
            .latest_start_for_prior_half
            .max(s.end_ms.saturating_sub(half.max(500)));
    }

    fn conflicts(&self, s: &Segment) -> bool {
        let duration = s.end_ms - s.start_ms;
        // Either half may be the shorter one. Once starts are ordered, only
        // the greatest prior end and greatest prior end minus its threshold
        // matter. Saturating subtraction avoids overflow near u64::MAX.
        duration > 500
            && (self.latest_end.saturating_sub(s.start_ms) > (duration / 2).max(500)
                || self.latest_start_for_prior_half > s.start_ms)
    }
}

pub fn validate(mut segments: Vec<Segment>) -> Result<Vec<Segment>, InvalidSegments> {
    segments.retain(|s| !s.text.trim().is_empty());
    let mut all = OverlapBounds::default();
    let mut unknown = OverlapBounds::default();
    let mut speakers = std::collections::HashMap::<&str, OverlapBounds>::new();
    let mut last = None;
    for s in &segments {
        let key = (s.start_ms, s.end_ms);
        if s.end_ms <= s.start_ms || last.is_some_and(|p| key < p) {
            return Err(InvalidSegments);
        }
        last = Some(key);
        if let Some(id) = s.speaker.as_deref().filter(|id| !id.trim().is_empty()) {
            let same = speakers.entry(id).or_default();
            if same.conflicts(s) || unknown.conflicts(s) {
                return Err(InvalidSegments);
            }
            same.observe(s);
        } else {
            if all.conflicts(s) {
                return Err(InvalidSegments);
            }
            unknown.observe(s);
        }
        all.observe(s);
    }
    Ok(segments)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn seg(a: u64, b: u64, speaker: Option<&str>) -> Segment {
        Segment {
            text: "sample".into(),
            start_ms: a,
            end_ms: b,
            speaker: speaker.map(str::to_string),
        }
    }
    #[test]
    fn filter_before_validation_and_allow_empty() {
        let mut blank = seg(100, 0, None);
        blank.text = "　 ".into();
        assert!(validate(vec![blank]).unwrap().is_empty());
        assert!(validate(vec![seg(2, 2, None)]).is_err());
        assert!(validate(vec![seg(1, 100, None), seg(0, 1, None)]).is_err());
    }
    #[test]
    fn bounds_match_pairwise_overlap_at_duration_and_integer_boundaries() {
        for base in [0, u64::MAX - 5000] {
            for a in [1u64, 499, 500, 501, 999, 1000, 1001, 1500, 2000] {
                for b in [1, 500, 501, 999, 1000, 1001, 1500, 2000] {
                    for shift in [0, 1, 499, 500, 501, 749, 750, 999, 1000, 2000] {
                        if shift == 0 && b < a {
                            continue;
                        }
                        let overlap = a.min(shift + b).saturating_sub(shift);
                        let invalid = overlap > 500 && 2 * overlap > a.min(b);
                        let result = validate(vec![
                            seg(base, base + a, None),
                            seg(base + shift, base + shift + b, Some("speaker")),
                        ]);
                        assert_eq!(result.is_err(), invalid, "a={a} b={b} shift={shift}");
                    }
                }
            }
        }
    }

    #[test]
    fn overlap_uses_strict_thresholds_and_checks_nonadjacent_segments() {
        assert!(validate(vec![seg(0, 1000, None), seg(500, 1002, None)]).is_ok());
        assert!(validate(vec![seg(0, 2000, None), seg(1000, 3000, None)]).is_ok());
        assert!(validate(vec![seg(0, 2000, Some("a")), seg(4, 1800, Some("b"))]).is_ok());
        assert!(validate(vec![
            seg(0, 2000, Some("a")),
            seg(20, 100, Some("b")),
            seg(400, 1300, None)
        ])
        .is_err());
    }
}
