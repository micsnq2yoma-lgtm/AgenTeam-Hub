/// A provider segment on the normalized job timeline. Transcript text must
/// never become part of an error or diagnostic.
pub struct Segment {
    pub text: String,
    pub start_ms: u64,
    pub end_ms: u64,
    pub speaker: Option<String>,
}

#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("transcription failed")]
pub struct InvalidSegments;

pub fn validate(mut segments: Vec<Segment>) -> Result<Vec<Segment>, InvalidSegments> {
    segments.retain(|s| !s.text.trim().is_empty());
    let mut active: Vec<&Segment> = Vec::new();
    let mut last = None;
    for s in &segments {
        let key = (s.start_ms, s.end_ms);
        if s.end_ms <= s.start_ms || last.is_some_and(|p| key < p) {
            return Err(InvalidSegments);
        }
        last = Some(key);
        active.retain(|prior| prior.end_ms > s.start_ms);
        for prior in &active {
            let distinct = prior
                .speaker
                .as_deref()
                .zip(s.speaker.as_deref())
                .is_some_and(|(a, b)| !a.trim().is_empty() && !b.trim().is_empty() && a != b);
            let intersection = prior.end_ms.min(s.end_ms) - s.start_ms;
            let shorter = (prior.end_ms - prior.start_ms).min(s.end_ms - s.start_ms);
            if !distinct && intersection > 500 && intersection > shorter / 2 {
                return Err(InvalidSegments);
            }
        }
        active.push(s);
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
