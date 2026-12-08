//! Token accounting for proxied Anthropic-protocol responses.
//!
//! The proxy never stores message content. A small line-buffered tap watches the
//! SSE `data:` frames in flight, keeps only the four integer usage fields and
//! throws the rest away, so a 16 MiB request costs a few hundred bytes of buffer.
//!
//! DeepSeek reports placeholder totals in `message_start` and the authoritative
//! values in the final `message_delta`, so every present field of the later frame
//! overwrites the earlier estimate.

use serde::Deserialize;

use crate::store::llm::LlmPrices;

/// Largest line the tap will buffer. Usage frames are a few hundred bytes; a
/// longer line is content we do not need, and keeping it would defeat the
/// zero-retention goal.
const MAX_LINE_BYTES: usize = 16 * 1024;

/// Approximate bytes per token used for the abort estimate. Deliberately
/// conservative (fewer bytes per token = more tokens billed).
const BYTES_PER_INPUT_TOKEN: f64 = 3.5;
const BYTES_PER_OUTPUT_TOKEN: f64 = 3.0;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TokenUsage {
    pub input_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
    pub output_tokens: i64,
}

impl TokenUsage {
    pub fn is_empty(&self) -> bool {
        self.input_tokens == 0
            && self.cache_read_tokens == 0
            && self.cache_write_tokens == 0
            && self.output_tokens == 0
    }

    fn merge(&mut self, other: &RawUsage) {
        if let Some(v) = other.input_tokens {
            self.input_tokens = v;
        }
        if let Some(v) = other.cache_read_input_tokens {
            self.cache_read_tokens = v;
        }
        if let Some(v) = other.cache_creation_input_tokens {
            self.cache_write_tokens = v;
        }
        if let Some(v) = other.output_tokens {
            self.output_tokens = v;
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
struct RawUsage {
    input_tokens: Option<i64>,
    cache_read_input_tokens: Option<i64>,
    cache_creation_input_tokens: Option<i64>,
    output_tokens: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct Frame {
    #[serde(rename = "type")]
    kind: Option<String>,
    message: Option<MessageBody>,
    usage: Option<RawUsage>,
}

#[derive(Debug, Deserialize)]
struct MessageBody {
    usage: Option<RawUsage>,
}

/// Convert token counts to micro-CNY, rounding up so a request never bills zero
/// when it consumed something.
pub fn cost_micro(tokens: &TokenUsage, prices: &LlmPrices) -> i64 {
    let micro = i128::from(tokens.input_tokens.max(0)) * i128::from(prices.input_per_1m_micro)
        + i128::from(tokens.cache_read_tokens.max(0)) * i128::from(prices.cache_read_per_1m_micro)
        + i128::from(tokens.cache_write_tokens.max(0))
            * i128::from(prices.cache_write_per_1m_micro)
        + i128::from(tokens.output_tokens.max(0)) * i128::from(prices.output_per_1m_micro);
    if micro <= 0 {
        return 0;
    }
    let cost = (micro + 999_999) / 1_000_000;
    i64::try_from(cost).unwrap_or(i64::MAX)
}

/// Conservative usage estimate for a stream that ended without a final usage
/// frame (client disconnect, upstream stall, member removed mid-generation).
pub fn estimate_aborted(
    request_body_bytes: usize,
    emitted_delta_bytes: u64,
    observed: TokenUsage,
) -> TokenUsage {
    let mut usage = observed;
    if usage.input_tokens == 0 && usage.cache_read_tokens == 0 {
        usage.input_tokens = ceil_div(request_body_bytes as f64, BYTES_PER_INPUT_TOKEN);
    }
    if usage.output_tokens == 0 {
        usage.output_tokens = ceil_div(emitted_delta_bytes as f64, BYTES_PER_OUTPUT_TOKEN);
    }
    usage
}

fn ceil_div(value: f64, divisor: f64) -> i64 {
    let tokens = (value / divisor).ceil();
    if tokens.is_finite() && tokens > 0.0 {
        tokens as i64
    } else {
        0
    }
}

/// Parse the `usage` object of a non-streaming Anthropic response body.
pub fn usage_from_body(body: &[u8]) -> Option<TokenUsage> {
    #[derive(Deserialize)]
    struct Body {
        usage: Option<RawUsage>,
    }
    let body: Body = serde_json::from_slice(body).ok()?;
    let mut usage = TokenUsage::default();
    usage.merge(&body.usage?);
    Some(usage)
}

/// Streaming tap. Feed it upstream chunks; ask it for the authoritative usage
/// when the stream completes.
#[derive(Default)]
pub struct SseUsageTap {
    pending: Vec<u8>,
    usage: TokenUsage,
    saw_usage: bool,
    /// Bytes of assistant content forwarded to the client (abort estimate only).
    emitted_delta_bytes: u64,
}

impl SseUsageTap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, chunk: &[u8]) {
        self.pending.extend_from_slice(chunk);
        while let Some(newline) = self.pending.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=newline).collect();
            self.handle_line(&line);
        }
        if self.pending.len() > MAX_LINE_BYTES {
            // A single frame larger than our buffer cannot be a usage frame; drop
            // it rather than growing without bound.
            self.pending.clear();
        }
    }

    fn handle_line(&mut self, line: &[u8]) {
        let trimmed = trim_ascii(line);
        let Some(payload) = trimmed.strip_prefix(b"data:") else {
            return;
        };
        let payload = trim_ascii(payload);
        if payload.is_empty() || payload == b"[DONE]" {
            return;
        }
        let Ok(frame) = serde_json::from_slice::<Frame>(payload) else {
            return;
        };
        match frame.kind.as_deref() {
            Some("message_start") => {
                if let Some(usage) = frame.message.and_then(|m| m.usage) {
                    self.usage.merge(&usage);
                    self.saw_usage = true;
                }
            }
            Some("message_delta") => {
                if let Some(usage) = frame.usage {
                    self.usage.merge(&usage);
                    self.saw_usage = true;
                }
            }
            Some("message_stop") | Some("ping") => {}
            _ => {
                // Content deltas: count bytes only, never keep them.
                self.emitted_delta_bytes += line.len() as u64;
            }
        }
    }

    pub fn usage(&self) -> TokenUsage {
        self.usage
    }

    /// True when an authoritative usage frame arrived.
    pub fn saw_usage(&self) -> bool {
        self.saw_usage
    }

    pub fn emitted_delta_bytes(&self) -> u64 {
        self.emitted_delta_bytes
    }
}

fn trim_ascii(mut value: &[u8]) -> &[u8] {
    while value.first().is_some_and(|b| b.is_ascii_whitespace()) {
        value = &value[1..];
    }
    while value.last().is_some_and(|b| b.is_ascii_whitespace()) {
        value = &value[..value.len() - 1];
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prices() -> LlmPrices {
        LlmPrices {
            input_per_1m_micro: 2_000_000,
            cache_read_per_1m_micro: 200_000,
            cache_write_per_1m_micro: 2_000_000,
            output_per_1m_micro: 8_000_000,
        }
    }

    #[test]
    fn costs_are_ceiled_micro_cny() {
        let usage = TokenUsage {
            input_tokens: 1_000_000,
            cache_read_tokens: 1_000_000,
            cache_write_tokens: 0,
            output_tokens: 500_000,
        };
        // 2.00 + 0.20 + 4.00 = ¥6.20 => 6_200_000 micro
        assert_eq!(cost_micro(&usage, &prices()), 6_200_000);
        assert_eq!(
            cost_micro(
                &TokenUsage {
                    input_tokens: 1,
                    ..Default::default()
                },
                &prices()
            ),
            2
        );
        assert_eq!(cost_micro(&TokenUsage::default(), &prices()), 0);
    }

    #[test]
    fn tap_prefers_message_delta_over_placeholder() {
        let mut tap = SseUsageTap::new();
        tap.feed(b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\n");
        tap.feed(b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n");
        tap.feed(b"data: {\"type\":\"message_delta\",\"usage\":{\"input_tokens\":1200,\"cache_read_input_tokens\":800,\"cache_creation_input_tokens\":0,\"output_tokens\":42}}\n\n");
        assert!(tap.saw_usage());
        assert_eq!(
            tap.usage(),
            TokenUsage {
                input_tokens: 1200,
                cache_read_tokens: 800,
                cache_write_tokens: 0,
                output_tokens: 42,
            }
        );
        assert!(tap.emitted_delta_bytes() > 0);
    }

    #[test]
    fn tap_survives_chunk_splits_and_ignores_huge_lines() {
        let mut tap = SseUsageTap::new();
        tap.feed(b"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":7}}\n");
        assert_eq!(tap.usage().output_tokens, 7);
        let mut huge = vec![b'x'; MAX_LINE_BYTES + 10];
        huge.push(b'\n');
        tap.feed(&huge);
        tap.feed(b"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":9}}\n");
        assert_eq!(tap.usage().output_tokens, 9);
    }

    #[test]
    fn abort_estimate_counts_bytes_never_zero() {
        let estimated = estimate_aborted(3500, 3000, TokenUsage::default());
        assert_eq!(estimated.input_tokens, 1000);
        assert_eq!(estimated.output_tokens, 1000);
        let kept = estimate_aborted(
            3500,
            3000,
            TokenUsage {
                input_tokens: 500,
                output_tokens: 0,
                ..Default::default()
            },
        );
        assert_eq!(kept.input_tokens, 500);
        assert_eq!(kept.output_tokens, 1000);
    }

    #[test]
    fn non_stream_body_usage_is_read() {
        let body = br#"{"id":"x","usage":{"input_tokens":11,"cache_read_input_tokens":22,"output_tokens":33}}"#;
        let usage = usage_from_body(body).expect("usage present");
        assert_eq!(usage.input_tokens, 11);
        assert_eq!(usage.cache_read_tokens, 22);
        assert_eq!(usage.output_tokens, 33);
        assert!(usage_from_body(b"{}").is_none());
    }
}
