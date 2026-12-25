//! The zero-retention streaming proxy for `POST /v1/orgs/{slug}/llm/anthropic/v1/messages`.
//!
//! Request body: hashed, shallowly inspected for `model`/`max_tokens`/`stream`
//! and rewritten only for a bound alias or an enforced output cap. Response body: forwarded chunk for chunk, with a
//! side tap that keeps only four integers for billing.
//!
//! Every exit path settles the ledger once:
//! * completed stream or non-stream body -> `exact` with authoritative usage;
//! * client disconnect, idle stall or member removal -> the upstream connection is
//!   dropped immediately and the request is billed from emitted bytes
//!   (`aborted_estimated`);
//! * upstream error before any usable output -> `upstream_error`, no charge.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use futures_util::{stream, Stream, StreamExt};
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::service::AuthContext;
use crate::store::gateway::Route;
use crate::store::llm::{
    HybridFailoverMode, LlmModelRow, LlmPolicy, LlmPrices, LlmUsageRecord, LlmUsageTotals,
    SettlementKind,
};
use crate::store::Store;

use super::error::LlmError;
use super::gzip::{self, GzipError};
use super::pop::{self, PopHeaders};
use super::runtime::{AdmissionError, StreamPermit};
use super::service::{shanghai_day, LlmGateway};
use super::usage::{cost_micro, estimate_aborted, usage_from_body, SseUsageTap, TokenUsage};

// Reserve both wire and decoded ceilings before reading an untrusted body.
const BODY_BUDGET: usize = 256 * 1024 * 1024;
static BODY_BYTES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(BODY_BUDGET);
pub(super) fn reserve_body(
    limit: usize,
) -> Result<tokio::sync::SemaphorePermit<'static>, LlmError> {
    let bytes = u32::try_from(limit).map_err(|_| LlmError::unavailable())?;
    BODY_BYTES
        .try_acquire_many(bytes)
        .map_err(|_| LlmError::unavailable())
}

#[test]
fn concurrent_requests_cannot_exceed_body_budget() {
    let permits: Vec<_> = (0..16)
        .map(|_| reserve_body(16 * 1024 * 1024).unwrap())
        .collect();
    assert_eq!(
        reserve_body(1).unwrap_err().status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(permits);
    assert_eq!(BODY_BYTES.available_permits(), BODY_BUDGET);
}

const DEFAULT_ANTHROPIC_VERSION: &str = "2023-06-01";
/// Status recorded when the client closed the connection mid-stream.
const STATUS_CLIENT_CLOSED: u16 = 499;

/// Fields the gateway needs from the request body. Everything else is opaque and
/// is forwarded untouched.
#[derive(Debug, Deserialize)]
struct MessagesProbe {
    model: Option<String>,
    max_tokens: Option<i64>,
    stream: Option<bool>,
}

/// Proxy one `/v1/messages` call.
pub async fn forward(
    gateway: &LlmGateway,
    ctx: &AuthContext,
    slug: &str,
    headers: &HeaderMap,
    body: Bytes,
) -> Result<Response, LlmError> {
    let store = gateway.store().clone();
    let now = gateway.clock().now();

    let org = store
        .llm_member_org(ctx.user_id, slug)
        .await
        .map_err(LlmError::internal)?
        .ok_or_else(LlmError::not_a_member)?;
    let policy = store
        .llm_get_policy(org.team_id)
        .await
        .map_err(LlmError::internal)?;

    verify_pop(
        gateway,
        ctx,
        slug,
        headers,
        &body,
        now,
        policy.require_device_pop,
    )
    .await?;

    // Decompress only AFTER PoP verification succeeds on the raw wire bytes so
    // unauthenticated callers can never trigger decompression work or gzip-bomb
    // probing.
    let body = decode_request_body(headers, body, gateway.settings().max_body_bytes)?;

    let probe: MessagesProbe = serde_json::from_slice(&body)
        .map_err(|_| LlmError::invalid_request("Request body must be a JSON object"))?;
    let Some(model_id) = probe.model.as_deref() else {
        return Err(LlmError::model_not_allowed());
    };
    let routes = store
        .llm_routes(org.team_id, model_id)
        .await
        .map_err(LlmError::internal)?;
    let Some(primary) = routes.first() else {
        return Err(LlmError::model_not_allowed());
    };
    if primary.model.protocol != "anthropic" {
        return Err(LlmError::model_not_allowed());
    }
    if let Some(max_tokens) = probe.max_tokens {
        if max_tokens <= 0 || max_tokens > i64::from(primary.model.max_output_tokens) {
            return Err(LlmError::invalid_request(format!(
                "max_tokens must be between 1 and {}",
                primary.model.max_output_tokens
            )));
        }
    }
    let failover_enabled = policy.hybrid_failover_mode == HybridFailoverMode::FailoverToBackup;
    let mut candidates: Vec<Route> = Vec::new();
    for route in routes {
        if route.model.protocol != "anthropic" {
            continue;
        }
        if candidates
            .iter()
            .any(|r| r.model.upstream_id == route.model.upstream_id)
        {
            continue;
        }
        candidates.push(route);
        if !failover_enabled || candidates.len() == 2 {
            break;
        }
    }
    if candidates.is_empty() {
        return Err(LlmError::model_not_allowed());
    }

    let day = shanghai_day(now);
    let permit = gateway
        .runtime()
        .admit(
            org.team_id,
            ctx.user_id,
            policy.member_max_concurrent,
            policy.member_rpm_limit,
            Instant::now(),
        )
        .map_err(|err| match err {
            AdmissionError::ConcurrencyExceeded => LlmError::concurrency_exceeded(),
            AdmissionError::RateLimited {
                retry_after_seconds,
            } => LlmError::rate_limited(retry_after_seconds),
        })?;

    // Register before rechecking so a revocation cannot slip between the
    // membership lookup and registration of the cancellation token.
    permit.bind_device(ctx.device_id);
    if store
        .llm_member_org(ctx.user_id, slug)
        .await
        .map_err(LlmError::internal)?
        .is_none_or(|m| m.team_id != org.team_id)
        || store
            .get_user(ctx.user_id)
            .await
            .map_err(LlmError::internal)?
            .is_none_or(|u| u.disabled_at.is_some())
        || !store
            .get_device(ctx.device_id)
            .await
            .map_err(LlmError::internal)?
            .is_some_and(|d| d.revoked_at.is_none() && d.user_id == ctx.user_id)
    {
        return Err(LlmError::not_a_member());
    }

    let base_payload: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|_| LlmError::invalid_request("Invalid Messages payload"))?;
    // No separately billed server tools or multi-sample generation on flat token cards.
    if base_payload.get("n").is_some()
        || base_payload.get("mcp_servers").is_some()
        || base_payload["tools"].as_array().is_some_and(|tools| {
            tools
                .iter()
                .any(|t| t["type"].as_str().is_some_and(|kind| kind != "custom"))
        })
    {
        return Err(LlmError::invalid_request("Unsupported metered capability"));
    }

    let token = permit.token();
    let last_index = candidates.len() - 1;
    for (index, route) in candidates.into_iter().enumerate() {
        let has_backup = index < last_index;
        let upstream = &route.upstream;
        let api_key = gateway
            .master()
            .decrypt(
                upstream.team_id,
                &upstream.vendor,
                upstream.key_version,
                &upstream.key_nonce,
                &upstream.encrypted_api_key,
            )
            .map_err(|err| {
                tracing::error!(team_id = %org.team_id, error = %err, "upstream key unavailable");
                LlmError::upstream_unavailable()
            })?;

        let route_cap = route.model.max_output_tokens;
        let requested = probe
            .max_tokens
            .map_or(route_cap, |v| (v as i32).min(route_cap));
        let mut payload = base_payload.clone();
        let effort_changed = enforce_effort(&mut payload, &route.model, &policy);
        let hold = store
            .llm_reserve(&crate::store::gateway::Admission {
                route: &route,
                user: ctx.user_id,
                day,
                policy: policy.clone(),
                requested,
                body_bytes: body.len(),
            })
            .await
            .map_err(LlmError::internal)?
            .map_err(LlmError::quota_exceeded)?;
        let clamped = hold.tokens < requested;
        let beyond_cap = probe.max_tokens.is_some_and(|v| v > i64::from(route_cap));
        let attempt_body = if effort_changed
            || clamped
            || beyond_cap
            || route.target != model_id
            || probe.max_tokens.is_none()
        {
            rewrite(&mut payload, &route.target, hold.tokens)?
        } else {
            body.clone()
        };
        drop(payload);
        let settlement = Settlement::new(
            store.clone(),
            SettleBase {
                intent: hold.id,
                team_id: org.team_id,
                user_id: ctx.user_id,
                device_id: ctx.device_id,
                model_id: route.model.model_id.clone(),
                usage_day: day,
                stream: probe.stream.unwrap_or(false),
            },
            route.model.prices,
            attempt_body.len(),
        );

        let url = format!("{}/v1/messages", upstream.base_url.trim_end_matches('/'));
        let request = gateway
            .client()
            .post(url)
            .header(header::CONTENT_TYPE, "application/json")
            .header(
                "anthropic-version",
                client_header(headers, "anthropic-version").unwrap_or(DEFAULT_ANTHROPIC_VERSION),
            )
            .bearer_auth(api_key.as_str())
            .body(attempt_body);
        let sent = tokio::select! {
            biased;
            _ = token.cancelled() => {
                settlement.interrupt(STATUS_CLIENT_CLOSED);
                return Err(LlmError::not_a_member());
            }
            result = request.send() => result,
        };
        let response = match sent {
            Ok(response) => response,
            Err(err) => {
                tracing::warn!(error = %err, "llm upstream request failed");
                settlement.fail(StatusCode::BAD_GATEWAY.as_u16());
                if has_backup {
                    settlement.settle_now().await;
                    continue;
                }
                return Err(LlmError::upstream_unavailable());
            }
        };
        let status = response.status();
        if !status.is_success() {
            // Never log or forward the upstream body: it may echo prompt fragments.
            tracing::warn!(
                status = status.as_u16(),
                "llm upstream rejected the request"
            );
            settlement.fail(status.as_u16());
            let recoverable = matches!(
                status,
                StatusCode::TOO_MANY_REQUESTS
                    | StatusCode::BAD_GATEWAY
                    | StatusCode::SERVICE_UNAVAILABLE
                    | StatusCode::GATEWAY_TIMEOUT
            );
            if recoverable && has_backup {
                settlement.settle_now().await;
                continue;
            }
            return Err(upstream_status_error(status));
        }

        let mut result = if is_event_stream(&response) {
            stream_response(gateway, response, settlement, permit, status.as_u16())
        } else {
            let result = tokio::select! {
                biased;
                _ = token.cancelled() => {
                    settlement.interrupt(STATUS_CLIENT_CLOSED);
                    return Err(LlmError::not_a_member());
                }
                result = response.bytes() => result,
            };
            let bytes = match result {
                Ok(bytes) => bytes,
                Err(err) => {
                    tracing::warn!(error = %err, "llm upstream body read failed");
                    settlement.interrupt(StatusCode::BAD_GATEWAY.as_u16());
                    return Err(LlmError::upstream_unavailable());
                }
            };
            if let Some(usage) = usage_from_body(&bytes).filter(|u| !u.is_empty()) {
                settlement.set_usage(usage, true);
            }
            settlement.complete(status.as_u16());
            let mut out = Response::new(Body::from(bytes));
            out.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            out.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            drop(permit);
            out
        };
        if clamped {
            result
                .headers_mut()
                .insert("x-hub-max-tokens-clamped", HeaderValue::from(hold.tokens));
        }
        return Ok(result);
    }
    Err(LlmError::upstream_unavailable())
}

fn enforce_effort(
    payload: &mut serde_json::Value,
    model: &LlmModelRow,
    policy: &LlmPolicy,
) -> bool {
    let hide = model
        .hide_reasoning_effort
        .unwrap_or(policy.hide_reasoning_effort);
    let allowed = model
        .allowed_reasoning_efforts
        .as_deref()
        .or(policy.allowed_reasoning_efforts.as_deref());
    let default = model
        .default_reasoning_effort
        .as_deref()
        .or(policy.default_reasoning_effort.as_deref());
    super::effort::enforce(payload, hide, allowed, default)
}

fn upstream_status_error(status: StatusCode) -> LlmError {
    if status == StatusCode::TOO_MANY_REQUESTS {
        LlmError::upstream_rate_limited()
    } else if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        LlmError::new(
            StatusCode::BAD_GATEWAY,
            "upstream_auth_error",
            "Model provider authentication or authorization failed",
        )
    } else if status.is_client_error() {
        LlmError::invalid_request("The model provider rejected the request")
    } else {
        LlmError::upstream_unavailable()
    }
}

fn rewrite(json: &mut serde_json::Value, target: &str, tokens: i32) -> Result<Bytes, LlmError> {
    json["model"] = target.into();
    json["max_tokens"] = tokens.into();
    Ok(Bytes::from(
        serde_json::to_vec(json).map_err(LlmError::internal)?,
    ))
}

#[test]
fn rewrites_alias_and_cap_without_touching_nested_model() {
    let mut json =
        serde_json::json!({"model":"public","max_tokens":4096,"messages":[{"model":"nested"}]});
    let bytes = rewrite(&mut json, "vendor/remote", 300).unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
        serde_json::json!({"model":"vendor/remote","max_tokens":300,"messages":[{"model":"nested"}]})
    );
}

fn is_event_stream(response: &reqwest::Response) -> bool {
    response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("text/event-stream"))
}

fn client_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// Inspect `Content-Encoding` and, when `gzip`, inflate the verified wire bytes
/// under the gateway's strict decoded-size ceiling (`16 MiB` by default).
///
/// Missing or `identity` encodings pass through untouched (zero copy) to remain
/// 100% compatible with older clients. Any unknown or multi-layer encoding is
/// rejected with `415 Unsupported Media Type`.
fn decode_request_body(
    headers: &HeaderMap,
    wire_body: Bytes,
    max_decoded_bytes: usize,
) -> Result<Bytes, LlmError> {
    let mut encodings = Vec::new();
    for raw in headers.get_all(header::CONTENT_ENCODING) {
        let value = raw
            .to_str()
            .map_err(|_| LlmError::unsupported_media_type())?;
        for part in value.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                encodings.push(trimmed.to_ascii_lowercase());
            }
        }
    }

    match encodings.as_slice() {
        [] => Ok(wire_body),
        [enc] if enc == "identity" => Ok(wire_body),
        [enc] if enc == "gzip" => {
            let decoded =
                gzip::gunzip_bounded(&wire_body, max_decoded_bytes).map_err(|err| match err {
                    GzipError::TooLarge => LlmError::payload_too_large(),
                    GzipError::Invalid(_) => LlmError::invalid_request("Invalid gzip request body"),
                })?;
            Ok(Bytes::from(decoded))
        }
        _ => Err(LlmError::unsupported_media_type()),
    }
}

// ------------------------------------------------------------------------ PoP

#[allow(clippy::too_many_arguments)]
async fn verify_pop(
    gateway: &LlmGateway,
    ctx: &AuthContext,
    slug: &str,
    headers: &HeaderMap,
    body: &[u8],
    now: chrono::DateTime<chrono::Utc>,
    require_pop: bool,
) -> Result<(), LlmError> {
    let pubkey = gateway
        .store()
        .llm_device_pubkey(ctx.user_id, ctx.device_id)
        .await
        .map_err(LlmError::internal)?;
    let timestamp = client_header(headers, "x-hub-timestamp");
    let nonce = client_header(headers, "x-hub-nonce");
    let digest = client_header(headers, "x-hub-body-sha256");
    let signature = client_header(headers, "x-hub-device-sig");
    let Some(pubkey) = pubkey else {
        // No key registered for this device. Only a team that explicitly turned
        // `require_device_pop` off may proceed unsigned.
        return if require_pop {
            Err(LlmError::device_pop_invalid())
        } else {
            Ok(())
        };
    };
    let (Some(timestamp), Some(nonce), Some(digest), Some(signature)) =
        (timestamp, nonce, digest, signature)
    else {
        return Err(LlmError::device_pop_invalid());
    };
    let headers = PopHeaders {
        timestamp,
        nonce,
        body_sha256: digest,
        signature,
    };
    pop::check_envelope(&headers, body, now.timestamp())
        .map_err(|_| LlmError::device_pop_invalid())?;
    let path = format!("/v1/orgs/{slug}/llm/anthropic/v1/messages");
    let canonical = pop::canonical_string(
        "POST",
        &path,
        headers.timestamp,
        headers.nonce,
        headers.body_sha256,
    );
    pop::verify_signature(&pubkey, &canonical, headers.signature)
        .map_err(|_| LlmError::device_pop_invalid())?;
    let replay_key = format!("{}:{}", ctx.device_id, headers.nonce);
    if !gateway.runtime().remember_nonce(replay_key, Instant::now()) {
        return Err(LlmError::device_pop_invalid());
    }
    Ok(())
}

// ------------------------------------------------------------------ settlement

/// Immutable fields of the ledger row, filled before the upstream call.
struct SettleBase {
    intent: Uuid,
    team_id: Uuid,
    user_id: Uuid,
    device_id: Uuid,
    model_id: String,
    usage_day: chrono::NaiveDate,
    stream: bool,
}

struct SettlementState {
    usage: TokenUsage,
    exact: bool,
    failed: bool,
    status: u16,
    tap: SseUsageTap,
    settled: bool,
}

/// Settles one request exactly once. The ledger write is spawned from `Drop` so
/// a client disconnect — which drops the response body mid-flight — is still
/// billed without blocking the reactor.
pub struct Settlement {
    state: Arc<Mutex<SettlementState>>,
    store: Arc<dyn Store>,
    handle: tokio::runtime::Handle,
    base: SettleBase,
    prices: LlmPrices,
    request_body_bytes: usize,
    started: Instant,
}

impl Settlement {
    fn new(
        store: Arc<dyn Store>,
        base: SettleBase,
        prices: LlmPrices,
        request_body_bytes: usize,
    ) -> Self {
        Settlement {
            state: Arc::new(Mutex::new(SettlementState {
                usage: TokenUsage::default(),
                exact: false,
                failed: false,
                status: STATUS_CLIENT_CLOSED,
                tap: SseUsageTap::new(),
                settled: false,
            })),
            store,
            handle: tokio::runtime::Handle::current(),
            base,
            prices,
            request_body_bytes,
            started: Instant::now(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, SettlementState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn feed(&self, chunk: &[u8]) {
        self.lock().tap.feed(chunk);
    }

    fn set_usage(&self, usage: TokenUsage, exact: bool) {
        let mut state = self.lock();
        state.usage = usage;
        state.exact = exact;
    }

    fn complete(&self, status: u16) {
        let mut state = self.lock();
        if !state.exact {
            state.usage = state.tap.usage();
            state.exact = state.tap.saw_usage()
                && !state.usage.is_empty()
                && (state.usage.output_tokens > 0 || state.tap.emitted_delta_bytes() == 0);
        }
        state.status = status;
    }

    // Once the upstream accepted the request, preserve observed usage even
    // on cancellation, timeout or a broken response.
    fn interrupt(&self, status: u16) {
        self.lock().status = status;
    }

    fn fail(&self, status: u16) {
        let mut state = self.lock();
        state.failed = true;
        state.status = status;
    }

    fn take_record(&self) -> Option<LlmUsageRecord> {
        let mut state = self.lock();
        if state.settled {
            return None;
        }
        state.settled = true;
        let kind = if state.failed {
            SettlementKind::UpstreamError
        } else if state.exact {
            SettlementKind::Exact
        } else {
            SettlementKind::AbortedEstimated
        };
        let tokens = match kind {
            SettlementKind::UpstreamError => TokenUsage::default(),
            SettlementKind::Exact => state.usage,
            SettlementKind::AbortedEstimated => estimate_aborted(
                self.request_body_bytes,
                state.tap.emitted_delta_bytes(),
                state.tap.usage(),
            ),
        };
        let cost = cost_micro(&tokens, &self.prices);
        let latency_ms = self.started.elapsed().as_millis().min(i64::MAX as u128) as i64;
        let status = state.status;
        Some(LlmUsageRecord {
            intent_id: Some(self.base.intent),
            team_id: self.base.team_id,
            user_id: self.base.user_id,
            device_id: self.base.device_id,
            model_id: self.base.model_id.clone(),
            usage_day: self.base.usage_day,
            settlement: kind,
            status_code: i16::try_from(status).unwrap_or(i16::MAX),
            totals: LlmUsageTotals {
                request_count: 1,
                input_tokens: tokens.input_tokens,
                cache_read_tokens: tokens.cache_read_tokens,
                cache_write_tokens: tokens.cache_write_tokens,
                output_tokens: tokens.output_tokens,
                cost_micro_cny: cost,
            },
            latency_ms: i32::try_from(latency_ms).unwrap_or(i32::MAX),
            stream: self.base.stream,
        })
    }

    fn settle(&self) {
        let Some(record) = self.take_record() else {
            return;
        };
        let store = self.store.clone();
        self.handle.spawn(async move {
            if let Err(err) = store.llm_record_usage(&record).await {
                tracing::warn!(error = %err, "llm usage settlement failed");
            }
        });
    }

    /// Settle synchronously and release the hold before a failover attempt
    /// reserves quota on the backup route.
    async fn settle_now(&self) {
        let Some(record) = self.take_record() else {
            return;
        };
        if let Err(err) = self.store.llm_record_usage(&record).await {
            tracing::warn!(error = %err, "llm usage settlement failed");
        }
    }
}

impl Drop for Settlement {
    fn drop(&mut self) {
        self.settle();
    }
}

// ---------------------------------------------------------------------- stream

struct SseStreamState {
    inner: Pin<Box<dyn Stream<Item = reqwest::Result<Bytes>> + Send>>,
    token: CancellationToken,
    settlement: Settlement,
    idle: Duration,
    permit: StreamPermit,
    status: u16,
}

fn stream_response(
    gateway: &LlmGateway,
    response: reqwest::Response,
    settlement: Settlement,
    permit: StreamPermit,
    status: u16,
) -> Response {
    let state = SseStreamState {
        inner: Box::pin(response.bytes_stream()),
        token: permit.token(),
        settlement,
        idle: gateway.settings().stream_idle_timeout,
        permit,
        status,
    };
    let body = Body::from_stream(chunk_stream(state));
    let mut out = Response::new(body);
    let headers = out.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    out
}

enum Step {
    Chunk(Bytes),
    Done,
    Idle,
    Cancelled,
    Broken,
}

fn chunk_stream(state: SseStreamState) -> impl Stream<Item = Result<Bytes, io::Error>> + Send {
    stream::unfold(state, |state| async move {
        let SseStreamState {
            mut inner,
            token,
            settlement,
            idle,
            permit,
            status,
        } = state;
        let step = tokio::select! {biased;
            _ = token.cancelled() => Step::Cancelled,
            result = tokio::time::timeout(idle, inner.next()) => match result {
                Err(_) => Step::Idle,
                Ok(None) => Step::Done,
                Ok(Some(Ok(chunk))) => Step::Chunk(chunk),
                Ok(Some(Err(_))) => Step::Broken,
            },
        };
        match step {
            Step::Chunk(chunk) => {
                settlement.feed(&chunk);
                Some((
                    Ok(chunk),
                    SseStreamState {
                        inner,
                        token,
                        settlement,
                        idle,
                        permit,
                        status,
                    },
                ))
            }
            Step::Done => {
                settlement.complete(status);
                None
            }
            Step::Idle => {
                settlement.interrupt(StatusCode::GATEWAY_TIMEOUT.as_u16());
                None
            }
            Step::Cancelled => {
                settlement.interrupt(STATUS_CLIENT_CLOSED);
                None
            }
            Step::Broken => {
                settlement.interrupt(StatusCode::BAD_GATEWAY.as_u16());
                None
            }
        }
    })
}
