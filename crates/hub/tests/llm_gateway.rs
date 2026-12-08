//! End-to-end tests for the organization LLM gateway: Device PoP, model
//! allowlist, quota circuit breaker, SSE passthrough and ledger settlement.
//!
//! The upstream is a loopback axum server, so no network or real provider key is
//! involved. Every test asserts on the metadata ledger only — never on message
//! content, which the gateway must not persist.

mod common;

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{Harness, IP};
use ed25519_dalek::{Signer, SigningKey};
use futures_util::stream;
use http_body_util::BodyExt;
use hub::clock::{Clock, ManualClock};
use hub::crypto::token_digest;
use hub::llm::service::shanghai_day;
use hub::llm::{pop, LlmGateway, LlmSettings, MasterKey};
use hub::store::llm::{
    LlmPolicy, LlmPrices, LlmStore, LlmUsageRecord, LlmUsageTotals, NewLlmModel, NewLlmUpstream,
    SettlementKind,
};
use hub::store::{HubStore, MemoryStore, NewTokens, Platform, Store};
use hub::teams::TeamRole;
use serde_json::json;
use tower::ServiceExt;
use uuid::Uuid;

const MASTER: [u8; 32] = [11u8; 32];
const UPSTREAM_KEY: &str = "sk-upstream-secret";
const SLUG: &str = "eentmzk";
const MESSAGES_PATH: &str = "/v1/orgs/eentmzk/llm/anthropic/v1/messages";
const DEEPSEEK_CHAT: &str = "deepseek-chat";

const START_FRAME: &str = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\n";
const DELTA_FRAME: &str = "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hello from deepseek\"}}\n\n";
const USAGE_FRAME: &str = "data: {\"type\":\"message_delta\",\"usage\":{\"input_tokens\":1200,\"cache_read_input_tokens\":800,\"cache_creation_input_tokens\":0,\"output_tokens\":42}}\n\n";
const STOP_FRAME: &str = "data: {\"type\":\"message_stop\"}\n\n";
const NON_STREAM_BODY: &str = "{\"id\":\"msg_1\",\"type\":\"message\",\"content\":[{\"type\":\"text\",\"text\":\"hello\"}],\"usage\":{\"input_tokens\":10,\"cache_read_input_tokens\":5,\"cache_creation_input_tokens\":0,\"output_tokens\":7}}";

fn epoch() -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000, 0).expect("valid epoch")
}

fn prices() -> LlmPrices {
    LlmPrices {
        input_per_1m_micro: 2_000_000,
        cache_read_per_1m_micro: 200_000,
        cache_write_per_1m_micro: 2_000_000,
        output_per_1m_micro: 8_000_000,
    }
}

// ------------------------------------------------------------------ mock upstream

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Sse,
    Json,
    Stall,
}

struct Seen {
    authorization: Option<String>,
    hub_headers: usize,
    body: String,
}

#[derive(Clone)]
struct UpstreamState {
    mode: Arc<Mutex<Mode>>,
    seen: Arc<Mutex<Vec<Seen>>>,
}

struct Upstream {
    base_url: String,
    state: UpstreamState,
}

impl Upstream {
    async fn start() -> Self {
        let state = UpstreamState {
            mode: Arc::new(Mutex::new(Mode::Sse)),
            seen: Arc::new(Mutex::new(Vec::new())),
        };
        let app = Router::new()
            .route("/v1/messages", post(handle))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Upstream {
            base_url: format!("http://{addr}"),
            state,
        }
    }

    fn set_mode(&self, mode: Mode) {
        *self.state.mode.lock().expect("mode lock") = mode;
    }

    fn last_request(&self) -> Option<(Option<String>, usize, String)> {
        self.state
            .seen
            .lock()
            .expect("seen lock")
            .last()
            .map(|s| (s.authorization.clone(), s.hub_headers, s.body.clone()))
    }
}

async fn handle(State(state): State<UpstreamState>, headers: HeaderMap, body: Bytes) -> Response {
    let hub_headers = headers
        .keys()
        .filter(|name| name.as_str().starts_with("x-hub-"))
        .count();
    state.seen.lock().expect("seen lock").push(Seen {
        authorization: headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
        hub_headers,
        body: String::from_utf8_lossy(&body).to_string(),
    });
    let mode = *state.mode.lock().expect("mode lock");
    match mode {
        Mode::Json => (
            StatusCode::OK,
            [("content-type", "application/json")],
            Body::from(NON_STREAM_BODY),
        )
            .into_response(),
        Mode::Sse => (
            StatusCode::OK,
            [("content-type", "text/event-stream")],
            Body::from_stream(stream::iter(sse_chunks())),
        )
            .into_response(),
        Mode::Stall => (
            StatusCode::OK,
            [("content-type", "text/event-stream")],
            Body::from_stream(stall_stream()),
        )
            .into_response(),
    }
}

fn sse_chunks() -> Vec<Result<Bytes, io::Error>> {
    [START_FRAME, DELTA_FRAME, USAGE_FRAME, STOP_FRAME]
        .iter()
        .map(|frame| Ok(Bytes::from(*frame)))
        .collect()
}

fn stall_stream() -> impl futures_util::Stream<Item = Result<Bytes, io::Error>> {
    stream::unfold(0u8, |step| async move {
        match step {
            0 => {
                let head = format!("{START_FRAME}{DELTA_FRAME}");
                Some((Ok(Bytes::from(head)), 1u8))
            }
            _ => {
                tokio::time::sleep(Duration::from_secs(30)).await;
                None
            }
        }
    })
}

// ---------------------------------------------------------------------- harness

struct Ctx {
    h: Harness,
    memory: Arc<MemoryStore>,
    gateway: Arc<LlmGateway>,
    upstream: Upstream,
    team_id: Uuid,
    user_id: Uuid,
    access: String,
    signing: SigningKey,
}

async fn setup(policy: Option<LlmPolicy>) -> Ctx {
    let memory = Arc::new(MemoryStore::new());
    let store: Arc<dyn Store> = memory.clone();
    let hub_store: Arc<dyn HubStore> = memory.clone();
    let clock = Arc::new(ManualClock::new(epoch()));
    let master = MasterKey::from_bytes(MASTER, None);
    let gateway = Arc::new(
        LlmGateway::new(store, clock.clone(), master, LlmSettings::default())
            .expect("gateway builds"),
    );
    let h = Harness::with_llm(hub_store, gateway.clone());
    let upstream = Upstream::start().await;

    h.invite("doc@eent.cn").await;
    let grant = h.email_login("doc@eent.cn").await;
    let user_id = Uuid::parse_str(grant["user"]["id"].as_str().expect("user id")).expect("uuid");
    let now = clock.now();

    let team = memory
        .create_team(SLUG, "EENT 麻醉科", 0, 0, now)
        .await
        .expect("create team")
        .expect("team is new");
    memory
        .add_team_member(team.id, user_id, TeamRole::Member, now)
        .await
        .expect("member");

    let sealer = MasterKey::from_bytes(MASTER, None);
    let sealed = sealer
        .encrypt(team.id, "deepseek", UPSTREAM_KEY)
        .expect("seal upstream key");
    memory
        .llm_put_upstream(&NewLlmUpstream {
            team_id: team.id,
            vendor: "deepseek",
            protocol: "anthropic",
            base_url: &upstream.base_url,
            key_version: sealed.key_version,
            key_nonce: &sealed.nonce,
            encrypted_api_key: &sealed.ciphertext,
            key_hint: "sk-...cret",
        })
        .await
        .expect("upstream");
    let upstream_id = memory
        .llm_list_upstreams(team.id)
        .await
        .expect("list upstreams")
        .first()
        .expect("one upstream")
        .id;
    memory
        .llm_put_model(&NewLlmModel {
            team_id: team.id,
            model_id: DEEPSEEK_CHAT,
            upstream_id,
            display_name: "DeepSeek Chat",
            vendor: "deepseek",
            context_window: 131072,
            max_output_tokens: 8192,
            supports_vision: false,
            supports_thinking: false,
            is_default: true,
            sort_order: 0,
            prices: prices(),
            enabled: true,
        })
        .await
        .expect("model");
    if let Some(policy) = policy {
        memory
            .llm_put_policy(team.id, &policy, now)
            .await
            .expect("policy");
    }

    let signing = SigningKey::from_bytes(&[9u8; 32]);
    let device = memory
        .create_device_with_pubkey(
            user_id,
            "Test Mac",
            Platform::Macos,
            None,
            Some(signing.verifying_key().as_bytes().as_slice()),
            now,
        )
        .await
        .expect("device");
    let access = format!("at_{}", "t".repeat(40));
    memory
        .insert_session(
            user_id,
            device.id,
            NewTokens {
                session_id: Uuid::new_v4(),
                access_hash: token_digest(&access),
                access_expires_at: now + ChronoDuration::hours(1),
                refresh_hash: vec![1u8; 32],
                refresh_expires_at: now + ChronoDuration::days(1),
                created_at: now,
            },
        )
        .await
        .expect("session");

    Ctx {
        h,
        memory,
        gateway,
        upstream,
        team_id: team.id,
        user_id,
        access,
        signing,
    }
}

fn signed_request(ctx: &Ctx, body: &str, nonce: &str) -> Request<Body> {
    let timestamp = ctx.gateway.clock().now().timestamp();
    let digest = pop::body_sha256(body.as_bytes());
    let canonical = pop::canonical_string(
        "POST",
        MESSAGES_PATH,
        &timestamp.to_string(),
        nonce,
        &digest,
    );
    let signature = URL_SAFE_NO_PAD.encode(ctx.signing.sign(canonical.as_bytes()).to_bytes());
    Request::builder()
        .method(Method::POST)
        .uri(MESSAGES_PATH)
        .header("authorization", format!("Bearer {}", ctx.access))
        .header("content-type", "application/json")
        .header("x-hub-timestamp", timestamp.to_string())
        .header("x-hub-nonce", nonce)
        .header("x-hub-body-sha256", digest)
        .header("x-hub-device-sig", signature)
        .body(Body::from(body.to_string()))
        .expect("request builds")
}

fn stream_body(stream: bool) -> String {
    json!({ "model": DEEPSEEK_CHAT, "max_tokens": 1024, "stream": stream, "messages": [] })
        .to_string()
}

async fn settle_wait() {
    tokio::time::sleep(Duration::from_millis(80)).await;
}

// ------------------------------------------------------------------------ tests

#[tokio::test]
async fn catalog_lists_configured_orgs_with_default_caps() {
    let ctx = setup(None).await;
    let resp = ctx.h.get("/v1/me/llm-catalog", &ctx.access).await;
    assert_eq!(resp.status, StatusCode::OK, "{:?}", resp.body);
    let orgs = resp.body["orgs"].as_array().expect("orgs array");
    assert_eq!(orgs.len(), 1);
    let org = &orgs[0];
    assert_eq!(org["slug"], SLUG);
    assert_eq!(org["name"], "EENT 麻醉科");
    let models = org["models"].as_array().expect("models");
    assert_eq!(models.len(), 1);
    assert_eq!(models[0]["model_id"], DEEPSEEK_CHAT);
    assert_eq!(models[0]["protocol"], "anthropic");
    assert_eq!(models[0]["is_default"], true);
    let quota = &org["quota"];
    assert_eq!(quota["currency"], "CNY");
    assert_eq!(quota["member_daily_cap_micro"], 50_000_000);
    assert_eq!(quota["team_daily_cap_micro"], 200_000_000);
    assert_eq!(quota["member_daily_used_micro"], 0);
    assert_eq!(quota["exhausted"], false);
    assert!(quota["exhausted_scope"].is_null());
}

#[tokio::test]
async fn catalog_is_empty_for_unknown_users() {
    let ctx = setup(None).await;
    let resp = ctx
        .h
        .call(Method::GET, "/v1/me/llm-catalog", None, None, IP)
        .await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn unsigned_requests_are_rejected_even_with_a_valid_token() {
    let ctx = setup(None).await;
    let body = stream_body(false);
    let resp = ctx
        .h
        .call(
            Method::POST,
            MESSAGES_PATH,
            Some(serde_json::from_str(&body).expect("json")),
            Some(&ctx.access),
            IP,
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN, "{:?}", resp.body);
    assert_eq!(resp.code(), "device_pop_invalid");
    assert!(ctx.upstream.last_request().is_none(), "upstream not called");
}

#[tokio::test]
async fn tampered_body_and_replayed_nonce_are_rejected() {
    let ctx = setup(None).await;
    let body = stream_body(false);
    let mut request = signed_request(&ctx, &body, "nonce-aaaaaaaaaaaaaaaa");
    *request.body_mut() = Body::from(stream_body(true));
    let resp = ctx.h.raw(request, IP).await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    assert_eq!(resp.code(), "device_pop_invalid");

    let first = ctx
        .h
        .raw(signed_request(&ctx, &body, "nonce-bbbbbbbbbbbbbbbb"), IP)
        .await;
    assert_eq!(first.status, StatusCode::OK, "{:?}", first.body);
    let replay = ctx
        .h
        .raw(signed_request(&ctx, &body, "nonce-bbbbbbbbbbbbbbbb"), IP)
        .await;
    assert_eq!(replay.status, StatusCode::FORBIDDEN);
    assert_eq!(replay.code(), "device_pop_invalid");
}

#[tokio::test]
async fn non_members_and_unknown_models_are_refused() {
    let ctx = setup(None).await;
    ctx.memory
        .remove_team_member(ctx.team_id, ctx.user_id)
        .await
        .expect("remove member");
    let resp = ctx
        .h
        .raw(
            signed_request(&ctx, &stream_body(false), "nonce-cccccccccccccccc"),
            IP,
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    assert_eq!(resp.code(), "forbidden");

    ctx.memory
        .add_team_member(ctx.team_id, ctx.user_id, TeamRole::Member, epoch())
        .await
        .expect("re-add member");
    let body = json!({ "model": "gpt-4o", "stream": false }).to_string();
    let resp = ctx
        .h
        .raw(signed_request(&ctx, &body, "nonce-dddddddddddddddd"), IP)
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    assert_eq!(resp.code(), "model_not_allowed");
}

#[tokio::test]
async fn streaming_passthrough_settles_authoritative_usage() {
    let ctx = setup(None).await;
    let body = stream_body(true);
    let resp = ctx
        .h
        .raw(signed_request(&ctx, &body, "nonce-eeeeeeeeeeeeeeee"), IP)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{:?}", resp.body);
    assert_eq!(
        resp.headers
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/event-stream")
    );
    let text = resp.body.as_str().unwrap_or_default();
    assert!(text.contains("hello from deepseek"), "{text}");
    assert!(text.contains("\"message_delta\""), "{text}");

    let (authorization, hub_headers, forwarded) =
        ctx.upstream.last_request().expect("upstream called");
    assert_eq!(authorization.as_deref(), Some("Bearer sk-upstream-secret"));
    assert_eq!(hub_headers, 0, "X-Hub-* must never reach the upstream");
    assert_eq!(forwarded, body, "body must be forwarded byte for byte");

    settle_wait().await;
    let events = ctx.memory.llm_usage_events_snapshot();
    let event = events.last().expect("one settlement");
    assert_eq!(event.settlement, SettlementKind::Exact);
    assert_eq!(event.status_code, 200);
    assert_eq!(event.totals.input_tokens, 1200);
    assert_eq!(event.totals.cache_read_tokens, 800);
    assert_eq!(event.totals.output_tokens, 42);
    assert_eq!(event.totals.cost_micro_cny, 2896);
    assert_eq!(event.team_id, ctx.team_id);
    assert_eq!(event.user_id, ctx.user_id);

    let today = shanghai_day(ctx.gateway.clock().now());
    let day = ctx
        .memory
        .llm_usage_totals(ctx.team_id, Some(ctx.user_id), today, today)
        .await
        .expect("totals");
    assert_eq!(day.cost_micro_cny, 2896);
    assert_eq!(day.request_count, 1);
}

#[tokio::test]
async fn non_stream_responses_pass_through_and_settle() {
    let ctx = setup(None).await;
    ctx.upstream.set_mode(Mode::Json);
    let body = stream_body(false);
    let resp = ctx
        .h
        .raw(signed_request(&ctx, &body, "nonce-ffffffffffffffff"), IP)
        .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(
        resp.headers
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
    assert_eq!(resp.body["id"], "msg_1");
    assert_eq!(resp.body["usage"]["output_tokens"], 7);

    settle_wait().await;
    let events = ctx.memory.llm_usage_events_snapshot();
    let event = events.last().expect("one settlement");
    assert_eq!(event.settlement, SettlementKind::Exact);
    assert_eq!(event.totals.input_tokens, 10);
    assert_eq!(event.totals.cache_read_tokens, 5);
    assert_eq!(event.totals.output_tokens, 7);
    // 10 in @ ¥2/1M + 5 cache-read @ ¥0.20/1M + 7 out @ ¥8/1M => 77 micro
    assert_eq!(event.totals.cost_micro_cny, 77);
}

#[tokio::test]
async fn exhausted_member_quota_blocks_the_upstream() {
    let ctx = setup(Some(LlmPolicy {
        member_daily_cap_micro: 1_000,
        ..LlmPolicy::default()
    }))
    .await;
    let day = shanghai_day(ctx.gateway.clock().now());
    ctx.memory
        .llm_record_usage(&LlmUsageRecord {
            team_id: ctx.team_id,
            user_id: ctx.user_id,
            device_id: Uuid::new_v4(),
            model_id: DEEPSEEK_CHAT.to_string(),
            usage_day: day,
            settlement: SettlementKind::Exact,
            status_code: 200,
            totals: LlmUsageTotals {
                request_count: 1,
                input_tokens: 1_000,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
                output_tokens: 0,
                cost_micro_cny: 1_500,
            },
            latency_ms: 5,
            stream: true,
        })
        .await
        .expect("seed usage");

    let resp = ctx
        .h
        .raw(
            signed_request(&ctx, &stream_body(false), "nonce-gggggggggggggggg"),
            IP,
        )
        .await;
    assert_eq!(resp.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(resp.code(), "org_quota_exceeded");
    assert!(ctx.upstream.last_request().is_none(), "upstream not called");

    let catalog = ctx.h.get("/v1/me/llm-catalog", &ctx.access).await;
    let quota = &catalog.body["orgs"][0]["quota"];
    assert_eq!(quota["exhausted"], true);
    assert_eq!(quota["exhausted_scope"], "member_daily");
    assert_eq!(quota["member_daily_used_micro"], 1_500);
}

#[tokio::test]
async fn disconnecting_mid_stream_settles_a_conservative_estimate() {
    let ctx = setup(None).await;
    ctx.upstream.set_mode(Mode::Stall);
    let body = stream_body(true);
    let request = signed_request(&ctx, &body, "nonce-hhhhhhhhhhhhhhhh");
    let response = ctx
        .h
        .app
        .clone()
        .oneshot(request)
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    let first = body.frame().await.expect("first frame").expect("chunk");
    assert!(first.data_ref().is_some_and(|d| !d.is_empty()));
    drop(body);
    settle_wait().await;

    let events = ctx.memory.llm_usage_events_snapshot();
    let event = events.last().expect("aborted settlement");
    assert_eq!(event.settlement, SettlementKind::AbortedEstimated);
    assert_eq!(event.status_code, 499);
    // `message_start` reported 1 input token, which we keep; the reply bytes that
    // were already forwarded are converted into a conservative output estimate.
    assert!(event.totals.output_tokens > 0);
    assert!(event.totals.cost_micro_cny > 0);
}
