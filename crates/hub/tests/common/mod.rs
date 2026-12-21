#![allow(dead_code)]

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Duration;
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use hub::challenge::{
    device_pop_message, solve_pow, target_sha256_hex, ChallengeKind, ChallengePurpose,
};
use hub::clock::ManualClock;
use hub::desktop_updates::{DesktopUpdatesConfig, DesktopUpdatesService};
use hub::http::{router, AppState};
use hub::identity::Identifier;
use hub::mail::FakeMail;
use hub::service::{AuthPolicy, AuthService};
use hub::skills::{SkillsService, TrustedKeys};
use hub::sms::FakeSms;
use hub::store::quota::Limits;
use hub::store::{HubStore, MemoryStore, Store};
use hub::team_bundles::TeamBundleService;
use hub::teams::TeamService;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

pub const PEPPER: &[u8] = b"test-pepper-test-pepper-test-pepper!";
pub const IP: &str = "203.0.113.7";

pub struct Harness {
    pub store: Arc<dyn Store>,
    pub hub_store: Arc<dyn HubStore>,
    pub sms: Arc<FakeSms>,
    pub mail: Arc<FakeMail>,
    pub clock: Arc<ManualClock>,
    pub app: Router,
}

pub struct Resp {
    pub status: StatusCode,
    pub body: Value,
    pub headers: HeaderMap,
}

impl Resp {
    pub fn code(&self) -> &str {
        self.body["error"]["code"].as_str().unwrap_or("")
    }
}

impl Harness {
    pub fn new() -> Self {
        Self::with(Arc::new(MemoryStore::new()), AuthPolicy::default())
    }

    pub fn with_policy(policy: AuthPolicy) -> Self {
        Self::with(Arc::new(MemoryStore::new()), policy)
    }

    /// Harness with an organization LLM gateway mounted and default speech limits.
    pub fn with_llm(hub_store: Arc<dyn HubStore>, llm: Arc<hub::llm::LlmGateway>) -> Self {
        Self::with_speech_limits_and_llm(
            hub_store,
            AuthPolicy::default(),
            TrustedKeys::default(),
            None,
            hub::config::SpeechConfig {
                daily_minutes: 60,
                monthly_minutes: 300,
                ..Default::default()
            }
            .limits(),
            hub::config::SpeechConfig::default().global_limits(),
            Some(hub::config::SpeechConfig::default().per_user_max_active_jobs),
            Some(llm),
        )
    }

    pub fn with(store: Arc<dyn HubStore>, policy: AuthPolicy) -> Self {
        Self::with_keys(store, policy, TrustedKeys::default())
    }

    pub fn with_keys(hub_store: Arc<dyn HubStore>, policy: AuthPolicy, keys: TrustedKeys) -> Self {
        Self::with_speech(hub_store, policy, keys, None)
    }

    pub fn with_speech(
        hub_store: Arc<dyn HubStore>,
        policy: AuthPolicy,
        keys: TrustedKeys,
        speech: Option<Arc<hub::speech::owner::Owner>>,
    ) -> Self {
        Self::with_speech_limits(
            hub_store,
            policy,
            keys,
            speech,
            hub::config::SpeechConfig {
                daily_minutes: 60,
                monthly_minutes: 300,
                ..Default::default()
            }
            .limits(),
            hub::config::SpeechConfig::default().global_limits(),
            Some(hub::config::SpeechConfig::default().per_user_max_active_jobs),
        )
    }

    pub fn with_speech_limits(
        hub_store: Arc<dyn HubStore>,
        policy: AuthPolicy,
        keys: TrustedKeys,
        speech: Option<Arc<hub::speech::owner::Owner>>,
        speech_limits: Limits,
        speech_global_limits: Option<Limits>,
        speech_max_active_jobs: Option<u32>,
    ) -> Self {
        Self::with_speech_limits_and_llm(
            hub_store,
            policy,
            keys,
            speech,
            speech_limits,
            speech_global_limits,
            speech_max_active_jobs,
            None,
        )
    }

    /// Harness with custom desktop-updates (ISS-023) configuration.
    pub fn with_desktop_updates(
        hub_store: Arc<dyn HubStore>,
        policy: AuthPolicy,
        desktop_updates: DesktopUpdatesConfig,
    ) -> Self {
        Self::build(
            hub_store,
            policy,
            TrustedKeys::default(),
            None,
            hub::config::SpeechConfig {
                daily_minutes: 60,
                monthly_minutes: 300,
                ..Default::default()
            }
            .limits(),
            hub::config::SpeechConfig::default().global_limits(),
            Some(hub::config::SpeechConfig::default().per_user_max_active_jobs),
            None,
            desktop_updates,
        )
    }

    /// Same harness with an organization LLM gateway mounted.
    #[allow(clippy::too_many_arguments)]
    pub fn with_speech_limits_and_llm(
        hub_store: Arc<dyn HubStore>,
        policy: AuthPolicy,
        keys: TrustedKeys,
        speech: Option<Arc<hub::speech::owner::Owner>>,
        speech_limits: Limits,
        speech_global_limits: Option<Limits>,
        speech_max_active_jobs: Option<u32>,
        llm: Option<Arc<hub::llm::LlmGateway>>,
    ) -> Self {
        Self::build(
            hub_store,
            policy,
            keys,
            speech,
            speech_limits,
            speech_global_limits,
            speech_max_active_jobs,
            llm,
            DesktopUpdatesConfig::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        hub_store: Arc<dyn HubStore>,
        policy: AuthPolicy,
        keys: TrustedKeys,
        speech: Option<Arc<hub::speech::owner::Owner>>,
        speech_limits: Limits,
        speech_global_limits: Option<Limits>,
        speech_max_active_jobs: Option<u32>,
        llm: Option<Arc<hub::llm::LlmGateway>>,
        desktop_updates: DesktopUpdatesConfig,
    ) -> Self {
        let store: Arc<dyn Store> = hub_store.clone();
        let sms = Arc::new(FakeSms::new());
        let mail = Arc::new(FakeMail::new());
        let clock = Arc::new(ManualClock::default());
        let svc = AuthService::new(
            store.clone(),
            sms.clone(),
            mail.clone(),
            clock.clone(),
            policy,
            PEPPER.to_vec(),
        );
        let skills = SkillsService::new(hub_store.clone(), clock.clone(), keys);
        let teams = TeamService::new(store.clone(), clock.clone(), PEPPER.to_vec());
        let team_bundles = TeamBundleService::new(store.clone(), clock.clone());
        let desktop_updates =
            DesktopUpdatesService::new(store.clone(), clock.clone(), desktop_updates);
        let app = router(AppState {
            svc: Arc::new(svc),
            speech,
            speech_limits,
            speech_global_limits,
            speech_max_active_jobs,
            skills: Arc::new(skills),
            teams: Arc::new(teams),
            team_bundles: Arc::new(team_bundles),
            desktop_updates: Arc::new(desktop_updates),
            llm,
            trust_proxy_headers: false,
        });
        Harness {
            store,
            hub_store,
            sms,
            mail,
            clock,
            app,
        }
    }

    pub fn advance(&self, secs: i64) {
        self.clock.advance(Duration::seconds(secs));
    }

    pub async fn invite(&self, raw: &str) {
        let id = Identifier::parse_any(raw).unwrap();
        self.store
            .add_invite(&id, None, chrono::Utc::now())
            .await
            .unwrap();
    }

    pub async fn raw(&self, req: Request<Body>, ip: &str) -> Resp {
        let mut req = req;
        let addr = SocketAddr::new(ip.parse::<IpAddr>().unwrap(), 50000);
        req.extensions_mut().insert(ConnectInfo(addr));
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into()))
        };
        Resp {
            status,
            body,
            headers,
        }
    }

    pub async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        bearer: Option<&str>,
        ip: &str,
    ) -> Resp {
        let mut b = Request::builder().method(method).uri(path);
        if let Some(t) = bearer {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        let req = match body {
            Some(v) => b
                .header("content-type", "application/json")
                .body(Body::from(v.to_string()))
                .unwrap(),
            None => b.body(Body::empty()).unwrap(),
        };
        self.raw(req, ip).await
    }

    pub async fn post(&self, path: &str, body: Value) -> Resp {
        self.call(Method::POST, path, Some(body), None, IP).await
    }

    pub async fn get(&self, path: &str, bearer: &str) -> Resp {
        self.call(Method::GET, path, None, Some(bearer), IP).await
    }

    pub async fn email_send(&self, email: &str) -> Resp {
        self.post("/v1/auth/email/send", json!({ "email": email }))
            .await
    }

    pub async fn email_verify(&self, email: &str, code: &str) -> Resp {
        self.post(
            "/v1/auth/email/verify",
            json!({ "email": email, "code": code, "device": device("Laptop") }),
        )
        .await
    }

    pub async fn sms_send(&self, phone: &str) -> Resp {
        self.post("/v1/auth/sms/send", json!({ "phone": phone }))
            .await
    }

    pub async fn sms_verify(&self, phone: &str, code: &str) -> Resp {
        self.post(
            "/v1/auth/sms/verify",
            json!({ "phone": phone, "code": code, "device": device("Phone-test") }),
        )
        .await
    }

    /// Request and solve a PoW + Device PoP challenge, returning fields ready
    /// to merge into `/v1/auth/{sms,email}/send`.
    pub async fn solved_send_challenge(
        &self,
        kind: ChallengeKind,
        id: &Identifier,
        sk: &SigningKey,
        ip: &str,
    ) -> (Uuid, u64, String, String, u8) {
        let pk_b64 = STANDARD.encode(sk.verifying_key().to_bytes());
        let resp = self
            .call(
                Method::POST,
                "/v1/auth/challenge",
                Some(json!({
                    "purpose": "send_code",
                    "kind": kind.as_str(),
                    "target_sha256": target_sha256_hex(id),
                    "device_pubkey": pk_b64,
                })),
                None,
                ip,
            )
            .await;
        assert_eq!(resp.status, StatusCode::OK, "{:?}", resp.body);
        let challenge_id = Uuid::parse_str(resp.body["challenge_id"].as_str().unwrap()).unwrap();
        let difficulty = resp.body["difficulty"].as_u64().unwrap() as u8;
        let counter = solve_pow(challenge_id, difficulty);
        let msg = device_pop_message(
            ChallengePurpose::SendCode,
            challenge_id,
            kind,
            id.value(),
            counter,
        );
        let sig_b64 = STANDARD.encode(sk.sign(msg.as_bytes()).to_bytes());
        (challenge_id, counter, pk_b64, sig_b64, difficulty)
    }

    /// Full email login for an invited (or existing) address; returns the grant.
    pub async fn email_login(&self, email: &str) -> Value {
        let r = self.email_send(email).await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.body);
        let normalized = Identifier::email(email).unwrap();
        let code = self.mail.last_code(normalized.value()).expect("code sent");
        let r = self.email_verify(email, &code).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        // Let the per-identifier send cooldown elapse for the next login.
        self.advance(61);
        r.body
    }
}

impl Harness {
    pub async fn email_login_with_code(&self, email: &str, code: &str) -> Value {
        let r = self.email_verify(email, code).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        r.body
    }
}

pub fn device(name: &str) -> Value {
    json!({ "name": name, "platform": "macos" })
}

pub fn wrong_code(right: &str) -> String {
    let d = (right.as_bytes()[0] - b'0' + 1) % 10;
    format!("{d}{}", &right[1..])
}

impl Harness {
    pub async fn bound_verify(&self, email: &str, code: &str) -> Value {
        use base64::Engine as _;
        let pk = ed25519_dalek::SigningKey::from_bytes(&[41; 32]).verifying_key();
        let mut d = device("Bound");
        d["device_pubkey"] = json!(base64::engine::general_purpose::STANDARD.encode(pk.as_bytes()));
        let r = self
            .post(
                "/v1/auth/email/verify",
                json!({"email":email,"code":code,"device":d}),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        r.body
    }
    pub async fn bound_login(&self, email: &str) -> Value {
        self.email_send(email).await;
        let grant = self
            .bound_verify(email, &self.mail.last_code(email).unwrap())
            .await;
        self.advance(61);
        grant
    }
    pub async fn signed_refresh(&self, rt: &str, key: &str) -> Resp {
        use hub::clock::Clock;
        let (builder, body) = refresh_request(rt, key, self.clock.now());
        self.raw(builder.body(Body::from(body)).unwrap(), IP).await
    }
}

pub fn refresh_request(
    rt: &str,
    key: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> (axum::http::request::Builder, String) {
    use base64::Engine as _;
    use ed25519_dalek::Signer;

    let ts = now.timestamp().to_string();
    let nonce = uuid::Uuid::new_v4().to_string();
    let body = json!({"refresh_token":rt}).to_string();
    let hash = hub::llm::pop::body_sha256(body.as_bytes());
    let canonical = hub::llm::pop::canonical_string("POST", "/v1/auth/refresh", &ts, &nonce, &hash);
    let sig = ed25519_dalek::SigningKey::from_bytes(&[41; 32])
        .sign(format!("{canonical}\n{key}").as_bytes());
    (
        Request::post("/v1/auth/refresh")
            .header("content-type", "application/json")
            .header("user-agent", "AgenTeam/0.8.20-rc.1")
            .header("idempotency-key", key)
            .header("x-hub-timestamp", ts)
            .header("x-hub-nonce", nonce)
            .header("x-hub-body-sha256", hash)
            .header(
                "x-hub-device-sig",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.to_bytes()),
            ),
        body,
    )
}
