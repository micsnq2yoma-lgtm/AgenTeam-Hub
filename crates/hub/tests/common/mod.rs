#![allow(dead_code)]

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::Router;
use chrono::Duration;
use http_body_util::BodyExt;
use hub::clock::ManualClock;
use hub::http::{router, AppState};
use hub::identity::Identifier;
use hub::mail::FakeMail;
use hub::service::{AuthPolicy, AuthService};
use hub::skills::{SkillsService, TrustedKeys};
use hub::sms::FakeSms;
use hub::store::{HubStore, MemoryStore, Store};
use serde_json::{json, Value};
use tower::ServiceExt;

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
        let app = router(AppState {
            svc: Arc::new(svc),
            speech,
            speech_limits: hub::config::SpeechConfig {
                daily_minutes: 60,
                monthly_minutes: 300,
                ..Default::default()
            }
            .limits(),
            skills: Arc::new(skills),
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
