mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{Harness, IP, PEPPER};
use hub::http::{router, AppState};
use hub::mail::{MailError, MailSender};
use hub::service::{AuthPolicy, AuthService};
use hub::skills::{SkillsService, TrustedKeys};
use tracing::instrument::WithSubscriber;
use tracing_subscriber::fmt::MakeWriter;

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Capture {
    type Writer = Self;
    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

const MARKERS: &[&str] = &[
    "L4PathCanary",
    "L4QueryCanary",
    "L4BodyCanary",
    "L4HeaderCanary",
    "L4TokenCanary",
    "L4METHODCanary",
    "L4VersionCanary",
    "L4AuthorityCanary",
];

fn request(method: &str, uri: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", "Bearer L4TokenCanary")
        .header("x-api-key", "L4HeaderCanary")
        .header("cookie", "access=L4TokenCanary")
        .header("referer", "https://example.invalid/L4PathCanary")
        .header("user-agent", "L4HeaderCanary")
        .header("content-type", "application/json")
        .body(Body::from(body.to_owned()))
        .expect("synthetic request invalid")
}

fn check(cap: &Capture, route: &str, method: &str, status: StatusCode) {
    let bytes = cap.0.lock().unwrap().clone();
    let logs = std::str::from_utf8(&bytes).expect("trace output encoding invalid");
    for marker in MARKERS {
        assert!(
            !logs.contains(marker),
            "synthetic request data reached logs"
        );
    }
    let events: Vec<serde_json::Value> = logs
        .lines()
        .map(|line| serde_json::from_str(line).expect("trace event malformed"))
        .collect();
    let finishes: Vec<_> = events
        .iter()
        .filter(|e| e["fields"]["message"] == "finished processing request")
        .collect();
    assert!(finishes.len() == 1, "missing or duplicate completion trace");
    let finish = finishes[0];
    assert!(
        finish["fields"]["status"] == status.as_u16(),
        "incorrect trace status"
    );
    assert!(
        finish["fields"].get("latency").is_some(),
        "missing trace latency"
    );
    assert!(
        finish["span"]["route"] == route,
        "incorrect registered route"
    );
    assert!(finish["span"]["method"] == method, "incorrect safe method");
    assert!(
        events
            .iter()
            .any(|e| e["fields"]["message"] == "started processing request"),
        "missing request start trace"
    );
    if status.is_server_error() {
        assert!(
            events
                .iter()
                .any(|e| e["fields"]["message"] == "response failed"
                    && e["span"]["route"] == route
                    && e["span"]["method"] == method),
            "missing safe server error trace"
        );
    }
}

#[tokio::test]
async fn l4_independent_trace_matrix() {
    let cap = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(cap.clone())
        .finish();
    async {
        let h = Harness::new();
        h.invite("fixture@example.com").await;
        h.mail.set_fail(true);
        for method in [
            "GET",
            "HEAD",
            "POST",
            "PUT",
            "DELETE",
            "CONNECT",
            "OPTIONS",
            "TRACE",
            "PATCH",
            "L4METHODCanary",
        ] {
            cap.0.lock().unwrap().clear();
            let status = if matches!(method, "GET" | "HEAD") {
                StatusCode::OK
            } else {
                StatusCode::METHOD_NOT_ALLOWED
            };
            let response = h
                .raw(
                    request(
                        method,
                        "/healthz?L4QueryCanary=L4TokenCanary",
                        "L4BodyCanary",
                    ),
                    IP,
                )
                .await;
            assert!(response.status == status, "method matrix response mismatch");
            check(
                &cap,
                "/healthz",
                if method == "L4METHODCanary" {
                    "OTHER"
                } else {
                    method
                },
                status,
            );
        }
        let oversized = format!("{{\"refresh_token\":\"{}\"}}", "L4BodyCanary".repeat(2048));
        let cases = [
            (
                "GET",
                "/L4PathCanary",
                "L4BodyCanary",
                StatusCode::NOT_FOUND,
                "unknown",
            ),
            (
                "GET",
                "/%4c4PathCanary?private=L4QueryCanary",
                "L4BodyCanary",
                StatusCode::NOT_FOUND,
                "unknown",
            ),
            (
                "GET",
                "https://L4AuthorityCanary.invalid/healthz?private=L4QueryCanary",
                "L4BodyCanary",
                StatusCode::OK,
                "/healthz",
            ),
            (
                "GET",
                "/v1/skills/L4PathCanary/versions/L4VersionCanary/bundle?private=L4QueryCanary",
                "L4BodyCanary",
                StatusCode::UNAUTHORIZED,
                "/v1/skills/{name}/versions/{version}/bundle",
            ),
            (
                "GET",
                "/v1/skills/%4c4PathCanary/versions/L4VersionCanary/bundle?private=L4QueryCanary",
                "L4BodyCanary",
                StatusCode::UNAUTHORIZED,
                "/v1/skills/{name}/versions/{version}/bundle",
            ),
            (
                "DELETE",
                "/v1/devices/L4PathCanary?private=L4QueryCanary",
                "L4BodyCanary",
                StatusCode::UNAUTHORIZED,
                "/v1/devices/{id}",
            ),
            (
                "POST",
                "/v1/auth/refresh?private=L4QueryCanary",
                "{\"refresh_token\":\"L4BodyCanary\",",
                StatusCode::BAD_REQUEST,
                "/v1/auth/refresh",
            ),
            (
                "POST",
                "/v1/auth/refresh?private=L4QueryCanary",
                "{\"L4BodyCanary\":\"L4BodyCanary\"}",
                StatusCode::BAD_REQUEST,
                "/v1/auth/refresh",
            ),
            (
                "POST",
                "/v1/auth/refresh?private=L4QueryCanary",
                oversized.as_str(),
                StatusCode::PAYLOAD_TOO_LARGE,
                "/v1/auth/refresh",
            ),
            (
                "POST",
                "/v1/auth/email/send?private=L4QueryCanary",
                "{\"email\":\"fixture@example.com\"}",
                StatusCode::BAD_GATEWAY,
                "/v1/auth/email/send",
            ),
        ];
        for (method, uri, body, status, route) in cases {
            cap.0.lock().unwrap().clear();
            let response = h.raw(request(method, uri, body), IP).await;
            assert!(response.status == status, "adversarial response mismatch");
            check(&cap, route, method, status);
        }
    }
    .with_subscriber(subscriber)
    .await;
}

struct PendingMail;

#[async_trait]
impl MailSender for PendingMail {
    async fn send_login_code(&self, _: &str, _: &str, _: u64) -> Result<(), MailError> {
        std::future::pending().await
    }
}

#[tokio::test]
async fn l4_real_router_timeout_trace() {
    let cap = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(cap.clone())
        .finish();
    async {
        let mut h = Harness::new();
        h.invite("fixture@example.com").await;
        let svc = AuthService::new(
            h.store.clone(),
            h.sms.clone(),
            Arc::new(PendingMail),
            h.clock.clone(),
            AuthPolicy::default(),
            PEPPER.to_vec(),
        );
        let skills =
            SkillsService::new(h.hub_store.clone(), h.clock.clone(), TrustedKeys::default());
        h.app = router(AppState {
            svc: Arc::new(svc),
            skills: Arc::new(skills),
            trust_proxy_headers: false,
        });
        cap.0.lock().unwrap().clear();
        let start = Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(40),
            h.raw(
                request(
                    "POST",
                    "/v1/auth/email/send?private=L4QueryCanary",
                    "{\"email\":\"fixture@example.com\"}",
                ),
                IP,
            ),
        )
        .await
        .expect("outer safety deadline exceeded");
        assert!(
            start.elapsed() >= Duration::from_secs(29),
            "timeout did not exercise real delay"
        );
        assert!(
            result.status == StatusCode::REQUEST_TIMEOUT,
            "router timeout missing"
        );
        check(
            &cap,
            "/v1/auth/email/send",
            "POST",
            StatusCode::REQUEST_TIMEOUT,
        );
    }
    .with_subscriber(subscriber)
    .await;
}
