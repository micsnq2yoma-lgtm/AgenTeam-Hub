//! Logs must never contain a raw phone number, raw email address, login code or
//! token. Drives every flow (success and failure) with a capturing subscriber.

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::{wrong_code, Harness, IP};
use hub::identity::Identifier;
use serde_json::json;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::fmt::MakeWriter;

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Capture {
    type Writer = Capture;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test]
async fn identifiers_codes_and_tokens_never_reach_logs() {
    let cap = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        // Timestamps carry digit runs that could collide with a 6-digit code.
        .without_time()
        .with_writer(cap.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let h = Harness::new();
    let email = "alice.secret@example.com";
    let phone = "13812345678";
    h.invite(email).await;
    h.invite(phone).await;

    // Email: wrong code, right code, uninvited (skipped send + guess), mail failure.
    h.email_send(email).await;
    let ecode = h.mail.last_code(email).unwrap();
    h.email_verify(email, &wrong_code(&ecode)).await;
    let login = h.email_verify(email, &ecode).await;
    assert!(
        login.status == StatusCode::OK,
        "synthetic auth login failed"
    );
    let g = login.body;
    h.email_send("stranger.person@example.com").await;
    h.email_verify("stranger.person@example.com", "123456")
        .await;
    h.mail.set_fail(true);
    h.advance(61);
    h.email_send(email).await;
    h.email_send(email).await; // cooldown path

    // SMS: send, wrong, right, uninvited, provider failure.
    h.sms_send(phone).await;
    let pcode = h.sms.code_for(&Identifier::phone(phone).unwrap()).unwrap();
    h.sms_verify(phone, &wrong_code(&pcode)).await;
    h.sms_verify(phone, &pcode).await;
    h.sms_send("13987654321").await;
    h.sms.set_fail_sends(true);
    h.advance(61);
    h.sms_send(phone).await;

    // Tokens: refresh twice (reuse), logout.
    let rt = g["refresh_token"].as_str().unwrap().to_string();
    let at = g["access_token"].as_str().unwrap().to_string();
    h.post("/v1/auth/refresh", json!({ "refresh_token": rt }))
        .await;
    h.post("/v1/auth/refresh", json!({ "refresh_token": rt }))
        .await;
    h.call(Method::POST, "/v1/auth/logout", None, Some(&at), IP)
        .await;

    let bytes = cap.0.lock().unwrap().clone();
    let logs = std::str::from_utf8(&bytes).expect("trace output was not UTF-8");
    assert!(
        logs.contains("a***@example.com"),
        "expected masked email log missing"
    );
    assert!(
        logs.contains("+86 138****5678"),
        "expected masked phone log missing"
    );
    for secret in [
        "alice.secret",
        "stranger.person",
        "13812345678",
        "8613812345678",
        "13987654321",
        ecode.as_str(),
        pcode.as_str(),
        rt.as_str(),
        at.as_str(),
        &rt[3..],
        &at[3..],
    ] {
        assert!(!logs.contains(secret), "sensitive auth data reached logs");
    }
}

// Synthetic markers stay in memory. Never include captured logs, requests or
// markers in assertion diagnostics, including on the deliberate red baseline.
#[tokio::test]
async fn http_trace_uses_safe_route_templates_on_success_and_rejection() {
    let cap = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .without_time()
        .with_writer(cap.clone())
        .finish();
    async {
        let h = Harness::new();
        h.invite("trace-fixture@example.com").await;
        h.mail.set_fail(true);
        let oversized_body = format!("{{\"refresh_token\":\"{}\"}}", "body-canary".repeat(2048));

        let cases = [
            (
                "POST",
                "/v1/speech/jobs?language=query-canary",
                "audio-canary",
                StatusCode::UNAUTHORIZED,
                "/v1/speech/jobs",
                "POST",
            ),
            (
                "GET",
                "/v1/speech/jobs/path-canary",
                "transcript-canary",
                StatusCode::UNAUTHORIZED,
                "/v1/speech/jobs/{id}",
                "GET",
            ),
            (
                "GET",
                "/v1/speech/blobs/blob-token-canary",
                "body-canary",
                StatusCode::NOT_FOUND,
                "/v1/speech/blobs/{token}",
                "GET",
            ),
            (
                "HEAD",
                "/v1/speech/blobs/blob-token-canary",
                "body-canary",
                StatusCode::METHOD_NOT_ALLOWED,
                "/v1/speech/blobs/{token}",
                "HEAD",
            ),
            (
                "GET",
                "/unknown/path-canary",
                "body-canary",
                StatusCode::NOT_FOUND,
                "unknown",
                "GET",
            ),
            (
                "GET",
                "/healthz?private=query-canary",
                "body-canary",
                StatusCode::OK,
                "/healthz",
                "GET",
            ),
            (
                "GET",
                "/unknown/path-canary?private=query-canary",
                "body-canary",
                StatusCode::NOT_FOUND,
                "unknown",
                "GET",
            ),
            (
                "POST",
                "/healthz?private=query-canary",
                "body-canary",
                StatusCode::METHOD_NOT_ALLOWED,
                "/healthz",
                "POST",
            ),
            (
                "GET",
                "/v1/skills/path-canary/versions/version-canary/bundle?private=query-canary",
                "body-canary",
                StatusCode::UNAUTHORIZED,
                "/v1/skills/{name}/versions/{version}/bundle",
                "GET",
            ),
            (
                "DELETE",
                "/v1/devices/path-canary?private=query-canary",
                "body-canary",
                StatusCode::UNAUTHORIZED,
                "/v1/devices/{id}",
                "DELETE",
            ),
            (
                "POST",
                "/v1/auth/refresh?private=query-canary",
                "{\"refresh_token\":\"body-canary\",",
                StatusCode::BAD_REQUEST,
                "/v1/auth/refresh",
                "POST",
            ),
            (
                "POST",
                "/v1/auth/refresh?private=query-canary",
                "{\"body-canary\":\"body-canary\"}",
                StatusCode::BAD_REQUEST,
                "/v1/auth/refresh",
                "POST",
            ),
            (
                "POST",
                "/v1/auth/refresh?private=query-canary",
                oversized_body.as_str(),
                StatusCode::PAYLOAD_TOO_LARGE,
                "/v1/auth/refresh",
                "POST",
            ),
            (
                "POST",
                "/v1/auth/email/send?private=query-canary",
                "{\"email\":\"trace-fixture@example.com\"}",
                StatusCode::BAD_GATEWAY,
                "/v1/auth/email/send",
                "POST",
            ),
            (
                "METHOD-CANARY",
                "/healthz?private=query-canary",
                "body-canary",
                StatusCode::METHOD_NOT_ALLOWED,
                "/healthz",
                "OTHER",
            ),
        ];
        for (method, uri, body, expected_status, route, safe_method) in cases {
            cap.0.lock().unwrap().clear();
            let request = Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", "Bearer header-token-canary")
                .header("x-provider", "provider-key-canary")
                .header("x-private", "header-canary")
                .header("content-type", "application/json")
                .body(Body::from(body.to_owned()))
                .expect("synthetic request construction failed");
            let response = h.raw(request, IP).await;
            assert!(
                response.status == expected_status,
                "unexpected HTTP outcome"
            );
            let bytes = cap.0.lock().unwrap().clone();
            let logs = std::str::from_utf8(&bytes).expect("trace output was not UTF-8");
            for marker in [
                "path-canary",
                "version-canary",
                "query-canary",
                "body-canary",
                "header-canary",
                "header-token-canary",
                "blob-token-canary",
                "audio-canary",
                "transcript-canary",
                "provider-key-canary",
                "METHOD-CANARY",
            ] {
                assert!(
                    !logs.contains(marker),
                    "HTTP request data reached trace output"
                );
            }
            let events: Vec<serde_json::Value> = logs
                .lines()
                .map(|line| serde_json::from_str(line).expect("trace output was not JSON"))
                .collect();
            assert!(
                events.iter().any(|event| {
                    event["fields"]["message"] == "finished processing request"
                        && event["fields"]["status"] == expected_status.as_u16()
                        && event["fields"].get("latency").is_some()
                        && event["span"]["route"] == route
                        && event["span"]["method"] == safe_method
                }),
                "safe route/method/status/latency trace missing"
            );
            if expected_status.is_server_error() {
                assert!(
                    events.iter().any(|event| {
                        event["fields"]["message"] == "response failed"
                            && event["fields"].get("latency").is_some()
                            && event["span"]["route"] == route
                            && event["span"]["method"] == safe_method
                    }),
                    "safe failure trace missing"
                );
            }
        }
    }
    .with_subscriber(subscriber)
    .await;
}
