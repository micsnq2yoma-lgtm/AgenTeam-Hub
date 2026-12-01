//! Logs must never contain a raw phone number, raw email address, login code or
//! token. Drives every flow (success and failure) with a capturing subscriber.

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use axum::http::Method;
use common::{wrong_code, Harness, IP};
use hub::identity::Identifier;
use serde_json::json;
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

    // Email: wrong code, right code, not-invited, mail failure.
    h.email_send(email).await;
    let ecode = h.mail.last_code(email).unwrap();
    h.email_verify(email, &wrong_code(&ecode)).await;
    let g = h.email_login_with_code(email, &ecode).await;
    h.email_send("stranger.person@example.com").await;
    let scode = h.mail.last_code("stranger.person@example.com").unwrap();
    h.email_verify("stranger.person@example.com", &scode).await;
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

    let logs = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
    assert!(
        logs.contains("a***@example.com"),
        "masked email logged:\n{logs}"
    );
    assert!(
        logs.contains("+86 138****5678"),
        "masked phone logged:\n{logs}"
    );
    for secret in [
        "alice.secret",
        "stranger.person",
        "13812345678",
        "8613812345678",
        "13987654321",
        ecode.as_str(),
        scode.as_str(),
        pcode.as_str(),
        rt.as_str(),
        at.as_str(),
        &rt[3..],
        &at[3..],
    ] {
        assert!(!logs.contains(secret), "log leaked {secret:?}:\n{logs}");
    }
}
