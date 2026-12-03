mod common;

use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use common::{Harness, IP};
use hub::{
    clock::ManualClock,
    speech::{
        media::{MediaConfig, MediaExecutor},
        owner::Owner,
        segments::Segment,
        vendor::{Options, SpeechProvider, Status, VendorError},
    },
    store::MemoryStore,
};
use std::{
    sync::{
        atomic::{AtomicU8, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::sync::mpsc;
use url::Url;
use uuid::Uuid;

struct Provider {
    links: mpsc::UnboundedSender<Url>,
    state: AtomicU8,
}
#[async_trait]
impl SpeechProvider for Provider {
    async fn submit(&self, url: &Url, _: &Options) -> Result<Uuid, VendorError> {
        self.links.send(url.clone()).unwrap();
        Ok(Uuid::new_v4())
    }
    async fn poll(&self, _: Uuid) -> Result<Status, VendorError> {
        match self.state.load(Ordering::SeqCst) {
            0 => Ok(Status::Pending),
            1 => Ok(Status::Completed {
                segments: vec![Segment {
                    start_ms: 0,
                    end_ms: 500,
                    text: "synthetic".into(),
                    speaker: Some("0".into()),
                }],
                usage_seconds: 1,
            }),
            _ => Err(VendorError::Failed),
        }
    }
}
fn audio() -> Vec<u8> {
    let data_size = 32_000_u32;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"RIFF");
    bytes.extend_from_slice(&(36 + data_size).to_le_bytes());
    bytes.extend_from_slice(b"WAVEfmt ");
    bytes.extend_from_slice(&16_u32.to_le_bytes());
    bytes.extend_from_slice(&1_u16.to_le_bytes());
    bytes.extend_from_slice(&1_u16.to_le_bytes());
    bytes.extend_from_slice(&16_000_u32.to_le_bytes());
    bytes.extend_from_slice(&32_000_u32.to_le_bytes());
    bytes.extend_from_slice(&2_u16.to_le_bytes());
    bytes.extend_from_slice(&16_u16.to_le_bytes());
    bytes.extend_from_slice(b"data");
    bytes.extend_from_slice(&data_size.to_le_bytes());
    bytes.resize(44 + data_size as usize, 0);
    bytes
}
async fn submit(h: &Harness, token: &str, key: Uuid) -> String {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/speech/jobs")
        .header("Content-Type", "audio/wav")
        .header("Idempotency-Key", key.to_string())
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::from(audio()))
        .unwrap();
    let r = h.raw(req, IP).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.code());
    r.body["job_id"].as_str().unwrap().to_owned()
}
async fn wait_for(h: &Harness, path: &str, token: &str, state: &str) -> common::Resp {
    tokio::time::timeout(Duration::from_secs(35), async {
        loop {
            let response = h.get(path, token).await;
            if response.body["state"] == state {
                return response;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("timely terminal state")
}

#[tokio::test]
async fn member_upload_delivery_cancel_and_failure() {
    if !cfg!(target_os = "linux") {
        return;
    }
    let root = std::env::temp_dir().join(format!("hub-owner-{}", Uuid::new_v4()));
    std::fs::create_dir(&root).unwrap();
    let orphan = root.join(Uuid::new_v4().to_string());
    std::fs::create_dir(&orphan).unwrap();
    std::fs::write(orphan.join("input"), audio()).unwrap();
    let config = MediaConfig {
        root: root.clone(),
        ..Default::default()
    };
    let store = Arc::new(MemoryStore::new());
    let (links, mut rx) = mpsc::unbounded_channel();
    let provider = Arc::new(Provider {
        links,
        state: AtomicU8::new(0),
    });
    let mut owner = Arc::new(
        Owner::new(
            MediaExecutor::new(config).unwrap(),
            store.clone(),
            Arc::new(ManualClock::default()),
            provider.clone(),
            "https://hub.invalid".parse().unwrap(),
            1,
            hub::store::quota::Limits {
                daily_ms: 3_600_000,
                monthly_ms: 18_000_000,
            },
        )
        .unwrap(),
    );
    owner.recover().await.unwrap();
    assert!(!orphan.exists());
    let h = Harness::with_speech(
        store,
        Default::default(),
        Default::default(),
        Some(owner.clone()),
    );
    h.invite("member@example.com").await;
    h.invite("other@example.com").await;
    let member = h.email_login("member@example.com").await;
    let other = h.email_login("other@example.com").await;
    let token = member["access_token"].as_str().unwrap();
    let key = Uuid::new_v4();
    let job = submit(&h, token, key).await;
    let path = format!("/v1/speech/jobs/{job}");
    let link = tokio::time::timeout(Duration::from_secs(30), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        h.get(&path, other["access_token"].as_str().unwrap())
            .await
            .code(),
        "job_not_found"
    );
    assert_eq!(
        h.call(Method::HEAD, link.path(), None, None, IP)
            .await
            .status,
        StatusCode::METHOD_NOT_ALLOWED
    );
    let download = h.call(Method::GET, link.path(), None, None, IP).await;
    assert_eq!(download.status, StatusCode::OK);
    assert!(download.body.as_str().unwrap().starts_with("RIFF"));
    assert_eq!(
        h.call(Method::GET, link.path(), None, None, IP)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    provider.state.store(1, Ordering::SeqCst);
    let done = wait_for(&h, &path, token, "succeeded").await;
    assert_eq!(done.body["segments"][0]["end_ms"], 500);
    assert!(done.body["segments"][0]["speaker"].is_string());
    assert_eq!(submit(&h, token, key).await, job);
    assert_eq!(
        h.get("/v1/speech/usage", token).await.body["day"]["used_minutes"],
        1.0 / 60.0
    );
    assert_eq!(
        h.call(Method::DELETE, &path, None, Some(token), IP)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(h.get(&path, token).await.code(), "job_not_found");
    provider.state.store(0, Ordering::SeqCst);
    let cancel = submit(&h, token, Uuid::new_v4()).await;
    let link = tokio::time::timeout(Duration::from_secs(30), rx.recv())
        .await
        .unwrap()
        .unwrap();
    let path = format!("/v1/speech/jobs/{cancel}");
    assert_eq!(
        h.call(Method::DELETE, &path, None, Some(token), IP)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(h.get(&path, token).await.body["state"], "cancelled");
    assert_eq!(
        h.call(Method::GET, link.path(), None, None, IP)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    provider.state.store(2, Ordering::SeqCst);
    let failed = submit(&h, token, Uuid::new_v4()).await;
    let done = wait_for(&h, &format!("/v1/speech/jobs/{failed}"), token, "failed").await;
    assert_eq!(done.body["error"]["code"], "transcription_failed");
    assert!(owner.media.attempts().unwrap().is_empty());
    drop(h);
    drop(owner);
    std::fs::remove_file(root.join(".lock")).unwrap();
    std::fs::remove_dir(root).unwrap();
}
