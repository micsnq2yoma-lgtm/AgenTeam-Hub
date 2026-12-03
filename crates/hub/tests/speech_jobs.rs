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
            3 | 4 => Ok(Status::Completed {
                segments: vec![Segment {
                    start_ms: 0,
                    end_ms: 0,
                    text: if self.state.load(Ordering::SeqCst) == 3 {
                        " "
                    } else {
                        "synthetic"
                    }
                    .into(),
                    speaker: None,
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
async fn upload(h: &Harness, token: &str, key: Uuid) -> common::Resp {
    upload_body(h, token, key, Body::from(audio())).await
}
async fn upload_body(h: &Harness, token: &str, key: Uuid, body: Body) -> common::Resp {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/speech/jobs")
        .header("Content-Type", "audio/wav")
        .header("Idempotency-Key", key.to_string())
        .header("Authorization", format!("Bearer {token}"))
        .body(body)
        .unwrap();
    h.raw(req, IP).await
}
async fn submit(h: &Harness, token: &str, key: Uuid) -> String {
    let r = upload(h, token, key).await;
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
    assert_eq!(done.body["segments"][0]["speaker"], "0");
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
    provider.state.store(3, Ordering::SeqCst);
    let blank = submit(&h, token, Uuid::new_v4()).await;
    let blank = wait_for(&h, &format!("/v1/speech/jobs/{blank}"), token, "succeeded").await;
    assert!(blank.body["segments"].as_array().unwrap().is_empty());
    provider.state.store(4, Ordering::SeqCst);
    let invalid = submit(&h, token, Uuid::new_v4()).await;
    let invalid = wait_for(&h, &format!("/v1/speech/jobs/{invalid}"), token, "failed").await;
    assert_eq!(invalid.body["error"]["code"], "transcription_failed");
    assert!(invalid.body.get("segments").is_none());

    use hub::{
        clock::Clock,
        store::quota::{Admission, Limits, Reservation},
    };
    let other = other["access_token"].as_str().unwrap();
    let me = h.get("/v1/me", other).await;
    let full = Reservation {
        user: Uuid::parse_str(me.body["user"]["id"].as_str().unwrap()).unwrap(),
        job: Uuid::new_v4(),
        key: Uuid::new_v4(),
        day: h.clock.now().date_naive(),
        estimated_ms: 3_600_000,
        fingerprint: [9; 32],
    };
    assert_eq!(
        h.store
            .reserve(
                &full,
                Limits {
                    daily_ms: 3_600_000,
                    monthly_ms: 18_000_000
                }
            )
            .await
            .unwrap(),
        Admission::Created(full.job)
    );
    let unread = futures_util::stream::poll_fn(
        |_| -> std::task::Poll<Option<Result<axum::body::Bytes, std::io::Error>>> {
            panic!("exhausted quota consumed the upload body")
        },
    );
    let rejected = upload_body(&h, other, Uuid::new_v4(), Body::from_stream(unread)).await;
    assert_eq!(rejected.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(rejected.code(), "quota_exceeded");
    assert!(rejected.headers.contains_key("Retry-After"));
    let next_day = full
        .day
        .succ_opt()
        .unwrap()
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_utc();
    assert_eq!(
        rejected.body["error"]["retry_after_seconds"],
        (next_day - owner.clock.now()).num_seconds()
    );
    assert_eq!(
        upload(&h, other, full.key).await.status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        h.get("/v1/speech/usage", other).await.body["day"]["used_minutes"],
        0.0
    );
    assert!(owner.media.attempts().unwrap().is_empty());
    drop(h);
    drop(owner);
    std::fs::remove_file(root.join(".lock")).unwrap();
    std::fs::remove_dir(root).unwrap();
}

#[tokio::test]
async fn restart_resumes_known_vendor_and_releases_missing_media_and_timeout() {
    if !cfg!(target_os = "linux") {
        return;
    }
    use hub::clock::Clock;
    use hub::speech::jobs::{SavedJob, State, Status as Job};
    use hub::store::quota::{Admission, Limits, QuotaStore, Reservation};
    let root = std::env::temp_dir().join(format!("hub-recovery-{}", Uuid::new_v4()));
    std::fs::create_dir(&root).unwrap();
    let store = Arc::new(MemoryStore::new());
    let clock = Arc::new(ManualClock::default());
    let h = Harness::with(store.clone(), Default::default());
    h.invite("restart@example.com").await;
    let access = h.email_login("restart@example.com").await;
    let token = access["access_token"].as_str().unwrap();
    let who = h.get("/v1/me", token).await;
    let member = Uuid::parse_str(who.body["user"]["id"].as_str().unwrap()).unwrap();
    let mut ids = vec![];
    let limits = Limits {
        daily_ms: 60_000,
        monthly_ms: 60_000,
    };
    for case in 0..3 {
        let job = Uuid::new_v4();
        let attempt = Uuid::new_v4();
        let dir = root.join(attempt.to_string());
        std::fs::create_dir(&dir).unwrap();
        if case != 1 {
            std::fs::write(dir.join("input"), audio()).unwrap();
        }
        let created = if case == 2 {
            clock.now() - chrono::Duration::hours(7)
        } else {
            clock.now()
        };
        let state = SavedJob {
            public: Job {
                job_id: job,
                state: State::Running,
                created_at: created,
                updated_at: created,
                expires_at: None,
                segments: None,
                error: None,
            },
            attempt,
            content_type: "audio/wav".into(),
            language: None,
            diarization: true,
            speakers: None,
            offset_ms: 0,
            decode: None,
            task: Some(Uuid::new_v4()),
            submitting: false,
            partial: vec![],
            billed_ms: 0,
            collected: false,
            deleted: false,
        };
        let r = Reservation {
            user: member,
            key: Uuid::new_v4(),
            job,
            fingerprint: [2; 32],
            day: clock.now().date_naive(),
            estimated_ms: 1000,
        };
        assert_eq!(
            store
                .admit_job(&r, limits, Some(&serde_json::to_vec(&state).unwrap()))
                .await
                .unwrap(),
            Admission::Created(job)
        );
        ids.push(job);
    }
    let (links, mut rx) = mpsc::unbounded_channel();
    let provider = Arc::new(Provider {
        links,
        state: AtomicU8::new(1),
    });
    let mut owner = Arc::new(
        Owner::new(
            MediaExecutor::new(MediaConfig {
                root: root.clone(),
                ..Default::default()
            })
            .unwrap(),
            store.clone(),
            clock.clone(),
            provider,
            "https://hub.invalid".parse().unwrap(),
            2,
            limits,
        )
        .unwrap(),
    );
    owner.recover().await.unwrap();
    let h = Harness::with_speech(
        store.clone(),
        Default::default(),
        Default::default(),
        Some(owner.clone()),
    );
    let succeeded = wait_for(
        &h,
        &format!("/v1/speech/jobs/{}", ids[0]),
        token,
        "succeeded",
    )
    .await;
    assert_eq!(succeeded.body["segments"].as_array().unwrap().len(), 1);
    for job in &ids[1..] {
        let failed = wait_for(&h, &format!("/v1/speech/jobs/{job}"), token, "failed").await;
        assert_eq!(failed.body["error"]["code"], "upstream_unavailable");
    }
    assert!(
        rx.try_recv().is_err(),
        "recovery submitted a duplicate task"
    );
    assert!(owner.media.attempts().unwrap().is_empty());
    clock.advance(chrono::Duration::hours(25));
    hub::speech::jobs::expire(store.as_ref(), clock.now())
        .await
        .unwrap();
    assert!(store.job_keys().await.unwrap().is_empty());
    drop(h);
    drop(owner);
    std::fs::remove_file(root.join(".lock")).unwrap();
    std::fs::remove_dir(root).unwrap();
}
