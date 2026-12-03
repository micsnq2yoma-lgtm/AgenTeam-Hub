use super::*;
use axum::{
    extract::{Path, State},
    http::HeaderMap,
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use tokio::net::TcpListener;

async fn submit(headers: HeaderMap, Json(body): Json<Value>) -> Json<Value> {
    assert!(headers.contains_key("authorization"));
    assert_eq!(headers["x-dashscope-async"], "enable");
    assert_eq!(body["model"], "paraformer-v2");
    assert_eq!(body["input"]["file_urls"].as_array().unwrap().len(), 1);
    assert_eq!(body["parameters"]["diarization_enabled"], true);
    assert_eq!(body["parameters"]["language_hints"], json!(["zh"]));
    Json(json!({"output":{"task_id":Uuid::nil(),"task_status":"PENDING"}}))
}

async fn poll(Path(id): Path<Uuid>, State(url): State<Url>, headers: HeaderMap) -> Json<Value> {
    assert!(headers.contains_key("authorization"));
    Json(json!({"output":{"task_id":id,"task_status":"SUCCEEDED",
        "results":[{"subtask_status":"SUCCEEDED","transcription_url":url.join(&format!("result/{id}")).unwrap().as_str()}]},
        "usage":{"duration":3}}))
}

async fn result(Path(id): Path<Uuid>, headers: HeaderMap) -> Json<Value> {
    assert!(!headers.contains_key("authorization"));
    Json(json!({"transcripts":[{"channel_id":0,"sentences":[
        {"text":"　","end_time":"invalid","speaker_id":[]},
        {"begin_time":0,"end_time":if id.is_nil() {3000} else {0},"text":char::from(120),"speaker_id":0}
    ]}]}))
}

#[tokio::test]
async fn submits_one_blob_polls_by_saved_id_and_fetches_without_bearer() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let app = Router::new()
        .route("/api/v1/services/audio/asr/transcription", post(submit))
        .route("/api/v1/tasks/{id}", get(poll))
        .route("/result/{id}", get(result))
        .with_state(endpoint.clone());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    // Only this fixture allows HTTP loopback; production requires explicit HTTPS origins.
    let provider = Paraformer {
        client: Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .build()
            .unwrap(),
        endpoint: endpoint.clone(),
        result_origin: endpoint.clone(),
        key: Uuid::new_v4().to_string(),
    };
    let id = provider
        .submit(
            &endpoint.join("blob").unwrap(),
            &Options::new(true, None, Some("zh")).unwrap(),
        )
        .await
        .unwrap();
    let Status::Completed {
        usage_seconds,
        segments,
    } = provider.poll(id).await.unwrap()
    else {
        panic!("expected completion")
    };
    assert_eq!(usage_seconds, 3);
    assert_eq!(segments.len(), 1);
    assert_eq!(segments[0].speaker.as_deref(), Some("0"));
    assert!(matches!(
        provider.poll(Uuid::new_v4()).await,
        Err(VendorError::Failed)
    ));
    let foreign = Paraformer {
        result_origin: Url::parse("https://unused.invalid").unwrap(),
        ..provider
    };
    assert!(matches!(foreign.poll(id).await, Err(VendorError::Failed)));
    server.abort();
}

#[test]
fn unsupported_options_and_plaintext_configuration_are_rejected() {
    assert!(Options::new(true, None, Some("zz")).is_err());
    assert!(Options::new(false, Some(2), None).is_err());
    assert!(Options::new(true, Some(101), None).is_err());
    let url = Url::parse("http://localhost/").unwrap();
    assert!(Paraformer::new(url.clone(), url, String::new()).is_err());
}

/// Exercise the real adapter, the Hub speech job owner, and a
/// vendor fetching one WAV over an actual loopback connection.
#[tokio::test]
async fn owner_and_provider_complete_the_single_use_download_roundtrip() {
    // A normal recording longer than the historical ten-minute slice must
    // still be a single submission. Four transient failures exercise retry.
    owner_roundtrip(601, None, 4).await;
}

#[tokio::test]
async fn provider_limit_splits_wavs_and_scopes_diarization_per_submission() {
    // Scale the provider file cap down so the boundary fits a small fixture.
    owner_roundtrip(6, Some(3_000), 0).await;
}

async fn owner_roundtrip(seconds: u32, provider_chunk_ms: Option<u64>, poll_failures: usize) {
    if !cfg!(target_os = "linux") {
        return;
    }
    use crate::{
        clock::{Clock, ManualClock},
        identity::Identifier,
        speech::{
            jobs::{SavedJob, State as JobState, Status as Job},
            media::{MediaConfig, MediaExecutor, MediaType},
            owner::Owner,
        },
        store::{
            quota::{Limits, QuotaStore, Reservation},
            LoginOutcome, MemoryStore, Store,
        },
    };
    use axum::response::IntoResponse;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    let fake_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_origin =
        Url::parse(&format!("http://{}/", fake_listener.local_addr().unwrap())).unwrap();
    let hub_origin =
        Url::parse(&format!("https://{}/", hub_listener.local_addr().unwrap())).unwrap();
    let expected_hub = hub_origin.clone();
    use std::sync::atomic::{AtomicUsize, Ordering};
    let submissions = Arc::new(AtomicUsize::new(0));
    let requests = submissions.clone();
    // The fixture uses a plaintext loopback listener for the production HTTPS URL.
    let fetch = move |headers: HeaderMap, Json(body): Json<Value>| {
        requests.fetch_add(1, Ordering::SeqCst);
        let expected = expected_hub.clone();
        async move {
            assert!(headers.contains_key("authorization"));
            let mut url = Url::parse(body["input"]["file_urls"][0].as_str().unwrap()).unwrap();
            assert!(url.origin() == expected.origin());
            url.set_scheme("http").unwrap();
            let client = Client::builder()
                .no_proxy()
                .redirect(Policy::none())
                .build()
                .unwrap();
            let first = client.get(url.clone()).send().await.unwrap();
            assert_eq!(first.status(), reqwest::StatusCode::OK);
            let length = first
                .content_length()
                .expect("WAV has exact Content-Length");
            let payload = first.bytes().await.unwrap();
            assert!(payload.starts_with(b"RIFF"));
            assert_eq!(payload.len() as u64, length);
            let replay = client.get(url).send().await.unwrap();
            assert_eq!(replay.status(), reqwest::StatusCode::NOT_FOUND);
            Json(json!({"output":{"task_id":Uuid::nil(),"task_status":"PENDING"}}))
        }
    };
    let polls = Arc::new(AtomicUsize::new(0));
    let observed_polls = polls.clone();
    let poll_with_outage = move |origin, id, headers| {
        let index = observed_polls.fetch_add(1, Ordering::SeqCst);
        async move {
            if index < poll_failures {
                axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response()
            } else {
                poll(origin, id, headers).await.into_response()
            }
        }
    };
    let fake = Router::new()
        .route("/api/v1/services/audio/asr/transcription", post(fetch))
        .route("/api/v1/tasks/{id}", get(poll_with_outage))
        .route("/result/{id}", get(result))
        .with_state(fake_origin.clone());
    let server = tokio::spawn(async move { axum::serve(fake_listener, fake).await.unwrap() });
    let provider = Paraformer {
        client: Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .build()
            .unwrap(),
        endpoint: fake_origin.clone(),
        result_origin: fake_origin,
        key: Uuid::new_v4().to_string(),
    };
    let store = Arc::new(MemoryStore::new());
    let clock = Arc::new(ManualClock::default());
    let now = clock.now();
    let id = Identifier::email("loopback@example.com").unwrap();
    store.add_invite(&id, None, now).await.unwrap();
    let LoginOutcome::Created(member) = store.login_identity(&id, now).await.unwrap() else {
        panic!("synthetic account required")
    };
    let root = std::env::temp_dir().join(format!("hub-roundtrip-{}", Uuid::new_v4()));
    let exec = MediaExecutor::new(MediaConfig {
        root: root.clone(),
        chunk_ms: provider_chunk_ms.unwrap_or_else(|| MediaConfig::default().chunk_ms),
        ..Default::default()
    })
    .unwrap();
    let limits = Limits {
        daily_ms: i64::from(seconds) * 1000,
        monthly_ms: i64::from(seconds) * 1000,
    };
    let owner = Arc::new(
        Owner::new(
            exec,
            store.clone(),
            clock.clone(),
            Arc::new(provider),
            hub_origin,
            1,
            limits,
        )
        .unwrap(),
    );
    let hub = Router::new()
        .route(
            "/v1/speech/blobs/{token}",
            get(
                |Path(token): Path<String>, State(o): State<Arc<Owner>>| async move {
                    o.blob(&token)
                        .await
                        .unwrap_or_else(|| axum::http::StatusCode::NOT_FOUND.into_response())
                },
            ),
        )
        .with_state(owner.clone());
    let callback = tokio::spawn(async move { axum::serve(hub_listener, hub).await.unwrap() });
    let mut wav = Vec::from(&b"RIFF"[..]);
    let pcm_bytes = 32_000 * seconds;
    wav.extend((36 + pcm_bytes).to_le_bytes());
    wav.extend(b"WAVEfmt ");
    wav.extend(16u32.to_le_bytes());
    wav.extend(1u16.to_le_bytes());
    wav.extend(1u16.to_le_bytes());
    wav.extend(16000u32.to_le_bytes());
    wav.extend(32000u32.to_le_bytes());
    wav.extend(2u16.to_le_bytes());
    wav.extend(16u16.to_le_bytes());
    wav.extend(b"data");
    wav.extend(pcm_bytes.to_le_bytes());
    wav.resize(44 + pcm_bytes as usize, 0);
    let attempt = Uuid::new_v4();
    let media = owner
        .media
        .ingest(
            attempt,
            MediaType::Wav,
            wav.as_slice(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    let job = Uuid::new_v4();
    let saved = SavedJob {
        public: Job {
            job_id: job,
            state: JobState::Queued,
            created_at: now,
            updated_at: now,
            expires_at: None,
            error: None,
            segments: None,
        },
        attempt,
        content_type: "audio/wav".into(),
        language: None,
        diarization: true,
        speakers: None,
        offset_ms: 0,
        decode: None,
        task: None,
        submitting: false,
        partial: vec![],
        billed_ms: 0,
        collected: false,
        deleted: false,
    };
    let request = Reservation {
        user: member.id,
        key: Uuid::new_v4(),
        job,
        fingerprint: [5; 32],
        day: now.date_naive(),
        estimated_ms: 3000,
    };
    store
        .admit_job(&request, limits, Some(&serde_json::to_vec(&saved).unwrap()))
        .await
        .unwrap();
    owner.launch(member.id, 0, saved, media);
    let expected_submits = if provider_chunk_ms.is_some() { 2 } else { 1 };
    tokio::time::timeout(std::time::Duration::from_secs(90), async {
        loop {
            let info = crate::speech::jobs::read(store.as_ref(), member.id, job, clock.now())
                .await
                .unwrap();
            assert!(
                info.state != JobState::Failed,
                "owner/provider roundtrip failed"
            );
            if info.state == JobState::Succeeded {
                let segments = info.segments.unwrap();
                assert_eq!(segments.len(), expected_submits);
                assert_eq!(segments[0].end_ms, 3000);
                if expected_submits == 1 {
                    assert_eq!(segments[0].speaker.as_deref(), Some("0"));
                } else {
                    assert_eq!(segments[0].speaker.as_deref(), Some("0-0"));
                    assert_eq!(segments[1].speaker.as_deref(), Some("3000-0"));
                    assert_eq!(segments[1].start_ms, 3000);
                }
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(submissions.load(Ordering::SeqCst), expected_submits);
    assert_eq!(
        polls.load(Ordering::SeqCst),
        expected_submits + poll_failures
    );
    assert_eq!(
        store
            .confirmed_usage(member.id, now.date_naive())
            .await
            .unwrap()
            .daily_ms,
        3000 * expected_submits as i64
    );
    server.abort();
    callback.abort();
    let _ = callback.await;
    let _ = server.await;
    assert!(owner.media.attempts().unwrap().is_empty());
    drop(owner);
    std::fs::remove_file(root.join(".lock")).unwrap();
    std::fs::remove_dir(root).unwrap();
}
