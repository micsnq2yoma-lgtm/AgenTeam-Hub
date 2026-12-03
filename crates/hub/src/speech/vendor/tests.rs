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
