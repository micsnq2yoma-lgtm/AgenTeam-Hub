//! Paraformer asynchronous file transcription. The job owner persists the returned
//! task identifier before polling. Result URLs and text are deliberately not Debug.
use super::segments::{validate, Segment};
use async_trait::async_trait;
use reqwest::{redirect::Policy, Client, RequestBuilder};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::time::Duration;
use url::Url;
use uuid::Uuid;

#[cfg(test)]
mod tests;

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum VendorError {
    #[error("invalid speech options")]
    Options,
    #[error("speech provider unavailable")]
    Unavailable,
    #[error("transcription failed")]
    Failed,
}

#[derive(Serialize)]
pub struct Options {
    pub diarization_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speaker_count: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    language_hints: Option<[String; 1]>,
}

impl Options {
    pub fn new(
        diarization: bool,
        speakers: Option<u8>,
        language: Option<&str>,
    ) -> Result<Self, VendorError> {
        if speakers.is_some_and(|n| !diarization || !(2..=100).contains(&n)) {
            return Err(VendorError::Options);
        }
        let language = language.map(str::to_ascii_lowercase);
        if language
            .as_deref()
            .is_some_and(|s| !["zh", "en", "ja", "yue", "ko", "de", "fr", "ru"].contains(&s))
        {
            return Err(VendorError::Options);
        }
        Ok(Self {
            diarization_enabled: diarization,
            speaker_count: speakers,
            language_hints: language.map(|s| [s]),
        })
    }
}

#[derive(Deserialize)]
struct Sentence {
    pub text: String,
    // Interpret metadata only after the text has survived blank filtering.
    pub begin_time: Option<serde_json::Value>,
    pub end_time: Option<serde_json::Value>,
    pub speaker_id: Option<serde_json::Value>,
}

pub enum Status {
    Pending,
    Completed {
        segments: Vec<Segment>,
        usage_seconds: u64,
    },
}

#[async_trait]
pub trait SpeechProvider: Send + Sync {
    async fn submit(&self, blob: &Url, options: &Options) -> Result<Uuid, VendorError>;
    async fn poll(&self, task: Uuid) -> Result<Status, VendorError>;
}

pub struct Paraformer {
    client: Client,
    endpoint: Url,
    key: String,
    result_origin: Url,
}

impl Paraformer {
    /// Explicit operator configuration. Nothing is sent until the job owner submits.
    pub fn new(endpoint: Url, result_origin: Url, key: String) -> Result<Self, VendorError> {
        for origin in [&endpoint, &result_origin] {
            if origin.scheme() != "https"
                || origin.host_str().is_none()
                || origin.path() != "/"
                || origin.query().is_some()
                || origin.fragment().is_some()
                || !origin.username().is_empty()
                || origin.password().is_some()
            {
                return Err(VendorError::Options);
            }
        }
        if key.trim().is_empty() {
            return Err(VendorError::Options);
        }
        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(Policy::none())
            .build()
            .map_err(|_| VendorError::Unavailable)?;
        Ok(Self {
            client,
            endpoint,
            key,
            result_origin,
        })
    }
}

async fn response_json<T: DeserializeOwned>(
    request: RequestBuilder,
    cap: usize,
) -> Result<T, VendorError> {
    let mut response = request.send().await.map_err(|_| VendorError::Unavailable)?;
    let status = response.status();
    if status.is_server_error() || status.as_u16() == 429 {
        return Err(VendorError::Unavailable);
    }
    if !status.is_success() {
        return Err(VendorError::Failed);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| VendorError::Unavailable)?
    {
        if chunk.len() > cap - bytes.len() {
            return Err(VendorError::Failed);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| VendorError::Failed)
}

#[derive(Deserialize)]
struct Envelope {
    output: Output,
    usage: Option<Usage>,
}
#[derive(Deserialize)]
struct Output {
    task_id: Uuid,
    task_status: String,
    results: Option<Vec<FileResult>>,
}
#[derive(Deserialize)]
struct Usage {
    duration: u64,
}
#[derive(Deserialize)]
struct FileResult {
    subtask_status: String,
    transcription_url: Option<String>,
}
#[derive(Deserialize)]
struct ResultFile {
    transcripts: Vec<Channel>,
}
#[derive(Deserialize)]
struct Channel {
    channel_id: u32,
    sentences: Vec<Sentence>,
}

#[async_trait]
impl SpeechProvider for Paraformer {
    async fn submit(&self, blob: &Url, options: &Options) -> Result<Uuid, VendorError> {
        let url = self
            .endpoint
            .join("api/v1/services/audio/asr/transcription")
            .map_err(|_| VendorError::Options)?;
        let request = self.client.post(url).bearer_auth(&self.key).header("X-DashScope-Async","enable")
            .json(&serde_json::json!({"model":"paraformer-v2","input":{"file_urls":[blob.as_str()]},"parameters":options}));
        let response: Envelope = response_json(request, 64 * 1024).await?;
        Ok(response.output.task_id)
    }

    async fn poll(&self, task: Uuid) -> Result<Status, VendorError> {
        let url = self
            .endpoint
            .join(&format!("api/v1/tasks/{task}"))
            .map_err(|_| VendorError::Options)?;
        let response: Envelope =
            response_json(self.client.get(url).bearer_auth(&self.key), 64 * 1024).await?;
        if response.output.task_id != task {
            return Err(VendorError::Failed);
        }
        match response.output.task_status.as_str() {
            "PENDING" | "RUNNING" => return Ok(Status::Pending),
            "SUCCEEDED" => (),
            _ => return Err(VendorError::Failed),
        }
        let [file]: [FileResult; 1] = response
            .output
            .results
            .ok_or(VendorError::Failed)?
            .try_into()
            .map_err(|_| VendorError::Failed)?;
        if file.subtask_status != "SUCCEEDED" {
            return Err(VendorError::Failed);
        }
        let url = Url::parse(&file.transcription_url.ok_or(VendorError::Failed)?)
            .map_err(|_| VendorError::Failed)?;
        if url.origin() != self.result_origin.origin()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(VendorError::Failed);
        }
        let usage_seconds = response.usage.ok_or(VendorError::Failed)?.duration;
        // The signed result URL authorizes this GET. Never forward the provider bearer.
        let result: ResultFile = response_json(self.client.get(url), 32 * 1024 * 1024).await?;
        let [channel]: [Channel; 1] = result
            .transcripts
            .try_into()
            .map_err(|_| VendorError::Failed)?;
        if channel.channel_id != 0 {
            return Err(VendorError::Failed);
        }
        let mut segments = Vec::new();
        for sentence in channel.sentences {
            if sentence.text.trim().is_empty() {
                continue;
            }
            let timestamp = |value: Option<serde_json::Value>| {
                value
                    .and_then(|v| v.as_i64())
                    .and_then(|v| u64::try_from(v).ok())
                    .ok_or(VendorError::Failed)
            };
            segments.push(Segment {
                start_ms: timestamp(sentence.begin_time)?,
                end_ms: timestamp(sentence.end_time)?,
                speaker: sentence
                    .speaker_id
                    .map(|id| {
                        id.as_u64()
                            .map(|n| n.to_string())
                            .ok_or(VendorError::Failed)
                    })
                    .transpose()?,
                text: sentence.text,
            });
        }
        Ok(Status::Completed {
            segments: validate(segments).map_err(|_| VendorError::Failed)?,
            usage_seconds,
        })
    }
}
