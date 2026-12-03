//! Bounded, owner-invoked media preparation, not a second speech job owner.
//!
//! One shared executor per private spool root; files are retained until explicit
//! owner cleanup or Drop. The durable job owner must call `discard_orphan` only
//! after deciding that an attempt is no longer live, and must CAS its generation
//! before publishing a prepared chunk. This module cannot decide durable state.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const MIB: u64 = 1024 * 1024;
const PCM_BYTES_PER_MS: u64 = 32; // mono, 16 kHz, signed 16-bit
const HEADER_BYTES: u64 = 44;
const PROVIDER_MAX_CHUNK_MS: u64 = 12 * 3600 * 1000;
const IO_BUFFER: usize = 16 * 1024;
const PROBE_BYTES: usize = 8192;
const WEBM_HEADER_BYTES: u64 = 64 * 1024;

/// Only fixed, non-sensitive errors leave this boundary, including spawn/IO
/// failures. Never attach an OS error, command Debug, argv, stdout or stderr.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MediaError {
    #[error("invalid media configuration")]
    Configuration,
    #[error("media execution requires Linux resource limits")]
    UnsupportedPlatform,
    #[error("media resources are busy")]
    Busy,
    #[error("unsupported media type")]
    UnsupportedMedia,
    #[error("media input exceeds upload limit")]
    InputLimit,
    #[error("invalid media input")]
    InvalidMedia,
    #[error("media slice contains no audio")]
    EmptyAudio,
    #[error("media execution failed")]
    Execution,
    #[error("media output exceeds resource limit")]
    OutputLimit,
    #[error("media execution timed out")]
    Timeout,
    #[error("media execution cancelled")]
    Cancelled,
    #[error("media temporary storage unavailable")]
    Storage,
    #[error("media cleanup deferred")]
    Cleanup,
}

/// Paths are administrator-controlled, never taken from an upload filename.
/// Production execution intentionally fails closed on non-Linux platforms.
#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MediaConfig {
    pub root: PathBuf,
    pub ffmpeg: PathBuf,
    pub ffprobe: PathBuf,
    pub max_upload_bytes: u64,
    pub max_spool_bytes: u64,
    pub max_decoded_seconds: u64,
    pub max_processes: usize,
    /// A slice size, NOT an aggregate recording-duration limit.
    pub chunk_ms: u64,
    pub address_space_bytes: u64,
    pub cpu_seconds: u64,
    pub probe_timeout_seconds: u64,
    pub chunk_timeout_seconds: u64,
}

impl std::fmt::Debug for MediaConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaConfig").finish_non_exhaustive()
    }
}

impl Default for MediaConfig {
    fn default() -> Self {
        Self {
            root: "/var/lib/hub/speech-media".into(),
            ffmpeg: "/usr/bin/ffmpeg".into(),
            ffprobe: "/usr/bin/ffprobe".into(),
            max_upload_bytes: 200 * MIB,
            max_spool_bytes: 4 * 1024 * MIB,
            max_decoded_seconds: 4 * 3600,
            max_processes: 1,
            chunk_ms: PROVIDER_MAX_CHUNK_MS,
            address_space_bytes: 1024 * MIB,
            cpu_seconds: 120,
            probe_timeout_seconds: 60,
            chunk_timeout_seconds: 300,
        }
    }
}

impl MediaConfig {
    pub fn validate(&self) -> Result<(), MediaError> {
        let reservation = self.reservation()?;
        if !self.root.is_absolute()
            || !self.ffmpeg.is_absolute()
            || !self.ffprobe.is_absolute()
            || self.max_upload_bytes == 0
            || self.max_spool_bytes < reservation
            || !(1..=16).contains(&self.max_processes)
            || self.address_space_bytes < 64 * MIB
            || self.cpu_seconds == 0
            || self.probe_timeout_seconds == 0
            || self.chunk_timeout_seconds == 0
        {
            return Err(MediaError::Configuration);
        }
        Ok(())
    }

    fn pcm_limit(&self) -> Result<u64, MediaError> {
        let available = self
            .max_spool_bytes
            .checked_sub(self.max_upload_bytes)
            .and_then(|n| n.checked_sub(self.chunk_bytes().ok()?))
            .and_then(|n| n.checked_sub(HEADER_BYTES))
            .ok_or(MediaError::Configuration)?;
        let duration_limit = self
            .max_decoded_seconds
            .checked_mul(32000)
            .ok_or(MediaError::Configuration)?;
        let limit = available.min(duration_limit).min(u64::from(u32::MAX) - 36) & !1;
        if limit == 0 {
            return Err(MediaError::Configuration);
        }
        Ok(limit)
    }

    fn reservation(&self) -> Result<u64, MediaError> {
        Ok(self.max_upload_bytes + self.chunk_bytes()? + HEADER_BYTES + self.pcm_limit()?)
    }

    fn chunk_bytes(&self) -> Result<u64, MediaError> {
        // Paraformer-v2 accepts up to 12 hours and 2 GB per file. At 32 KB/s
        // the duration cap binds first, even with the WAV header.
        if !(1..=PROVIDER_MAX_CHUNK_MS).contains(&self.chunk_ms) {
            return Err(MediaError::Configuration);
        }
        let deploy_ms = self
            .max_decoded_seconds
            .checked_mul(1000)
            .ok_or(MediaError::Configuration)?;
        self.chunk_ms
            .min(deploy_ms)
            .checked_mul(PCM_BYTES_PER_MS)
            .and_then(|n| n.checked_add(HEADER_BYTES))
            .filter(|n| *n <= u32::MAX as u64)
            .ok_or(MediaError::Configuration)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaType {
    Ogg,
    Mp3,
    Mp4,
    Wav,
    Webm,
    Flac,
}

impl MediaType {
    pub fn from_content_type(value: &str) -> Result<Self, MediaError> {
        match value
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "audio/ogg" => Ok(Self::Ogg),
            "audio/mpeg" => Ok(Self::Mp3),
            "audio/mp4" => Ok(Self::Mp4),
            "audio/wav" => Ok(Self::Wav),
            "audio/webm" => Ok(Self::Webm),
            "audio/flac" => Ok(Self::Flac),
            _ => Err(MediaError::UnsupportedMedia),
        }
    }

    fn demuxer(self) -> &'static str {
        match self {
            Self::Ogg => "ogg",
            Self::Mp3 => "mp3",
            Self::Mp4 => "mov",
            Self::Wav => "wav",
            Self::Webm => "matroska",
            Self::Flac => "flac",
        }
    }

    fn header_matches(self, bytes: &[u8]) -> bool {
        match self {
            Self::Ogg => bytes.starts_with(b"OggS"),
            Self::Mp3 => {
                bytes.starts_with(b"ID3")
                    || (bytes.len() >= 2 && bytes[0] == 0xff && bytes[1] & 0xe0 == 0xe0)
            }
            Self::Mp4 => bytes.get(4..8) == Some(b"ftyp"),
            Self::Wav => {
                (bytes.starts_with(b"RIFF") || bytes.starts_with(b"RF64"))
                    && bytes.get(8..12) == Some(b"WAVE")
            }
            Self::Webm => bytes.starts_with(&[0x1a, 0x45, 0xdf, 0xa3]),
            Self::Flac => bytes.starts_with(b"fLaC"),
        }
    }
}

struct Pool {
    config: MediaConfig,
    // Held for the entire executor lifetime: a second process cannot evade the
    // shared disk accounting by opening the same root.
    _root_lock: File,
    reserved: Mutex<u64>,
    startup_orphans: Mutex<HashMap<Uuid, u64>>,
    processes: Arc<Semaphore>,
    #[cfg(test)]
    test_child: Option<String>,
    #[cfg(test)]
    last_pid: std::sync::atomic::AtomicU32,
    #[cfg(test)]
    reap_gate: Option<Arc<Semaphore>>,
}

#[derive(Clone)]
pub struct MediaExecutor(Arc<Pool>);

impl MediaExecutor {
    pub fn new(config: MediaConfig) -> Result<Self, MediaError> {
        if !cfg!(target_os = "linux") {
            return Err(MediaError::UnsupportedPlatform);
        }
        Self::open(config)
    }

    fn open(config: MediaConfig) -> Result<Self, MediaError> {
        config.validate()?;
        ensure_private_root(&config.root)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(config.root.join(".lock"))
            .map_err(|_| MediaError::Storage)?;
        lock.try_lock_exclusive().map_err(|_| MediaError::Busy)?;
        // Orphans are never silently forgotten. Their actual bytes count until
        // the durable owner asks us to discard the corresponding attempt.
        let occupied = spool_bytes(&config.root)?;
        let mut startup_orphans = HashMap::new();
        for entry in fs::read_dir(&config.root).map_err(|_| MediaError::Storage)? {
            let entry = entry.map_err(|_| MediaError::Storage)?;
            if entry.file_name() == ".lock" {
                continue;
            }
            let id = entry
                .file_name()
                .to_str()
                .and_then(|s| Uuid::parse_str(s).ok())
                .ok_or(MediaError::Storage)?;
            startup_orphans.insert(id, spool_bytes(&entry.path())?);
        }
        Ok(Self(Arc::new(Pool {
            startup_orphans: Mutex::new(startup_orphans),
            processes: Arc::new(Semaphore::new(config.max_processes)),
            config,
            _root_lock: lock,
            reserved: Mutex::new(occupied),
            #[cfg(test)]
            test_child: None,
            #[cfg(test)]
            last_pid: std::sync::atomic::AtomicU32::new(0),
            #[cfg(test)]
            reap_gate: None,
        })))
    }

    /// Lists opaque attempt IDs only, never paths or input names. The durable
    /// job owner reconciles these IDs before serving requests after restart.
    pub fn max_upload_bytes(&self) -> u64 {
        self.0.config.max_upload_bytes
    }

    pub fn upload_timeout(&self) -> Duration {
        let config = &self.0.config;
        // Budget for a 64 KiB/s uplink, probe, full decode when duration is
        // missing, and 60 seconds for staging and admission.
        Duration::from_secs(config.max_upload_bytes.div_ceil(64 * 1024))
            .saturating_add(Duration::from_secs(config.probe_timeout_seconds).saturating_mul(2))
            .saturating_add(Duration::from_secs(config.chunk_timeout_seconds))
            .saturating_add(Duration::from_secs(60))
    }

    pub fn attempts(&self) -> Result<Vec<Uuid>, MediaError> {
        let mut attempts = Vec::new();
        for entry in fs::read_dir(&self.0.config.root).map_err(|_| MediaError::Storage)? {
            let entry = entry.map_err(|_| MediaError::Storage)?;
            if entry.file_name() == ".lock" {
                continue;
            }
            let name = entry.file_name();
            let id = name
                .to_str()
                .and_then(|s| Uuid::parse_str(s).ok())
                .ok_or(MediaError::Storage)?;
            if !entry.file_type().map_err(|_| MediaError::Storage)?.is_dir() {
                return Err(MediaError::Storage);
            }
            attempts.push(id);
        }
        Ok(attempts)
    }

    /// Call only for an attempt the durable owner has declared inactive, never
    /// concurrently with a live MediaJob for that ID. Does not change job state.
    pub fn discard_orphan(&mut self, id: Uuid) -> Result<(), MediaError> {
        // Startup inventory entries are exclusively owned until restore removes them.
        let mut orphans = self
            .0
            .startup_orphans
            .lock()
            .map_err(|_| MediaError::Storage)?;
        if let Some(bytes) = orphans.get(&id).copied() {
            remove_attempt(&self.0.config.root.join(id.to_string()))?;
            self.release(bytes);
            orphans.remove(&id);
            return Ok(());
        }
        drop(orphans);
        // Require unique pool ownership so no live MediaJob or executor clone
        // can race filesystem reconciliation or release another reservation.
        let pool = Arc::get_mut(&mut self.0).ok_or(MediaError::Busy)?;
        let path = pool.config.root.join(id.to_string());
        remove_attempt(&path)?;
        pool.startup_orphans
            .get_mut()
            .map_err(|_| MediaError::Storage)?
            .remove(&id);
        *pool.reserved.lock().map_err(|_| MediaError::Storage)? = spool_bytes(&pool.config.root)?;
        Ok(())
    }

    /// Used during exclusive startup reconciliation for an active Store attempt.
    pub fn restore(
        &mut self,
        id: Uuid,
        media_type: MediaType,
        mut checkpoint: Option<DecodeCheckpoint>,
    ) -> Result<MediaJob, MediaError> {
        let pool = &self.0;
        let mut orphans = pool
            .startup_orphans
            .lock()
            .map_err(|_| MediaError::Storage)?;
        let owned = *orphans.get(&id).ok_or(MediaError::Busy)?;
        let path = pool.config.root.join(id.to_string());
        if !fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_dir()) {
            return Err(MediaError::Storage);
        }
        let original = path.join("input");
        if !fs::symlink_metadata(&original)
            .is_ok_and(|m| m.file_type().is_file() && m.len() <= pool.config.max_upload_bytes)
        {
            return Err(MediaError::Storage);
        }
        let mut input = File::open(original).map_err(|_| MediaError::Storage)?;
        let mut digest = Sha256::new();
        std::io::copy(&mut input, &mut digest).map_err(|_| MediaError::Storage)?;
        let legacy = checkpoint.as_ref().is_some_and(|c| c.chunk_ms.is_none());
        let mut saved_chunk_ms = checkpoint.as_ref().and_then(|c| c.chunk_ms);
        let mut legacy_path = None;
        for entry in fs::read_dir(&path).map_err(|_| MediaError::Storage)? {
            let entry = entry.map_err(|_| MediaError::Storage)?;
            if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                return Err(MediaError::Storage);
            }
            let name = entry.file_name();
            if name == "input" || name == "decoded.wav" {
                continue;
            }
            if name
                .to_str()
                .and_then(|n| n.strip_suffix(".wav"))
                .is_none_or(|s| Uuid::parse_str(s).is_err())
            {
                return Err(MediaError::Storage);
            }
            if legacy {
                if saved_chunk_ms.is_some() {
                    return Err(MediaError::InvalidMedia);
                }
                // Pre-D1 checkpoints did not store the slice width. The WAV
                // prepared before submit supplies its exact prior boundary.
                let mut wav = File::open(entry.path()).map_err(|_| MediaError::Storage)?;
                let length = wav.metadata().map_err(|_| MediaError::Storage)?.len();
                let pcm = length
                    .checked_sub(HEADER_BYTES)
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| *n > 0 && *n % 2 == 0 && *n <= u32::MAX - 36)
                    .ok_or(MediaError::InvalidMedia)?;
                let mut header = [0; HEADER_BYTES as usize];
                wav.read_exact(&mut header)
                    .map_err(|_| MediaError::InvalidMedia)?;
                if header != wav_header(pcm) {
                    return Err(MediaError::InvalidMedia);
                }
                saved_chunk_ms = Some(u64::from(pcm).div_ceil(PCM_BYTES_PER_MS));
                // Preserve the legacy evidence through a second startup crash.
                // The owner persists the migrated checkpoint before chunk().
                legacy_path = Some(entry.path());
                continue;
            }
            fs::remove_file(entry.path()).map_err(|_| MediaError::Cleanup)?;
        }
        let chunk_ms = if checkpoint.is_some() {
            saved_chunk_ms.ok_or(MediaError::InvalidMedia)?
        } else {
            pool.config.chunk_ms
        };
        let deploy_ms = pool.config.max_decoded_seconds * 1000;
        if !(1..=PROVIDER_MAX_CHUNK_MS).contains(&chunk_ms)
            || chunk_ms.min(deploy_ms) > pool.config.chunk_ms.min(deploy_ms)
        {
            return Err(MediaError::Configuration);
        }
        if let Some(c) = &mut checkpoint {
            c.chunk_ms = Some(chunk_ms);
        }
        let mut used = pool.reserved.lock().map_err(|_| MediaError::Storage)?;
        let occupied = *used;
        let reservation = pool.config.reservation()?;
        let next = occupied
            .checked_sub(owned)
            .and_then(|n| n.checked_add(reservation))
            .filter(|n| *n <= pool.config.max_spool_bytes)
            .ok_or(MediaError::Busy)?;
        *used = next;
        orphans.remove(&id);
        Ok(MediaJob {
            files: Arc::new(MediaFiles {
                executor: self.clone(),
                path,
                reservation,
                cleaned: false,
                durable: std::sync::atomic::AtomicBool::new(false),
            }),
            media_type,
            chunk_path: legacy_path,
            chunk_access: None,
            audio_streams: None,
            pcm_bytes: None,
            chunk_ms,
            input_digest: digest.finalize().into(),
            checkpoint,
            recipe: None,
        })
    }
    /// Stream an already-authorized upload into an owner-selected random attempt
    /// ID. Failed/aborted uploads remove their partial files; filenames are fixed.
    pub async fn ingest<R: AsyncRead + Unpin>(
        &self,
        id: Uuid,
        media_type: MediaType,
        mut input: R,
        cancel: &CancellationToken,
    ) -> Result<MediaJob, MediaError> {
        check_cancel(cancel)?;
        let reservation = self.0.config.reservation()?;
        {
            let mut used = self.0.reserved.lock().map_err(|_| MediaError::Storage)?;
            let next = used.checked_add(reservation).ok_or(MediaError::Busy)?;
            if next > self.0.config.max_spool_bytes {
                return Err(MediaError::Busy);
            }
            *used = next;
        }
        let path = self.0.config.root.join(id.to_string());
        if fs::create_dir(&path).is_err() {
            self.release(reservation);
            return Err(MediaError::Storage);
        }
        let mut job = MediaJob {
            files: Arc::new(MediaFiles {
                executor: self.clone(),
                path,
                reservation,
                cleaned: false,
                durable: std::sync::atomic::AtomicBool::new(false),
            }),
            media_type,
            chunk_path: None,
            chunk_access: None,
            audio_streams: None,
            pcm_bytes: None,
            chunk_ms: self.0.config.chunk_ms,
            input_digest: [0; 32],
            checkpoint: None,
            recipe: None,
        };
        private_permissions(&job.files.path, true)?;
        let mut file = create_private(&job.files.path.join("input"))?;
        let mut buffer = [0_u8; IO_BUFFER];
        let mut total = 0_u64;
        let mut digest = Sha256::new();
        loop {
            let count = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(MediaError::Cancelled),
                n = input.read(&mut buffer) => n.map_err(|_| MediaError::Storage)?,
            };
            if count == 0 {
                break;
            }
            total = total
                .checked_add(count as u64)
                .ok_or(MediaError::InputLimit)?;
            if total > self.0.config.max_upload_bytes {
                return Err(MediaError::InputLimit);
            }
            digest.update(&buffer[..count]);
            file.write_all(&buffer[..count])
                .map_err(|_| MediaError::Storage)?;
        }
        file.sync_all().map_err(|_| MediaError::Storage)?;
        file.seek(SeekFrom::Start(0))
            .map_err(|_| MediaError::Storage)?;
        let mut header = [0_u8; 12];
        let n = file.read(&mut header).map_err(|_| MediaError::Storage)?;
        if !media_type.header_matches(&header[..n]) {
            return Err(MediaError::InvalidMedia);
        }
        if media_type == MediaType::Webm {
            check_webm_doctype(&mut file, total)?;
        }
        check_cancel(cancel)?;
        job.input_digest = digest.finalize().into();
        Ok(job)
    }

    fn release(&self, bytes: u64) {
        if let Ok(mut used) = self.0.reserved.lock() {
            *used = used.saturating_sub(bytes);
        }
    }
}

/// Borrowed by the one durable job owner. `&mut self` serializes probe/slices and
/// keeps at most one output file. No transcript, token or provider key is stored.
pub struct MediaJob {
    files: Arc<MediaFiles>,
    media_type: MediaType,
    chunk_path: Option<PathBuf>,
    chunk_access: Option<Arc<Mutex<ChunkAccess>>>,
    audio_streams: Option<usize>,
    pcm_bytes: Option<u64>,
    chunk_ms: u64,
    input_digest: [u8; 32],
    recipe: Option<[u8; 32]>,
    checkpoint: Option<DecodeCheckpoint>,
}

/// Store-owned metadata for the last complete WAV. Do not log the fingerprint.
#[derive(Clone, Serialize, Deserialize)]
pub struct DecodeCheckpoint {
    recipe: [u8; 32],
    samples: u64,
    #[serde(default)]
    chunk_ms: Option<u64>,
}

// Also held by each live/reaping child. Unlink and budget release occur only
// after the final lease drops, so open child FDs cannot escape disk accounting.
struct MediaFiles {
    executor: MediaExecutor,
    path: PathBuf,
    reservation: u64,
    cleaned: bool,
    durable: std::sync::atomic::AtomicBool,
}

impl MediaFiles {
    fn clean(&mut self) -> Result<(), MediaError> {
        if !self.cleaned {
            remove_attempt(&self.path)?;
            self.executor.release(self.reservation);
            self.cleaned = true;
        }
        Ok(())
    }
}

impl Drop for MediaFiles {
    fn drop(&mut self) {
        // Runtime shutdown drops worker futures. Keep an admitted source and its
        // spool available to startup recovery until the job owner explicitly cleans it.
        if !self.durable.load(std::sync::atomic::Ordering::Acquire) && self.clean().is_err() {
            tracing::warn!(reason = "cleanup_deferred", "speech media cleanup deferred");
        }
    }
}

impl MediaJob {
    pub(super) fn restored_checkpoint(&self) -> Option<DecodeCheckpoint> {
        self.checkpoint.clone()
    }
    pub fn retain_for_recovery(&self) {
        self.files
            .durable
            .store(true, std::sync::atomic::Ordering::Release);
    }

    pub fn billable_ceiling_ms(&self) -> Option<i64> {
        let samples = self.pcm_bytes? / 2;
        let per_chunk = self.chunk_ms.checked_mul(16)?;
        let whole = samples / per_chunk;
        let last = samples % per_chunk;
        let seconds = whole
            .checked_mul(per_chunk.div_ceil(16_000))?
            .checked_add(last.div_ceil(16_000))?;
        i64::try_from(seconds.checked_mul(1000)?).ok()
    }
    pub fn decoded_duration_ms(&self) -> Option<u64> {
        self.pcm_bytes.map(|n| n.div_ceil(32))
    }
    pub fn input_digest(&self) -> [u8; 32] {
        self.input_digest
    }

    /// Container-declared milliseconds, rounded up, for planning only. This is
    /// NOT trusted for quotas or completion: actual decoded sample counts in
    /// PreparedChunk are authoritative. There is no aggregate duration cutoff.
    pub async fn declared_duration_ms(
        &mut self,
        cancel: &CancellationToken,
    ) -> Result<Option<u64>, MediaError> {
        let mut command = self.command(true);
        command.args([
            "-show_entries",
            "stream=codec_name,codec_type:format=duration",
            "-of",
            "json",
        ]);
        command.arg(self.files.path.join("input"));
        let timeout = Duration::from_secs(self.files.executor.0.config.probe_timeout_seconds);
        let output = self.run(command, timeout, Output::Probe, cancel).await?;
        let document: ProbeDocument =
            serde_json::from_slice(&output).map_err(|_| MediaError::InvalidMedia)?;
        if document.streams.is_empty()
            || document.streams.iter().any(|stream| {
                stream.codec_type != "audio"
                    || (self.media_type == MediaType::Ogg && stream.codec_name != "opus")
                    || (self.media_type == MediaType::Webm
                        && !matches!(stream.codec_name.as_str(), "opus" | "vorbis"))
            })
        {
            return Err(MediaError::UnsupportedMedia);
        }
        self.audio_streams = Some(document.streams.len());
        document
            .format
            .duration
            .filter(|value| value != "N/A")
            .map(|value| parse_duration(value.as_bytes()))
            .transpose()
    }

    /// Extract just one slice. The caller persists the offset/chunk identity in
    /// its existing Store before provider submission, and removes this chunk
    /// after the provider no longer needs it. Next invocation replaces it.
    pub async fn chunk(
        &mut self,
        start_ms: u64,
        cancel: &CancellationToken,
    ) -> Result<Option<PreparedChunk>, MediaError> {
        if self.audio_streams.is_none() {
            // Probe metadata validates streams, but cannot authorize truncation
            // or billing based on attacker-controlled declared duration.
            self.declared_duration_ms(cancel).await?;
        }
        self.remove_chunk()?;
        check_cancel(cancel)?;
        if self.recipe.is_none() {
            let mut hash = Sha256::new();
            hash.update(b"speech-decode/v1/first-audio-or-amix-longest-dropout0/mono-16000-s16le");
            hash.update(self.media_type.demuxer());
            hash.update(self.input_digest);
            hash.update(self.decoder_version(cancel).await?);
            let recipe = hash.finalize().into();
            self.recipe = Some(recipe);
            if let Some(checkpoint) = self.checkpoint.take() {
                if checkpoint.recipe == recipe {
                    let limit = self.files.executor.0.config.pcm_limit()?;
                    self.pcm_bytes = checkpoint.samples.checked_mul(2).filter(|n| *n <= limit);
                }
            }
        }
        let spool = self.files.path.join("decoded.wav");
        if !self
            .pcm_bytes
            .is_some_and(|n| fs::metadata(&spool).is_ok_and(|m| m.len() == HEADER_BYTES + n))
        {
            self.pcm_bytes = None;
            match fs::remove_file(&spool) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(MediaError::Storage),
            }
            let result = self.decode(&spool, cancel).await;
            if result.is_err() && spool.exists() {
                fs::remove_file(&spool).map_err(|_| MediaError::Cleanup)?;
            }
            self.pcm_bytes = Some(result?);
        }
        let total = self.pcm_bytes.ok_or(MediaError::Storage)?;
        let offset = start_ms
            .checked_mul(PCM_BYTES_PER_MS)
            .ok_or(MediaError::InvalidMedia)?;
        if offset >= total {
            return if start_ms == 0 {
                Err(MediaError::EmptyAudio)
            } else {
                Ok(None)
            };
        }
        let bytes = (total - offset).min(
            self.chunk_ms
                .checked_mul(PCM_BYTES_PER_MS)
                .ok_or(MediaError::Configuration)?,
        );
        let output = self.files.path.join(format!("{}.wav", Uuid::new_v4()));
        self.chunk_path = Some(output.clone());
        let mut source = File::open(spool).map_err(|_| MediaError::Storage)?;
        source
            .seek(SeekFrom::Start(HEADER_BYTES + offset))
            .map_err(|_| MediaError::Storage)?;
        let mut dest = create_private(&output)?;
        dest.write_all(&wav_header(bytes as u32))
            .map_err(|_| MediaError::Storage)?;
        let mut remaining = bytes;
        let mut buffer = [0; IO_BUFFER];
        while remaining > 0 {
            check_cancel(cancel)?;
            let count = remaining.min(IO_BUFFER as u64) as usize;
            source
                .read_exact(&mut buffer[..count])
                .map_err(|_| MediaError::Storage)?;
            dest.write_all(&buffer[..count])
                .map_err(|_| MediaError::Storage)?;
            remaining -= count as u64;
            tokio::task::yield_now().await;
        }
        let access = Arc::new(Mutex::new(ChunkAccess {
            closed: false,
            readers: 0,
        }));
        self.chunk_access = Some(access.clone());
        Ok(Some(PreparedChunk {
            path: output,
            files: Arc::downgrade(&self.files),
            access,
            start_ms,
            samples: bytes / 2,
        }))
    }

    async fn decoder_version(&self, cancel: &CancellationToken) -> Result<Vec<u8>, MediaError> {
        #[cfg(test)]
        if self.files.executor.0.test_child.is_some() {
            return Ok(Vec::from("synthetic-decoder"));
        }
        let mut version = self.command(false);
        version.arg("-version");
        self.run(
            version,
            Duration::from_secs(self.files.executor.0.config.probe_timeout_seconds),
            Output::Probe,
            cancel,
        )
        .await
    }

    pub fn checkpoint(&self) -> Option<DecodeCheckpoint> {
        Some(DecodeCheckpoint {
            recipe: self.recipe?,
            samples: self.pcm_bytes? / 2,
            chunk_ms: Some(self.chunk_ms),
        })
    }

    async fn decode(&self, path: &Path, cancel: &CancellationToken) -> Result<u64, MediaError> {
        let mut command = self.command(false);
        command.arg("-i");
        command.arg(self.files.path.join("input"));
        if self.audio_streams.unwrap_or(0) > 1 {
            command.args([
                "-filter_complex",
                &format!(
                    "amix=inputs={}:duration=longest:dropout_transition=0",
                    self.audio_streams.unwrap_or(0)
                ),
            ]);
        } else {
            command.args(["-map", "0:a:0"]);
        }
        command.args([
            "-vn",
            "-sn",
            "-dn",
            "-ac",
            "1",
            "-ar",
            "16000",
            "-c:a",
            "pcm_s16le",
            "-threads",
            "1",
            "-map_metadata",
            "-1",
            "-f",
            "s16le",
            "pipe:1",
        ]);
        let timeout = Duration::from_secs(self.files.executor.0.config.chunk_timeout_seconds);
        self.run(command, timeout, Output::Pcm(path), cancel)
            .await?;
        Ok(fs::metadata(path).map_err(|_| MediaError::Storage)?.len() - HEADER_BYTES)
    }

    pub fn remove_chunk(&mut self) -> Result<(), MediaError> {
        let Some(path) = &self.chunk_path else {
            return Ok(());
        };
        if let Some(access) = &self.chunk_access {
            let mut access = access.lock().map_err(|_| MediaError::Cleanup)?;
            if access.readers != 0 {
                return Err(MediaError::Busy);
            }
            // Serialize against open(): no reader can open an unlinked file
            // after this check and escape the one-chunk reservation.
            access.closed = true;
        }
        match fs::remove_file(path) {
            Ok(()) => {
                self.chunk_path = None;
                self.chunk_access = None;
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.chunk_path = None;
                self.chunk_access = None;
                Ok(())
            }
            Err(_) => Err(MediaError::Cleanup),
        }
    }

    /// Wait until existing child and response-reader leases close before acknowledging deletion.
    pub async fn cleanup_wait(self) -> Result<(), MediaError> {
        if let Some(access) = &self.chunk_access {
            access.lock().map_err(|_| MediaError::Cleanup)?.closed = true;
        }
        while Arc::strong_count(&self.files) > 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut files = Arc::try_unwrap(self.files).map_err(|_| MediaError::Cleanup)?;
        loop {
            if files.clean().is_ok() {
                return Ok(());
            }
            tracing::warn!(reason = "cleanup_deferred", "speech cleanup retry pending");
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    pub fn cleanup(self) -> Result<(), MediaError> {
        if let Some(access) = &self.chunk_access {
            access.lock().map_err(|_| MediaError::Cleanup)?.closed = true;
        }
        // try_unwrap also prevents a concurrent PreparedChunk::open upgrade.
        // Existing readers keep the files/budget until their actual FD closes.
        Arc::try_unwrap(self.files)
            .map_err(|_| MediaError::Cleanup)?
            .clean()
    }

    fn command(&self, probe: bool) -> Command {
        let cfg = &self.files.executor.0.config;
        let mut command = Command::new(if probe { &cfg.ffprobe } else { &cfg.ffmpeg });
        command
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        // Avoid FFREPORT and inherited service credentials/proxies. stderr is
        // discarded by the OS, never buffered or attached to an error.
        command.args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-max_alloc",
            "33554432",
        ]);
        if !probe {
            command.args([
                "-nostdin",
                "-xerror",
                "-filter_threads",
                "1",
                "-filter_complex_threads",
                "1",
            ]);
        }
        command.args([
            "-threads",
            "1",
            "-protocol_whitelist",
            "file",
            "-format_whitelist",
            self.media_type.demuxer(),
            "-f",
            self.media_type.demuxer(),
            "-probesize",
            "1048576",
            "-analyzeduration",
            "5000000",
        ]);
        // Local seekable files are essential for valid MP4 with tail moov and
        // long input seeks (Debian bookworm FFmpeg 5 does not have fd protocol).
        // Playlist demuxers are excluded; MOV external references are disabled.
        if self.media_type == MediaType::Mp4 {
            command.args(["-enable_drefs", "0", "-use_absolute_path", "0"]);
        }
        command.current_dir(&self.files.path);
        command
    }

    async fn run(
        &self,
        mut command: Command,
        timeout: Duration,
        output: Output<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, MediaError> {
        check_cancel(cancel)?;
        let permit = self
            .files
            .executor
            .0
            .processes
            .clone()
            .try_acquire_owned()
            .map_err(|_| MediaError::Busy)?;
        #[cfg(test)]
        if let Some(mode) = &self.files.executor.0.test_child {
            let mode = if matches!(output, Output::Probe)
                && matches!(
                    mode.as_str(),
                    "pcm" | "flood" | "partial_sleep" | "empty" | "empty_failure"
                ) {
                "probe"
            } else {
                mode
            };
            command = tests::child_command(mode);
        }
        constrain_process(&mut command, &self.files.executor.0.config)?;
        command.kill_on_drop(true);
        let mut child = ChildGuard::new(
            command.spawn().map_err(|_| MediaError::Execution)?,
            Some(ProcessLease {
                _permit: permit,
                _files: self.files.clone(),
            }),
        );
        #[cfg(test)]
        self.files.executor.0.last_pid.store(
            child.child_mut().id().unwrap_or(0),
            std::sync::atomic::Ordering::SeqCst,
        );
        let stdout = child
            .child_mut()
            .stdout
            .take()
            .ok_or(MediaError::Execution)?;
        let read = consume(stdout, output, self.files.executor.0.config.pcm_limit()?);
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(MediaError::Cancelled),
            _ = tokio::time::sleep(timeout) => Err(MediaError::Timeout),
            result = async {
                let bytes = read.await?;
                let status = child.wait().await?;
                if !status.success() { return Err(MediaError::Execution); }
                Ok(bytes)
            } => result,
        };
        if result.is_err() {
            child.kill_and_reap().await;
        }
        // Cancellation wins even when both IO completion and cancel are ready.
        check_cancel(cancel)?;
        result
    }
}

pub struct PreparedChunk {
    path: PathBuf,
    files: Weak<MediaFiles>,
    access: Arc<Mutex<ChunkAccess>>,
    pub start_ms: u64,
    pub samples: u64,
}

impl PreparedChunk {
    pub(super) fn wav_bytes(&self) -> u64 {
        HEADER_BYTES + self.samples * 2
    }

    /// Read-only leased handle. Close it before requesting the next slice.
    /// Cleanup closes new opens; existing readers retain disk capacity until
    /// their file descriptors close. No raw File/FD escape hatch is exposed.
    pub fn open(&self) -> Result<ChunkReader, MediaError> {
        let files = self.files.upgrade().ok_or(MediaError::Storage)?;
        let mut access = self.access.lock().map_err(|_| MediaError::Storage)?;
        if access.closed {
            return Err(MediaError::Storage);
        }
        if access.readers != 0 {
            return Err(MediaError::Busy);
        }
        let file = File::open(&self.path).map_err(|_| MediaError::Storage)?;
        access.readers += 1;
        Ok(ChunkReader {
            file: Some(file),
            access: self.access.clone(),
            _files: files,
        })
    }
}

struct ChunkAccess {
    closed: bool,
    readers: usize,
}

pub struct ChunkReader {
    file: Option<File>,
    access: Arc<Mutex<ChunkAccess>>,
    _files: Arc<MediaFiles>,
}

impl Read for ChunkReader {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.file.as_mut().expect("live chunk reader").read(bytes)
    }
}

impl Seek for ChunkReader {
    fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
        self.file
            .as_mut()
            .expect("live chunk reader")
            .seek(position)
    }
}

impl Drop for ChunkReader {
    fn drop(&mut self) {
        // Close the descriptor before making the slice replaceable or releasing
        // the final MediaFiles lease (which unlinks files and frees budget).
        self.file.take();
        if let Ok(mut access) = self.access.lock() {
            access.readers -= 1;
        }
    }
}

enum Output<'a> {
    Probe,
    Pcm(&'a Path),
}

async fn consume(
    mut stdout: impl AsyncRead + Unpin,
    output: Output<'_>,
    max_pcm: u64,
) -> Result<Vec<u8>, MediaError> {
    let mut file = match output {
        Output::Probe => None,
        Output::Pcm(path) => {
            let mut f = create_private(path)?;
            f.write_all(&[0; HEADER_BYTES as usize])
                .map_err(|_| MediaError::Storage)?;
            Some(f)
        }
    };
    let max = if file.is_some() {
        max_pcm
    } else {
        PROBE_BYTES as u64
    };
    let mut probe = Vec::new();
    let mut buffer = [0; IO_BUFFER];
    let mut total = 0_u64;
    loop {
        let count = stdout
            .read(&mut buffer)
            .await
            .map_err(|_| MediaError::Execution)?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or(MediaError::OutputLimit)?;
        if total > max {
            return Err(MediaError::OutputLimit);
        }
        if let Some(file) = &mut file {
            file.write_all(&buffer[..count])
                .map_err(|_| MediaError::Storage)?;
        } else {
            probe.extend_from_slice(&buffer[..count]);
        }
    }
    if let Some(mut file) = file {
        if !total.is_multiple_of(2) {
            return Err(MediaError::InvalidMedia);
        }
        file.seek(SeekFrom::Start(0))
            .map_err(|_| MediaError::Storage)?;
        file.write_all(&wav_header(total as u32))
            .map_err(|_| MediaError::Storage)?;
        file.sync_all().map_err(|_| MediaError::Storage)?;
    }
    Ok(probe)
}

fn wav_header(bytes: u32) -> [u8; 44] {
    let mut header = [0; 44];
    header[0..4].copy_from_slice(b"RIFF");
    header[4..8].copy_from_slice(&(bytes + 36).to_le_bytes());
    header[8..16].copy_from_slice(b"WAVEfmt ");
    header[16..20].copy_from_slice(&16_u32.to_le_bytes());
    header[20..22].copy_from_slice(&1_u16.to_le_bytes());
    header[22..24].copy_from_slice(&1_u16.to_le_bytes());
    header[24..28].copy_from_slice(&16000_u32.to_le_bytes());
    header[28..32].copy_from_slice(&32000_u32.to_le_bytes());
    header[32..34].copy_from_slice(&2_u16.to_le_bytes());
    header[34..36].copy_from_slice(&16_u16.to_le_bytes());
    header[36..40].copy_from_slice(b"data");
    header[40..44].copy_from_slice(&bytes.to_le_bytes());
    header
}

#[derive(Deserialize)]
struct ProbeDocument {
    streams: Vec<ProbeStream>,
    format: ProbeFormat,
}
#[derive(Deserialize)]
struct ProbeStream {
    codec_type: String,
    codec_name: String,
}
#[derive(Deserialize)]
struct ProbeFormat {
    duration: Option<String>,
}

fn parse_duration(bytes: &[u8]) -> Result<u64, MediaError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| MediaError::InvalidMedia)?
        .trim();
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    if whole.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !fraction.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(MediaError::InvalidMedia);
    }
    let seconds: u64 = whole.parse().map_err(|_| MediaError::InvalidMedia)?;
    let mut millis = 0_u64;
    for i in 0..3 {
        millis = millis * 10 + fraction.as_bytes().get(i).map_or(0, |b| (b - b'0') as u64);
    }
    if fraction.as_bytes().iter().skip(3).any(|b| *b != b'0') {
        millis += 1;
    }
    seconds
        .checked_mul(1000)
        .and_then(|n| n.checked_add(millis))
        .filter(|n| *n > 0)
        .ok_or(MediaError::InvalidMedia)
}

fn read_ebml_vint(reader: &mut impl Read, id: bool) -> Result<(u64, u32), MediaError> {
    let mut first = [0; 1];
    reader
        .read_exact(&mut first)
        .map_err(|_| MediaError::InvalidMedia)?;
    let width = first[0].leading_zeros() + 1;
    if width > if id { 4 } else { 8 } {
        return Err(MediaError::InvalidMedia);
    }
    let mut value = if id {
        u64::from(first[0])
    } else {
        u64::from(first[0]) & (0xff_u64 >> width)
    };
    for _ in 1..width {
        reader
            .read_exact(&mut first)
            .map_err(|_| MediaError::InvalidMedia)?;
        value = (value << 8) | u64::from(first[0]);
    }
    // Unknown-length elements are not valid in the finite EBML header.
    if !id && value == (1_u64 << (7 * width)) - 1 {
        return Err(MediaError::InvalidMedia);
    }
    Ok((value, width))
}

fn check_webm_doctype(reader: &mut (impl Read + Seek), input_bytes: u64) -> Result<(), MediaError> {
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| MediaError::Storage)?;
    if read_ebml_vint(reader, true)?.0 != 0x1a45dfa3 {
        return Err(MediaError::InvalidMedia);
    }
    let (size, width) = read_ebml_vint(reader, false)?;
    let end = size
        .checked_add(4 + u64::from(width))
        .ok_or(MediaError::InvalidMedia)?;
    if end > input_bytes || end > WEBM_HEADER_BYTES {
        return Err(MediaError::InvalidMedia);
    }
    let mut found = false;
    while reader.stream_position().map_err(|_| MediaError::Storage)? < end {
        let id = read_ebml_vint(reader, true)?.0;
        let size = read_ebml_vint(reader, false)?.0;
        let position = reader.stream_position().map_err(|_| MediaError::Storage)?;
        let next = position
            .checked_add(size)
            .filter(|next| *next <= end)
            .ok_or(MediaError::InvalidMedia)?;
        if id == 0x4282 {
            if found || size != 4 {
                return Err(MediaError::UnsupportedMedia);
            }
            let mut doctype = [0; 4];
            reader
                .read_exact(&mut doctype)
                .map_err(|_| MediaError::InvalidMedia)?;
            if doctype != *b"webm" {
                return Err(MediaError::UnsupportedMedia);
            }
            found = true;
        }
        reader
            .seek(SeekFrom::Start(next))
            .map_err(|_| MediaError::Storage)?;
    }
    if found {
        Ok(())
    } else {
        Err(MediaError::UnsupportedMedia)
    }
}

fn check_cancel(cancel: &CancellationToken) -> Result<(), MediaError> {
    if cancel.is_cancelled() {
        Err(MediaError::Cancelled)
    } else {
        Ok(())
    }
}

fn create_private(path: &Path) -> Result<File, MediaError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| MediaError::Storage)?;
    private_permissions(path, false)?;
    Ok(file)
}

fn private_permissions(path: &Path, directory: bool) -> Result<(), MediaError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            path,
            fs::Permissions::from_mode(if directory { 0o700 } else { 0o600 }),
        )
        .map_err(|_| MediaError::Storage)?;
    }
    #[cfg(not(unix))]
    let _ = (path, directory);
    Ok(())
}

fn ensure_private_root(root: &Path) -> Result<(), MediaError> {
    // Reject symlinks/reparse points in every existing component before opening
    // executable inputs. The root must be admin-owned, not attacker-writable.
    let mut part = PathBuf::new();
    for component in root.components() {
        part.push(component);
        if let Ok(meta) = fs::symlink_metadata(&part) {
            if meta.file_type().is_symlink() {
                return Err(MediaError::Storage);
            }
        }
    }
    fs::create_dir_all(root).map_err(|_| MediaError::Storage)?;
    private_permissions(root, true)
}

fn spool_bytes(root: &Path) -> Result<u64, MediaError> {
    let mut total = 0_u64;
    for entry in fs::read_dir(root).map_err(|_| MediaError::Storage)? {
        let entry = entry.map_err(|_| MediaError::Storage)?;
        let kind = entry.file_type().map_err(|_| MediaError::Storage)?;
        if kind.is_symlink() {
            return Err(MediaError::Storage);
        }
        let bytes = if kind.is_dir() {
            spool_bytes(&entry.path())?
        } else {
            entry.metadata().map_err(|_| MediaError::Storage)?.len()
        };
        total = total.checked_add(bytes).ok_or(MediaError::Storage)?;
    }
    Ok(total)
}

fn remove_attempt(path: &Path) -> Result<(), MediaError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
            fs::remove_dir_all(path).map_err(|_| MediaError::Cleanup)
        }
        _ => Err(MediaError::Cleanup),
    }
}

struct ProcessLease {
    _files: Arc<MediaFiles>,
    _permit: OwnedSemaphorePermit,
}

struct ChildGuard {
    child: Option<Child>,
    group: Option<u32>,
    lease: Option<ProcessLease>,
    reaped: bool,
}

impl ChildGuard {
    fn new(child: Child, lease: Option<ProcessLease>) -> Self {
        Self {
            group: child.id(),
            child: Some(child),
            lease,
            reaped: false,
        }
    }

    fn child_mut(&mut self) -> &mut Child {
        self.child
            .as_mut()
            .expect("child handle is live until guard drop")
    }

    fn kill(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(group) = self.group {
            // SAFETY: our unreaped child pins this isolated process group ID.
            unsafe {
                libc::kill(-(group as i32), libc::SIGKILL);
            }
        }
        if let Some(child) = &mut self.child {
            let _ = child.start_kill();
        }
    }

    async fn kill_and_reap(&mut self) {
        self.kill();
        if self.child_mut().wait().await.is_ok() {
            self.group = None;
            self.reaped = true;
        }
    }

    async fn wait(&mut self) -> Result<std::process::ExitStatus, MediaError> {
        #[cfg(target_os = "linux")]
        if let Some(pid) = self.group {
            // Observe WITHOUT reaping: PID/group cannot be reused before all
            // descendants are terminated. Only then let Tokio reap the child.
            loop {
                if child_exited_without_reaping(pid)? {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            unsafe {
                libc::kill(-(pid as i32), libc::SIGKILL);
            }
        }
        let status = self
            .child_mut()
            .wait()
            .await
            .map_err(|_| MediaError::Execution)?;
        self.group = None;
        self.reaped = true;
        Ok(status)
    }
}

#[cfg(target_os = "linux")]
fn child_exited_without_reaping(pid: u32) -> Result<bool, MediaError> {
    // siginfo_t contains raw pointers: keep it in synchronous scope so media
    // futures stay Send, rather than retaining it across the async poll sleep.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let result = unsafe {
        libc::waitid(
            libc::P_PID,
            pid,
            &mut info,
            libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
        )
    };
    if result != 0 {
        return if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            Ok(false)
        } else {
            Err(MediaError::Execution)
        };
    }
    Ok(unsafe { info.si_pid() } != 0)
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if !self.reaped {
            self.kill();
            let reaper = PendingReap {
                child: self.child.take(),
                lease: self.lease.take(),
            };
            // This only finishes the same invocation's resource teardown. It
            // neither schedules jobs nor owns durable speech state.
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn(reaper.finish());
            }
            // If the runtime is gone, PendingReap fails closed (see below).
        }
        #[cfg(not(target_os = "linux"))]
        let _ = self.group;
    }
}

struct PendingReap {
    child: Option<Child>,
    lease: Option<ProcessLease>,
}

impl PendingReap {
    async fn finish(mut self) {
        #[cfg(test)]
        if let Some(gate) = self
            .lease
            .as_ref()
            .and_then(|lease| lease._files.executor.0.reap_gate.clone())
        {
            let _ = gate.acquire().await;
        }
        if let Some(child) = &mut self.child {
            if child.wait().await.is_ok() {
                self.child = None;
                self.lease = None; // only now free process and disk capacity
            }
        }
    }
}

impl Drop for PendingReap {
    fn drop(&mut self) {
        if self.child.is_some() {
            // A runtime shutdown must not manufacture free capacity before
            // exit was confirmed. Retain the lease until process shutdown;
            // startup owner reconciliation recovers the directory. No new
            // caller can reuse the root lock/budget in this failed runtime.
            if let Some(lease) = self.lease.take() {
                std::mem::forget(lease);
            }
        }
    }
}

fn constrain_process(command: &mut Command, config: &MediaConfig) -> Result<(), MediaError> {
    #[cfg(target_os = "linux")]
    {
        let memory = config.address_space_bytes;
        let cpu = config.cpu_seconds;
        let parent = std::process::id();
        // SAFETY: only async-signal-safe syscalls are used between fork and exec;
        // no allocations, mutexes or tracing. Limits apply before decoder input.
        unsafe {
            command.pre_exec(move || {
                if libc::setpgid(0, 0) != 0
                    || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0
                    || libc::getppid() as u32 != parent
                {
                    return Err(std::io::Error::from_raw_os_error(libc::EPERM));
                }
                for (resource, value) in [
                    (libc::RLIMIT_AS, memory),
                    (libc::RLIMIT_CPU, cpu),
                    (libc::RLIMIT_CORE, 0),
                    (libc::RLIMIT_NOFILE, 64),
                    (libc::RLIMIT_FSIZE, 0),
                ] {
                    let limit = libc::rlimit {
                        rlim_cur: value,
                        rlim_max: value,
                    };
                    if libc::setrlimit(resource, &limit) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (command, config);
        if !cfg!(test) {
            return Err(MediaError::UnsupportedPlatform);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
