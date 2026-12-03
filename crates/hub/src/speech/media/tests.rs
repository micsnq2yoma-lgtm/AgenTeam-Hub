use super::*;
use std::sync::OnceLock;

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("hub-media-{}", Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture() -> &'static Path {
    static EXE: OnceLock<PathBuf> = OnceLock::new();
    EXE.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("hub-media-fixture-{}", Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let source = dir.join("child.rs");
        fs::write(&source, include_str!("fake_child.rs")).unwrap();
        let output = dir.join(if cfg!(windows) { "child.exe" } else { "child" });
        let result = std::process::Command::new("rustc")
            .args(["--edition", "2021", "-o"])
            .arg(&output)
            .arg(&source)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        assert!(
            result.is_ok_and(|s| s.success()),
            "media fixture compilation failed"
        );
        let _ = fs::remove_file(source);
        output
    })
    .as_path()
}

pub(super) fn child_command(mode: &str) -> Command {
    let mut command = Command::new(fixture());
    command
        .env_clear()
        .env("HUB_MEDIA_TEST_MODE", mode)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command
}

fn pool(dir: &Temp, mode: &str) -> MediaExecutor {
    let config = MediaConfig {
        root: dir.0.join("spool"),
        ffmpeg: fixture().to_path_buf(),
        ffprobe: fixture().to_path_buf(),
        max_upload_bytes: 1024,
        max_spool_bytes: 1024 * 1024,
        max_decoded_seconds: 1,
        chunk_ms: 20,
        ..MediaConfig::default()
    };
    let mut executor = MediaExecutor::open(config).unwrap();
    Arc::get_mut(&mut executor.0).unwrap().test_child = Some(mode.into());
    executor
}

fn tiny_wav() -> Vec<u8> {
    let mut bytes = wav_header(320).to_vec();
    bytes.resize(364, 0);
    bytes
}

#[test]
fn restore_multiple_live_attempts_with_independent_reservations() {
    let dir = Temp::new();
    let root = dir.0.join("spool");
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    for id in [first, second] {
        let path = root.join(id.to_string());
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("input"), tiny_wav()).unwrap();
    }
    let mut executor = pool(&dir, "pcm");
    let first_job = executor.restore(first, MediaType::Wav, None).unwrap();
    assert!(matches!(
        executor.restore(first, MediaType::Wav, None),
        Err(MediaError::Busy)
    ));
    let second_job = executor.restore(second, MediaType::Wav, None).unwrap();
    let reservation = executor.0.config.reservation().unwrap();
    assert_eq!(*executor.0.reserved.lock().unwrap(), 2 * reservation);
    first_job.cleanup().unwrap();
    assert_eq!(*executor.0.reserved.lock().unwrap(), reservation);
    second_job.cleanup().unwrap();
    assert_eq!(*executor.0.reserved.lock().unwrap(), 0);
}

async fn ingest(executor: &MediaExecutor) -> MediaJob {
    executor
        .ingest(
            Uuid::new_v4(),
            MediaType::Wav,
            tiny_wav().as_slice(),
            &CancellationToken::new(),
        )
        .await
        .unwrap()
}

#[test]
fn duration_and_limits_do_not_cap_total_recording_length() {
    assert_eq!(parse_duration(b"90000.0001\n"), Ok(90_000_001));
    assert_eq!(parse_duration(b"1.5"), Ok(1500));
    for invalid in [
        b"N/A".as_slice(),
        b"nan",
        b"inf",
        b"-4",
        b"0",
        b"1e10",
        b"1\n2",
        b"18446744073709551615",
    ] {
        assert!(
            parse_duration(invalid).is_err(),
            "invalid duration accepted"
        );
    }
    let dir = Temp::new();
    let mut config = MediaConfig {
        root: dir.0.clone(),
        ffmpeg: fixture().into(),
        ffprobe: fixture().into(),
        ..MediaConfig::default()
    };
    assert!(config.validate().is_ok());
    assert_eq!(config.chunk_ms, 12 * 3600 * 1000);
    assert_eq!(config.chunk_bytes().unwrap(), 460_800_044);
    assert_eq!(config.reservation().unwrap(), 1_131_315_288);
    assert_eq!(config.max_spool_bytes / config.reservation().unwrap(), 3);
    let executor = MediaExecutor::open(config.clone()).unwrap();
    assert_eq!(executor.upload_timeout(), Duration::from_secs(3680));
    drop(executor);
    config.chunk_ms = 12 * 3600 * 1000 + 1;
    assert_eq!(config.validate(), Err(MediaError::Configuration));
    config.chunk_ms = u64::MAX;
    assert_eq!(config.validate(), Err(MediaError::Configuration));
}

#[tokio::test]
async fn shared_spool_budget_and_lock_are_enforced_and_released() {
    let dir = Temp::new();
    let executor = pool(&dir, "pcm");
    assert!(matches!(
        MediaExecutor::open(executor.0.config.clone()),
        Err(MediaError::Busy)
    ));
    let mut job = ingest(&executor).await;
    let chunk = job
        .chunk(0, &CancellationToken::new())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(chunk.start_ms, 0);
    assert_eq!(chunk.samples, 160);
    assert_eq!(chunk.open().unwrap().seek(SeekFrom::End(0)).unwrap(), 364);
    job.cleanup().unwrap();
    assert_eq!(*executor.0.reserved.lock().unwrap(), 0);
    assert!(executor.attempts().unwrap().is_empty());
    let mut restricted = MediaExecutor::open(MediaConfig {
        root: dir.0.join("one"),
        ffmpeg: fixture().to_path_buf(),
        ffprobe: fixture().to_path_buf(),
        max_upload_bytes: 1024,
        max_spool_bytes: 3752,
        chunk_ms: 20,
        ..MediaConfig::default()
    })
    .unwrap();
    Arc::get_mut(&mut restricted.0).unwrap().test_child = Some("pcm".into());
    let job = ingest(&restricted).await;
    let result = restricted
        .ingest(
            Uuid::new_v4(),
            MediaType::Wav,
            tiny_wav().as_slice(),
            &CancellationToken::new(),
        )
        .await;
    assert!(matches!(result, Err(MediaError::Busy)));
    drop(job);
    drop(ingest(&restricted).await);
}

#[tokio::test]
async fn oversize_invalid_and_cancelled_uploads_leave_no_original() {
    let dir = Temp::new();
    let executor = pool(&dir, "pcm");
    for (bytes, expected) in [
        (vec![0_u8; 1025], MediaError::InputLimit),
        (vec![0_u8; 50], MediaError::InvalidMedia),
    ] {
        let result = executor
            .ingest(
                Uuid::new_v4(),
                MediaType::Wav,
                bytes.as_slice(),
                &CancellationToken::new(),
            )
            .await;
        assert!(result.err() == Some(expected));
        assert!(executor.attempts().unwrap().is_empty());
        assert_eq!(*executor.0.reserved.lock().unwrap(), 0);
    }
    let token = CancellationToken::new();
    token.cancel();
    let result = executor
        .ingest(
            Uuid::new_v4(),
            MediaType::Wav,
            tiny_wav().as_slice(),
            &token,
        )
        .await;
    assert!(matches!(result, Err(MediaError::Cancelled)));
    assert!(executor.attempts().unwrap().is_empty());
}

#[tokio::test]
async fn output_limit_and_timeout_kill_children_and_remove_partial_chunks() {
    for (mode, expected) in [
        ("flood", MediaError::OutputLimit),
        ("partial_sleep", MediaError::Timeout),
    ] {
        let dir = Temp::new();
        let mut executor = pool(&dir, mode);
        Arc::get_mut(&mut executor.0)
            .unwrap()
            .config
            .chunk_timeout_seconds = 1;
        let mut job = ingest(&executor).await;
        let result = job.chunk(0, &CancellationToken::new()).await;
        assert!(
            result.err() == Some(expected),
            "unexpected bounded process result"
        );
        assert!(job.chunk_path.is_none());
        assert_eq!(executor.0.processes.available_permits(), 1);
        assert_child_gone(&executor).await;
        job.cleanup().unwrap();
    }
}

#[tokio::test]
async fn empty_audio_is_eof_only_after_successful_decoder_exit() {
    for mode in ["empty", "empty_failure"] {
        let dir = Temp::new();
        let executor = pool(&dir, mode);
        let mut job = ingest(&executor).await;
        for offset in [0, 1000] {
            let result = job.chunk(offset, &CancellationToken::new()).await;
            if mode == "empty_failure" {
                assert!(matches!(result, Err(MediaError::Execution)));
            } else if offset == 0 {
                assert!(matches!(result, Err(MediaError::EmptyAudio)));
            } else {
                assert!(matches!(result, Ok(None)));
            }
            assert!(job.chunk_path.is_none());
        }
        job.cleanup().unwrap();
    }
}

#[tokio::test]
async fn cancellation_abort_and_late_output_cannot_survive_job_cleanup() {
    for abort in [false, true] {
        let dir = Temp::new();
        let executor = pool(&dir, "partial_sleep");
        let mut job = ingest(&executor).await;
        job.declared_duration_ms(&CancellationToken::new())
            .await
            .unwrap();
        executor
            .0
            .last_pid
            .store(0, std::sync::atomic::Ordering::SeqCst);
        let token = CancellationToken::new();
        let child_token = token.clone();
        let task = tokio::spawn(async move { job.chunk(0, &child_token).await });
        wait_started(&executor).await;
        if abort {
            task.abort();
            assert!(task.await.is_err());
        } else {
            token.cancel();
            assert!(matches!(task.await.unwrap(), Err(MediaError::Cancelled)));
        }
        for _ in 0..100 {
            if executor.0.processes.available_permits() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_child_gone(&executor).await;
        assert!(executor.attempts().unwrap().is_empty());
        assert_eq!(*executor.0.reserved.lock().unwrap(), 0);
        assert_eq!(executor.0.processes.available_permits(), 1);
    }
}

#[tokio::test]
async fn concurrent_process_limit_does_not_queue_another_child() {
    let dir = Temp::new();
    let executor = pool(&dir, "sleep");
    let mut job = ingest(&executor).await;
    let token = CancellationToken::new();
    let cancel = token.clone();
    let task = tokio::spawn(async move { job.declared_duration_ms(&cancel).await });
    wait_started(&executor).await;
    let mut other = ingest(&executor).await;
    assert_eq!(
        other.declared_duration_ms(&CancellationToken::new()).await,
        Err(MediaError::Busy)
    );
    token.cancel();
    assert_eq!(task.await.unwrap(), Err(MediaError::Cancelled));
    assert_eq!(executor.0.processes.available_permits(), 1);
}

#[tokio::test]
async fn failed_cleanup_retains_budget_and_is_recoverable_by_owner_reconciliation() {
    let dir = Temp::new();
    let mut executor = pool(&dir, "pcm");
    let job = ingest(&executor).await;
    let id = Uuid::parse_str(job.files.path.file_name().unwrap().to_str().unwrap()).unwrap();
    let moved = dir.0.join("temporarily_locked_attempt");
    fs::rename(&job.files.path, &moved).unwrap();
    fs::write(&job.files.path, []).unwrap(); // deterministic remove-dir failure
    assert_eq!(job.cleanup(), Err(MediaError::Cleanup));
    assert!(*executor.0.reserved.lock().unwrap() > 0);
    let restored = executor.0.config.root.join(id.to_string());
    fs::remove_file(&restored).unwrap();
    fs::rename(moved, restored).unwrap();
    executor.discard_orphan(id).unwrap();
    assert!(executor.attempts().unwrap().is_empty());
    assert_eq!(*executor.0.reserved.lock().unwrap(), 0);
}

#[tokio::test]
async fn restart_counts_and_reconciles_orphans_instead_of_forgetting_bytes() {
    let dir = Temp::new();
    let executor = pool(&dir, "probe");
    let config = executor.0.config.clone();
    let id = Uuid::new_v4();
    let orphan = config.root.join(id.to_string());
    fs::create_dir(&orphan).unwrap();
    fs::write(orphan.join("input"), tiny_wav()).unwrap();
    drop(executor);
    let mut restarted = MediaExecutor::open(config).unwrap();
    assert_eq!(restarted.attempts().unwrap(), vec![id]);
    assert_eq!(*restarted.0.reserved.lock().unwrap(), 364);
    restarted.discard_orphan(id).unwrap();
    assert_eq!(*restarted.0.reserved.lock().unwrap(), 0);
}

#[test]
fn input_command_is_seekable_fixed_format_and_does_not_inherit_environment() {
    let dir = Temp::new();
    let executor = pool(&dir, "pcm");
    let job = MediaJob {
        files: Arc::new(MediaFiles {
            executor,
            path: dir.0.join("not-a-user-filename"),
            reservation: 0,
            cleaned: true,
            durable: std::sync::atomic::AtomicBool::new(false),
        }),
        media_type: MediaType::Mp4,
        chunk_path: None,
        chunk_access: None,
        audio_streams: None,
        pcm_bytes: None,
        chunk_ms: 20,
        input_digest: [0; 32],
        checkpoint: None,
        recipe: None,
    };
    for probe in [false, true] {
        let command = job.command(probe);
        let std_command = command.as_std();
        let args: Vec<_> = std_command.get_args().filter_map(|s| s.to_str()).collect();
        for pair in [
            ["-protocol_whitelist", "file"],
            ["-format_whitelist", "mov"],
            ["-enable_drefs", "0"],
            ["-use_absolute_path", "0"],
            ["-threads", "1"],
        ] {
            assert!(
                args.windows(2).any(|window| window == pair),
                "missing decoder boundary"
            );
        }
        assert!(std_command.get_envs().all(|(_, value)| value.is_none()));
    }
}

#[tokio::test]
async fn stderr_spawn_errors_paths_and_arguments_never_reach_logs_or_errors() {
    #[derive(Clone)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let captured = Capture(Arc::new(Mutex::new(Vec::new())));
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let dir = Temp::new();
    let executor = pool(&dir, "stderr");
    let mut job = ingest(&executor).await;
    let error = job
        .declared_duration_ms(&CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(error, MediaError::Execution);
    drop(job);
    let unavailable_dir = Temp::new();
    let mut unavailable = pool(&unavailable_dir, "pcm");
    let inner = Arc::get_mut(&mut unavailable.0).unwrap();
    inner.test_child = None;
    inner.config.ffprobe = dir.0.join("SYNTHETIC_TOKEN_CANARY.exe");
    let mut job = ingest(&unavailable).await;
    let error = job
        .declared_duration_ms(&CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(error, MediaError::Execution);
    let rendered = format!("{error:?} {error}");
    let logs = captured.0.lock().unwrap();
    let logs = String::from_utf8_lossy(&logs);
    for marker in [
        "SYNTHETIC_AUDIO_CANARY",
        "SYNTHETIC_TOKEN_CANARY",
        "SYNTHETIC_PATH_CANARY",
    ] {
        assert!(
            !rendered.contains(marker) && !logs.contains(marker),
            "media privacy boundary failed"
        );
    }
}

async fn wait_started(executor: &MediaExecutor) {
    for _ in 0..200 {
        if executor
            .0
            .last_pid
            .load(std::sync::atomic::Ordering::SeqCst)
            != 0
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("media child did not start");
}

async fn assert_child_gone(executor: &MediaExecutor) {
    #[cfg(target_os = "linux")]
    {
        let pid = executor
            .0
            .last_pid
            .load(std::sync::atomic::Ordering::SeqCst) as i32;
        for _ in 0..100 {
            if unsafe { libc::kill(pid, 0) } != 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("media child survived cleanup");
    }
    #[cfg(not(target_os = "linux"))]
    let _ = executor;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_hard_limits_apply_before_exec_and_enforce_cpu_and_memory() {
    let dir = Temp::new();
    let executor = pool(&dir, "limits");
    assert_eq!(
        ingest(&executor)
            .await
            .declared_duration_ms(&CancellationToken::new())
            .await,
        Ok(Some(1000))
    );
    for mode in ["cpu", "memory"] {
        let dir = Temp::new();
        let mut executor = pool(&dir, mode);
        let cfg = &mut Arc::get_mut(&mut executor.0).unwrap().config;
        cfg.cpu_seconds = 1;
        cfg.address_space_bytes = 128 * MIB;
        cfg.probe_timeout_seconds = 10;
        let mut job = ingest(&executor).await;
        assert_eq!(
            job.declared_duration_ms(&CancellationToken::new()).await,
            Err(MediaError::Execution)
        );
        assert_child_gone(&executor).await;
        assert!(!job.files.path.join("core").exists());
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn symlinked_root_is_rejected() {
    let dir = Temp::new();
    fs::create_dir(dir.0.join("actual")).unwrap();
    std::os::unix::fs::symlink(dir.0.join("actual"), dir.0.join("link")).unwrap();
    let config = MediaConfig {
        root: dir.0.join("link"),
        ..MediaConfig::default()
    };
    assert!(matches!(
        MediaExecutor::new(config),
        Err(MediaError::Storage)
    ));
}

#[test]
fn mime_essence_is_case_insensitive_and_parameters_do_not_widen_codecs() {
    assert_eq!(
        MediaType::from_content_type(" Audio/Ogg ; codecs=vorbis"),
        Ok(MediaType::Ogg)
    );
    assert_eq!(
        MediaType::from_content_type("video/mp4"),
        Err(MediaError::UnsupportedMedia)
    );
}

#[tokio::test]
async fn stale_chunk_reference_cannot_read_the_next_generation_or_survive_cleanup() {
    let dir = Temp::new();
    let executor = pool(&dir, "pcm");
    let mut job = ingest(&executor).await;
    let previous = job
        .chunk(0, &CancellationToken::new())
        .await
        .unwrap()
        .unwrap();
    let next = job
        .chunk(0, &CancellationToken::new())
        .await
        .unwrap()
        .unwrap();
    assert!(previous.open().is_err());
    assert!(next.open().is_ok());
    job.cleanup().unwrap();
    assert!(next.open().is_err());
}

#[tokio::test]
async fn blob_response_streams_wav_and_releases_reader_on_cancel() {
    use crate::speech::blob::chunk_response;
    use axum::body::to_bytes;

    let dir = Temp::new();
    let executor = pool(&dir, "pcm");
    let mut job = ingest(&executor).await;
    let cancel = CancellationToken::new();
    let chunk = job.chunk(0, &cancel).await.unwrap().unwrap();
    let mut expected = Vec::new();
    chunk.open().unwrap().read_to_end(&mut expected).unwrap();
    let response = chunk_response(chunk.open().unwrap(), cancel.clone());
    assert_eq!(response.headers()["content-type"], "audio/wav");
    assert_eq!(response.headers()["cache-control"], "no-store");
    let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
    assert_eq!(bytes.as_ref(), expected.as_slice());

    let response = chunk_response(chunk.open().unwrap(), cancel.clone());
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), async {
        while chunk.open().is_err() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("idle response retained its reader after cancellation");
    assert!(to_bytes(response.into_body(), 1024).await.is_err());
    assert!(chunk.open().is_ok());
    job.cleanup().unwrap();
}

#[tokio::test]
async fn open_chunk_reader_holds_disk_capacity_and_blocks_replacement_until_closed() {
    let dir = Temp::new();
    let mut executor = pool(&dir, "pcm");
    let config = &mut Arc::get_mut(&mut executor.0).unwrap().config;
    let one = config.reservation().unwrap();
    config.max_spool_bytes = one;
    let mut job = ingest(&executor).await;
    let path = job.files.path.clone();
    let chunk = job
        .chunk(0, &CancellationToken::new())
        .await
        .unwrap()
        .unwrap();
    let reader = chunk.open().unwrap();
    assert!(matches!(chunk.open(), Err(MediaError::Busy)));
    drop(reader);
    let mut reader = chunk.open().unwrap();
    assert!(matches!(
        job.chunk(20, &CancellationToken::new()).await,
        Err(MediaError::Busy)
    ));
    assert_eq!(reader.seek(SeekFrom::End(0)).unwrap(), 364);
    assert_eq!(job.cleanup(), Err(MediaError::Cleanup));
    assert!(chunk.open().is_err());
    assert!(path.exists());
    assert_eq!(*executor.0.reserved.lock().unwrap(), one);
    assert!(matches!(
        executor
            .ingest(
                Uuid::new_v4(),
                MediaType::Wav,
                tiny_wav().as_slice(),
                &CancellationToken::new()
            )
            .await,
        Err(MediaError::Busy)
    ));
    // The old descriptor may finish reading only its original block. Capacity
    // remains charged until close, including on Unix where unlink could succeed.
    reader.seek(SeekFrom::Start(0)).unwrap();
    let mut header = [0; 4];
    reader.read_exact(&mut header).unwrap();
    assert!(header == *b"RIFF", "reader generation changed");
    drop(reader);
    assert!(!path.exists());
    assert_eq!(*executor.0.reserved.lock().unwrap(), 0);
    drop(ingest(&executor).await);
}

#[tokio::test]
async fn parent_environment_canary_is_not_available_to_child() {
    // Only synthetic, test-specific values. Production command clears all env.
    std::env::set_var("HUB_MEDIA_PARENT_CANARY", "SYNTHETIC_ENV_CANARY");
    let dir = Temp::new();
    let executor = pool(&dir, "environment");
    let result = ingest(&executor)
        .await
        .declared_duration_ms(&CancellationToken::new())
        .await;
    std::env::remove_var("HUB_MEDIA_PARENT_CANARY");
    assert_eq!(result, Ok(Some(1000)));
}

#[tokio::test]
async fn abort_retains_process_and_disk_capacity_until_the_same_child_is_reaped() {
    let dir = Temp::new();
    let mut executor = pool(&dir, "partial_sleep");
    let gate = Arc::new(Semaphore::new(0));
    let inner = Arc::get_mut(&mut executor.0).unwrap();
    let one = inner.config.reservation().unwrap();
    inner.config.max_spool_bytes = 2 * one;
    inner.reap_gate = Some(gate.clone());
    let mut job = ingest(&executor).await;
    let mut other = ingest(&executor).await;
    job.declared_duration_ms(&CancellationToken::new())
        .await
        .unwrap();
    executor
        .0
        .last_pid
        .store(0, std::sync::atomic::Ordering::SeqCst);
    let path = job.files.path.clone();
    let task = tokio::spawn(async move { job.chunk(0, &CancellationToken::new()).await });
    wait_started(&executor).await;
    task.abort();
    assert!(task.await.is_err());
    // Deterministically hold teardown before wait/reap, not a sleep followed by
    // an eventual-gone assertion. No new invocation or upload fits this window.
    assert_eq!(executor.0.processes.available_permits(), 0);
    assert_eq!(*executor.0.reserved.lock().unwrap(), 2 * one);
    assert!(path.join("input").exists());
    assert_eq!(
        other.declared_duration_ms(&CancellationToken::new()).await,
        Err(MediaError::Busy)
    );
    let result = executor
        .ingest(
            Uuid::new_v4(),
            MediaType::Wav,
            tiny_wav().as_slice(),
            &CancellationToken::new(),
        )
        .await;
    assert!(matches!(result, Err(MediaError::Busy)));
    gate.add_permits(1);
    for _ in 0..100 {
        if executor.0.processes.available_permits() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(executor.0.processes.available_permits(), 1);
    assert_child_gone(&executor).await;
    assert!(!path.exists());
    assert_eq!(*executor.0.reserved.lock().unwrap(), one);
    drop(ingest(&executor).await);
}

fn installed_program(name: &str) -> PathBuf {
    let filename = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|directory| directory.join(&filename))
        .find(|path| path.is_file())
        .unwrap_or_else(|| panic!("install ffmpeg and ffprobe before running media tests"))
}

fn real_pool(dir: &Temp) -> MediaExecutor {
    MediaExecutor::open(MediaConfig {
        root: dir.0.join("real-spool"),
        ffmpeg: installed_program("ffmpeg"),
        ffprobe: installed_program("ffprobe"),
        max_upload_bytes: 2 * MIB,
        max_spool_bytes: 4 * MIB,
        chunk_ms: 1000,
        ..MediaConfig::default()
    })
    .unwrap()
}

fn stereo_synthesis() -> Vec<u8> {
    let bytes = 2 * 16000 * 4;
    let mut wav = wav_header(bytes).to_vec();
    wav[22..24].copy_from_slice(&2_u16.to_le_bytes());
    wav[28..32].copy_from_slice(&64000_u32.to_le_bytes());
    wav[32..34].copy_from_slice(&4_u16.to_le_bytes());
    for frame in 0..32000 {
        let sample =
            ((frame as f64 / 16000.0 * 440.0 * std::f64::consts::TAU).sin() * 4000.0) as i16;
        wav.extend(sample.to_le_bytes());
        wav.extend((sample / 2).to_le_bytes());
    }
    wav
}

fn encode_fixture(input: &Path, output: &Path, codec: &str) {
    let status = std::process::Command::new(installed_program("ffmpeg"))
        .env_clear()
        .args(["-nostdin", "-hide_banner", "-loglevel", "error", "-i"])
        .arg(input)
        .args([
            "-c:a",
            codec,
            "-threads",
            "1",
            "-metadata",
            "title=SYNTHETIC_METADATA_CANARY",
        ])
        .arg(output)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    assert!(
        status.is_ok_and(|s| s.success()),
        "synthetic fixture encoding failed"
    );
}

#[tokio::test]
async fn real_ffmpeg_decodes_all_six_containers_and_seeks_tail_moov_without_reusing_paths() {
    let dir = Temp::new();
    let source = dir.0.join("synthetic.wav");
    fs::write(&source, stereo_synthesis()).unwrap();
    let executor = real_pool(&dir);
    for (extension, codec, media_type) in [
        ("wav", "pcm_s16le", MediaType::Wav),
        ("mp3", "libmp3lame", MediaType::Mp3),
        ("ogg", "libopus", MediaType::Ogg),
        ("m4a", "aac", MediaType::Mp4),
        ("webm", "libopus", MediaType::Webm),
        ("flac", "flac", MediaType::Flac),
    ] {
        let encoded = dir.0.join(format!("encoded.{extension}"));
        encode_fixture(&source, &encoded, codec);
        let bytes = fs::read(&encoded).unwrap();
        if media_type == MediaType::Mp4 {
            let moov = bytes.windows(4).position(|w| w == b"moov").unwrap();
            let mdat = bytes.windows(4).position(|w| w == b"mdat").unwrap();
            assert!(moov > mdat, "MP4 fixture must exercise a tail moov");
        }
        let mut job = executor
            .ingest(
                Uuid::new_v4(),
                media_type,
                bytes.as_slice(),
                &CancellationToken::new(),
            )
            .await
            .unwrap();
        let hint = job
            .declared_duration_ms(&CancellationToken::new())
            .await
            .unwrap();
        assert!(
            hint.is_some_and(|ms| (1900..2200).contains(&ms)),
            "unexpected media duration hint"
        );
        let first = job
            .chunk(0, &CancellationToken::new())
            .await
            .unwrap()
            .unwrap();
        assert!(
            (15990..=16000).contains(&first.samples),
            "synthetic {extension} sample count out of range: {}",
            first.samples
        );
        let mut header = [0; 44];
        first.open().unwrap().read_exact(&mut header).unwrap();
        assert!(
            header[22..24] == 1_u16.to_le_bytes() && header[24..28] == 16000_u32.to_le_bytes(),
            "output must be mono 16 kHz"
        );
        let reference = std::process::Command::new(installed_program("ffmpeg"))
            .args(["-nostdin", "-loglevel", "error", "-i"])
            .arg(&encoded)
            .args([
                "-map",
                "0:a:0",
                "-ac",
                "1",
                "-ar",
                "16000",
                "-c:a",
                "pcm_s16le",
                "-f",
                "s16le",
                "pipe:1",
            ])
            .output()
            .unwrap();
        assert!(reference.status.success());
        let mut concatenated = Vec::new();
        let mut offset = 0;
        while let Some(chunk) = job.chunk(offset, &CancellationToken::new()).await.unwrap() {
            let mut reader = chunk.open().unwrap();
            reader.seek(SeekFrom::Start(HEADER_BYTES)).unwrap();
            let count = reader.read_to_end(&mut concatenated).unwrap();
            assert_eq!(count as u64, chunk.samples * 2);
            offset += 1000;
        }
        assert_eq!(
            concatenated.len(),
            reference.stdout.len(),
            "{extension} sample count"
        );
        assert!(
            concatenated == reference.stdout,
            "{extension} PCM bytes differ"
        );
        let second = job
            .chunk(1000, &CancellationToken::new())
            .await
            .unwrap()
            .unwrap();
        assert!(second.samples > 15000, "seek dropped valid media");
        assert!(first.open().is_err(), "old reference opened a new slice");
        // EOF comes from successful decoding with no samples, never from the
        // container's untrusted duration field.
        assert!(job
            .chunk(10_000, &CancellationToken::new())
            .await
            .unwrap()
            .is_none());
        job.cleanup().unwrap();
        assert!(second.open().is_err());
        assert!(executor.attempts().unwrap().is_empty());
    }
}

#[tokio::test]
async fn real_ogg_codec_must_be_opus_and_playlist_header_cannot_read_another_file() {
    let dir = Temp::new();
    let executor = real_pool(&dir);
    let source = dir.0.join("synthetic.wav");
    fs::write(&source, stereo_synthesis()).unwrap();
    let vorbis = dir.0.join("vorbis.ogg");
    encode_fixture(&source, &vorbis, "libvorbis");
    let bytes = fs::read(vorbis).unwrap();
    let mut job = executor
        .ingest(
            Uuid::new_v4(),
            MediaType::Ogg,
            bytes.as_slice(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        job.declared_duration_ms(&CancellationToken::new()).await,
        Err(MediaError::UnsupportedMedia)
    );
    drop(job);
    let disguised = b"RIFF\0\0\0\0WAVEffconcat version 1.0\nfile 'synthetic.wav'\n";
    let mut job = executor
        .ingest(
            Uuid::new_v4(),
            MediaType::Wav,
            disguised.as_slice(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(
        job.chunk(0, &CancellationToken::new()).await.is_err(),
        "playlist reached decoder"
    );
}

#[test]
fn webm_header_requires_bounded_complete_unique_doctype() {
    let valid = b"\x1a\x45\xdf\xa3\x87\x42\x82\x84webm";
    assert_eq!(
        check_webm_doctype(&mut std::io::Cursor::new(valid), valid.len() as u64),
        Ok(())
    );
    for invalid in [
        b"\x1a\x45\xdf\xa3\xff".as_slice(),
        b"\x1a\x45\xdf\xa3\x01\xff\xff\xff\xff\xff\xff\xff",
        b"\x1a\x45\xdf\xa3\x87\x42\x82\x84web",
        b"\x1a\x45\xdf\xa3\x8e\x42\x82\x84webm\x42\x82\x84webm",
        b"\x1a\x45\xdf\xa3\x20\xff\xff",
    ] {
        assert!(
            check_webm_doctype(&mut std::io::Cursor::new(invalid), invalid.len() as u64).is_err(),
            "invalid EBML header accepted"
        );
    }
}

#[tokio::test]
async fn matroska_with_allowed_codec_is_not_accepted_as_webm() {
    let dir = Temp::new();
    let source = dir.0.join("synthetic.wav");
    let encoded = dir.0.join("synthetic.mkv");
    fs::write(&source, stereo_synthesis()).unwrap();
    encode_fixture(&source, &encoded, "libopus");
    let bytes = fs::read(encoded).unwrap();
    let executor = real_pool(&dir);
    assert!(matches!(
        executor
            .ingest(
                Uuid::new_v4(),
                MediaType::Webm,
                bytes.as_slice(),
                &CancellationToken::new()
            )
            .await,
        Err(MediaError::UnsupportedMedia)
    ));
    assert!(executor.attempts().unwrap().is_empty());
}

fn external_alias_mp4(bytes: &[u8], name: &[u8]) -> Vec<u8> {
    fn atom(kind: &[u8], body: &[u8]) -> Vec<u8> {
        let mut result = ((body.len() + 8) as u32).to_be_bytes().to_vec();
        result.extend(kind);
        result.extend(body);
        result
    }
    fn rewrite(bytes: &[u8], alias: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        let mut position = 0;
        while position < bytes.len() {
            let size =
                u32::from_be_bytes(bytes[position..position + 4].try_into().unwrap()) as usize;
            assert!(
                size >= 8 && position + size <= bytes.len(),
                "invalid synthetic MP4 atom"
            );
            let kind = &bytes[position + 4..position + 8];
            let body = &bytes[position + 8..position + size];
            let replacement = if [b"moov", b"trak", b"mdia", b"minf", b"dinf"]
                .iter()
                .any(|k| *k == kind)
            {
                rewrite(body, alias)
            } else if kind == b"dref" {
                let mut body = vec![0; 4];
                body.extend(1_u32.to_be_bytes());
                body.extend(alias);
                body
            } else {
                body.to_vec()
            };
            output.extend(atom(kind, &replacement));
            position += size;
        }
        output
    }
    let mut body = vec![0; 10 + 28 + 12 + 64 + 16];
    body.extend(1_u16.to_be_bytes());
    body.extend(1_u16.to_be_bytes());
    body.extend([0; 16]);
    body.extend(2_u16.to_be_bytes());
    body.extend((name.len() as u16).to_be_bytes());
    body.extend(name);
    if !name.len().is_multiple_of(2) {
        body.push(0);
    }
    body.extend(u16::MAX.to_be_bytes());
    body.extend(0_u16.to_be_bytes());
    let mut entry = vec![0; 4];
    entry.extend(body);
    rewrite(bytes, &atom(b"alis", &entry))
}

#[tokio::test]
async fn real_mov_external_alias_cannot_read_adjacent_media_or_publish_empty_success() {
    let dir = Temp::new();
    let source = dir.0.join("synthetic.wav");
    let mp4 = dir.0.join("synthetic.m4a");
    fs::write(&source, stereo_synthesis()).unwrap();
    encode_fixture(&source, &mp4, "aac");
    let original = fs::read(mp4).unwrap();
    let alias = external_alias_mp4(&original, b"SYNTHETIC_PATH_CANARY.m4a");
    let executor = real_pool(&dir);
    let mut job = executor
        .ingest(
            Uuid::new_v4(),
            MediaType::Mp4,
            alias.as_slice(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    fs::write(job.files.path.join("SYNTHETIC_PATH_CANARY.m4a"), original).unwrap();
    let result = job.chunk(0, &CancellationToken::new()).await;
    assert!(
        result.is_err(),
        "external reference or empty media was accepted"
    );
    assert!(job.chunk_path.is_none());
    job.cleanup().unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn cancellation_kills_the_process_group_including_descendants() {
    let dir = Temp::new();
    let executor = pool(&dir, "descendant");
    let mut job = ingest(&executor).await;
    let token = CancellationToken::new();
    let cancel = token.clone();
    let task = tokio::spawn(async move { job.declared_duration_ms(&cancel).await });
    wait_started(&executor).await;
    let parent = executor
        .0
        .last_pid
        .load(std::sync::atomic::Ordering::SeqCst);
    let children = format!("/proc/{parent}/task/{parent}/children");
    let mut descendant = None;
    for _ in 0..100 {
        descendant = fs::read_to_string(&children).ok().and_then(|s| {
            s.split_whitespace()
                .next()
                .and_then(|s| s.parse::<u32>().ok())
        });
        if descendant.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(descendant.is_some(), "fake descendant did not start");
    token.cancel();
    assert_eq!(task.await.unwrap(), Err(MediaError::Cancelled));
    assert_child_gone(&executor).await;
    let stat = format!("/proc/{}/stat", descendant.unwrap());
    for _ in 0..100 {
        let status = fs::read_to_string(&stat);
        // Orphan zombies have exited and retain no file descriptors; the
        // container init reaps them. Our direct child must be fully waited.
        if status.as_ref().is_err()
            || status.is_ok_and(|s| s.split_whitespace().nth(2) == Some("Z"))
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("media descendant survived cancellation");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn normal_exit_reaps_parent_and_terminates_leftover_descendants_without_pid_reuse() {
    let mut command = child_command("orphan");
    constrain_process(&mut command, &MediaConfig::default()).unwrap();
    command.kill_on_drop(true);
    let mut guard = ChildGuard::new(command.spawn().unwrap(), None);
    let mut output = String::new();
    guard
        .child_mut()
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut output)
        .await
        .unwrap();
    let pid: u32 = output.parse().unwrap();
    assert!(guard.wait().await.unwrap().success());
    assert!(guard.child_mut().id().is_none());
    let stat = format!("/proc/{pid}/stat");
    for _ in 0..100 {
        let status = fs::read_to_string(&stat);
        if status.as_ref().is_err()
            || status.is_ok_and(|s| s.split_whitespace().nth(2) == Some("Z"))
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("media descendant survived normal parent exit");
}

#[tokio::test]
async fn restart_preserves_the_submitted_wav_boundary_when_deployment_chunks_grow() {
    for legacy in [false, true] {
        let dir = Temp::new();
        let executor = real_pool(&dir);
        let id = Uuid::new_v4();
        let cancel = CancellationToken::new();
        let source = stereo_synthesis();
        let mut job = executor
            .ingest(id, MediaType::Wav, source.as_slice(), &cancel)
            .await
            .unwrap();
        let first = job.chunk(0, &cancel).await.unwrap().unwrap();
        assert_eq!(first.samples, 16_000);
        let mut checkpoint = job.checkpoint().unwrap();
        if legacy {
            checkpoint.chunk_ms = None;
        }
        let mut config = executor.0.config.clone();
        config.max_decoded_seconds = 4;
        config.chunk_ms = 4000;
        job.retain_for_recovery();
        drop(job);
        drop(executor);

        let mut restarted = MediaExecutor::open(config).unwrap();
        let mut resumed = restarted
            .restore(id, MediaType::Wav, Some(checkpoint))
            .unwrap();
        assert_eq!(resumed.restored_checkpoint().unwrap().chunk_ms, Some(1000));
        assert_eq!(
            resumed.chunk(0, &cancel).await.unwrap().unwrap().samples,
            16_000
        );
        assert_eq!(
            resumed.chunk(1000, &cancel).await.unwrap().unwrap().samples,
            16_000
        );
        assert!(resumed.chunk(2000, &cancel).await.unwrap().is_none());
        resumed.cleanup().unwrap();
    }
}

#[tokio::test]
async fn restored_spool_is_rebuilt_if_missing_truncated_or_recipe_changed() {
    for damage in ["missing", "truncated", "recipe", "intact"] {
        let dir = Temp::new();
        let executor = pool(&dir, "pcm");
        let config = executor.0.config.clone();
        let mut job = ingest(&executor).await;
        let cancel = CancellationToken::new();
        job.chunk(0, &cancel).await.unwrap().unwrap();
        let checkpoint = job.checkpoint().unwrap();
        let id = Uuid::new_v4();
        let path = config.root.join(id.to_string());
        fs::create_dir(&path).unwrap();
        fs::copy(job.files.path.join("input"), path.join("input")).unwrap();
        if damage != "missing" {
            fs::copy(job.files.path.join("decoded.wav"), path.join("decoded.wav")).unwrap();
        }
        if damage == "truncated" {
            fs::write(path.join("decoded.wav"), [0; 44]).unwrap();
        }
        if damage == "recipe" {
            let mut input = tiny_wav();
            input[44] = 1;
            fs::write(path.join("input"), input).unwrap();
            fs::write(path.join("decoded.wav"), [1; 364]).unwrap();
        }
        job.cleanup().unwrap();
        drop(executor);
        let mut restarted = MediaExecutor::open(config).unwrap();
        Arc::get_mut(&mut restarted.0).unwrap().test_child = Some(
            if damage == "intact" {
                "empty_failure"
            } else {
                "pcm"
            }
            .into(),
        );
        let mut job = restarted
            .restore(id, MediaType::Wav, Some(checkpoint))
            .unwrap();
        let chunk = job.chunk(0, &cancel).await.unwrap().unwrap();
        assert_eq!(chunk.samples, 160);
        let mut bytes = Vec::new();
        chunk.open().unwrap().read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, tiny_wav());
        job.cleanup().unwrap();
        assert_eq!(*restarted.0.reserved.lock().unwrap(), 0);
    }
}
#[tokio::test]
async fn compressed_expansion_respects_both_limits() {
    let dir = Temp::new();
    let source = dir.0.join("silence.wav");
    let mut silence = wav_header(64000).to_vec();
    silence.resize(64044, 0);
    fs::write(&source, silence).unwrap();
    let encoded = dir.0.join("silence.webm");
    encode_fixture(&source, &encoded, "libopus");
    let compressed = fs::read(encoded).unwrap();
    assert!(compressed.len() < 4096);
    for duration_limited in [true, false] {
        let mut executor = real_pool(&dir);
        let config = &mut Arc::get_mut(&mut executor.0).unwrap().config;
        if duration_limited {
            config.max_decoded_seconds = 1;
        } else {
            config.max_spool_bytes =
                config.max_upload_bytes + config.chunk_bytes().unwrap() + HEADER_BYTES + 8000;
        }
        let cancel = CancellationToken::new();
        let mut job = executor
            .ingest(Uuid::new_v4(), MediaType::Webm, &compressed[..], &cancel)
            .await
            .unwrap();
        assert!(matches!(
            job.chunk(0, &cancel).await,
            Err(MediaError::OutputLimit)
        ));
        assert!(!job.files.path.join("decoded.wav").exists());
        assert_eq!(executor.0.processes.available_permits(), 1);
        assert_child_gone(&executor).await;
        job.cleanup().unwrap();
        assert_eq!(*executor.0.reserved.lock().unwrap(), 0);
    }
}
