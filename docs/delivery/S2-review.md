# S2 media execution: independent L4 review

## Verdict and scope

**Not accepted at final reviewed candidate `5aeebb998cb9ca824c1194f92f90868de8af02bb`.** Continuous WebM/Opus slicing still loses samples. The independently reproduced FD-count and Matroska MIME issues have been fixed and rechecked. The earlier `1d604b6` Bookworm CI also failed its existing first-chunk sample-count assertion; final-candidate CI was not independently checked in this review. This is a media-component review, not acceptance of the whole S2 service.

Repository: AgenTeam-Hub, branch `feat/speech-transcription`, [draft PR #1](https://github.com/micsnq2yoma-lgtm/AgenTeam-Hub/pull/1). Reviewed snapshots: initial `05bac2c566d2b87558cf2f0af7afec7307762f86`, reader/EOF correction `1d604b6305ce90e522231f6488ae45a1fb59cd7d`, then DocType correction `5aeebb998cb9ca824c1194f92f90868de8af02bb`. The reviewer exported commits to a separate scratch directory, did not modify the product worktree/index/dependencies, did not run cargo against its target directory, and did not merge, deploy, contact a provider, or use real audio/credentials.

## Findings requiring correction

### P2 — WebM slicing silently loses samples and shifts slice boundaries

Location: [`MediaJob::chunk`, lines 459–483](https://github.com/micsnq2yoma-lgtm/AgenTeam-Hub/blob/5aeebb998cb9ca824c1194f92f90868de8af02bb/crates/hub/src/speech/media.rs#L459). Each invocation starts a new decoder with input `-ss` and a timestamp-based `-t`. The component reports actual samples, but those samples do not cover the complete consecutive source interval. The component-level reproduction below fails unchanged at the final reviewed candidate.

Independent component-level reproduction on **Windows FFmpeg 9.1**:

1. Generate a stereo 16 kHz PCM WAV with exactly 52,020 frames; the left channel is zero and the right channel is a generated tone.
2. Encode it with `libopus` into WebM; ingest as `MediaType::Webm` with `chunk_ms=1000`.
3. Call `chunk` at offsets 0, 1000, 2000, 3000, 4000 ms and add returned `samples`.
4. Expected decoded sample count is 52,020; observed chunks are **16,000 + 16,000 + 16,000 + 3,828 = 51,828**. EOF is then reported. The independent Rust assertion fails. A full decode of the same encoded input produces 52,020 samples.

The stronger 12.25125-second mono chirp probe also crosses WebM cluster boundaries:

| Synthetic source | Full decode | Current input seek slices | First slice | Final slice |
|---|---:|---:|---:|---:|
| 16 kHz, WebM stream start 0.013 s | 196,020 | 195,708 | 15,880 | 3,828 |
| 48 kHz, WebM stream start 0.000 s | 196,020 | 195,900 | 15,880 | 4,020 |

At the 1 s and 8 s boundaries in the 16 kHz-source case, an internal 2,048-sample comparison matches the full decode exactly only after moving the expected position **+192 samples**. This is evidence of a position error, beyond a nonidentical codec warm-up waveform. These alignment checks use generated chirps and emit only numeric metrics.

Correction requirement: define chunk boundaries against decoded sample positions and verify no gaps/duplication across first, middle and final chunks, including codec delay and legal nonzero stream timestamps. Do not merely loosen the existing 15,990–16,000 assertion, trust container duration, add a duration cap, or accept fewer samples as successful coverage. A solution must preserve bounded work for later offsets; if it requires changing to a retained streaming decoder, that design choice needs coordination rather than an unreviewed architecture change.

Seek experiments are **diagnostics, not approved fixes**:

- Moving `-ss` after `-i` still loses samples: 51,812 versus 52,020 in the short WebM fixture.
- `-seek_timestamp 1` restores the short stereo fixture's total, but not exact continuity. On the longer mono fixtures it still loses 120 samples; some internal comparisons shift by −16 samples. Applied across all six formats, it also changes MP3 coverage (52,677 versus full decode 52,549).
- Adding bare `-copyts` or `-copyts -start_at_zero` while keeping the current `-t` yields empty later chunks in this test; these options cannot simply be added.
- Adding `asetpts=N/SR/TB` after input seek restores the long fixture's first chunk to 16,000. It does not fix coverage: the 16 kHz source still totals 195,828/196,020, with the same +192-sample internal shift. The 48 kHz source totals 196,020, but internal windows at 1 s and 8 s exactly match only at −16 samples. Resetting output timestamps alone therefore conceals part of the defect and is not a verified fix.
- Decoding from the beginning and using `aresample=16000,atrim=start_sample=N:end_sample=M,asetpts=PTS-STARTPTS` makes the six short fixtures byte-identical to full decoding. This is only a positive control: repeatedly decoding every prefix would make later offsets consume increasing CPU/wall-time budgets and was not proposed as the production fix.

## Resolved findings and regression evidence

### P2, fixed in `5aeebb9` — Matroska DocType accepted under the WebM MIME boundary

Locations: [`MediaType::demuxer` and `header_matches`, lines 166–190](https://github.com/micsnq2yoma-lgtm/AgenTeam-Hub/blob/1d604b6305ce90e522231f6488ae45a1fb59cd7d/crates/hub/src/speech/media.rs#L166), plus audio codec validation in `declared_duration_ms`.

The check recognizes the common EBML magic and selects the `matroska` demuxer. Restricting the stream to Opus/Vorbis does not establish that the EBML DocType is `webm`.

Reproduction: generate a synthetic WAV; encode with `ffmpeg -i synthetic.wav -c:a libopus encoded.mkv`; assert the output contains the Matroska DocType, then ingest it as `MediaType::Webm` and call `chunk(0)`. The exact component returns `Ok(Some(chunk))`. The independent MIME-mismatch assertion fails.

The final candidate adds a bounded 64 KiB EBML-header parser, requiring one exact `webm` DocType and rejecting duplicate, unknown-size and truncated headers. The independent test now observes validation rejection during `ingest`, and passes. The existing `matroska_with_allowed_codec_is_not_accepted_as_webm` and `webm_header_requires_bounded_complete_unique_doctype` regressions were also executed successfully on the final export. Fixed demuxer/protocol/codec restrictions remain. This was a container/MIME enforcement defect; the probe did not demonstrate external file/network access or a native decoder exploit.

### P2, fixed in `1d604b6` and retained in `5aeebb9` — Reader handle count

The initial `05bac2c` allowed **4,096 simultaneous `PreparedChunk::open` handles from one chunk**, while its process permit remained available and its spool reservation remained unchanged. Child `RLIMIT_NOFILE=64` does not bound Hub-side readers. The independent probe used real opened File handles, not mocked call counts.

At `1d604b6`, the same probe opens exactly **one** handle and receives refusal on the second. The product regression also verifies the second open returns `Busy`, an open reader prevents replacement, cleanup closes new opens, and capacity is released only after the descriptor closes. The reader-count finding is resolved for this snapshot. Multiple attempts are bounded separately by their spool reservations; this is not a claim of an OS-wide FD quota.

The empty-audio/exit-status priority issue was reported by the developer before this review and is not claimed as an independent discovery. At `1d604b6`, `empty_audio_is_eof_only_after_successful_decoder_exit` passes: a failed decoder is an execution error even at a nonzero offset; successful empty first audio is invalid; successful empty later audio is EOF.

## Executed checks and their limits

The reviewer compiled unmodified exports of the media module plus three added adversarial tests, using existing dependency rlibs read-only and writing the executable only to scratch. **At `1d604b6`, Windows FFmpeg 9.1: 22 executed tests, 20 passed and 2 failed.** This consists of all 19 existing Windows-applicable media tests passing, the independent reader-limit test passing, and WebM conservation/MIME rejection failing. **At final `5aeebb9`, the three independent probes were rerun: 2 passed, 1 failed (WebM conservation).** The two new product DocType tests were separately run and passed; the entire product suite was not repeated after this narrow parser change. No Linux-only test was represented as locally executed.

| Acceptance area | Actual evidence |
|---|---|
| Upload, process slots, spool budget and cleanup failures | Executed `oversize_invalid_and_cancelled_uploads_leave_no_original`, `concurrent_process_limit_does_not_queue_another_child`, `shared_spool_budget_and_lock_are_enforced_and_released`, `failed_cleanup_retains_budget_and_is_recoverable_by_owner_reconciliation`; passed locally and in Bookworm CI. Source counters check limits before file writes; reservations include one worst-case chunk. |
| Abort/cancel/timeout and direct-child reap | Executed `abort_retains_process_and_disk_capacity_until_the_same_child_is_reaped`, `cancellation_abort_and_late_output_cannot_survive_job_cleanup`, and `output_limit_and_timeout_kill_children_and_remove_partial_chunks`; passed. The controlled reap gate proves process/spool capacity is still held before direct-child wait, and releases afterward. |
| Linux AS/CPU/core/FD/regular-file limits | Independently read the exact CI result of `linux_hard_limits_apply_before_exec_and_enforce_cpu_and_memory`: passed on Bookworm. It checks hard/soft limits and actual CPU/memory exhaustion; not run on the reviewer's Windows host. Source applies limits before exec; `-max_alloc` is not treated as total memory. |
| Descendants | Bookworm's `cancellation_kills_the_process_group_including_descendants` and `normal_exit_reaps_parent_and_terminates_leftover_descendants_without_pid_reuse` passed. They prove eventual exit/zombie of controlled descendants plus direct-child reap. They do **not** prove every descendant's FD has closed before permit release: source sends group SIGKILL and awaits only the direct child. No supported FFmpeg/ffprobe input was demonstrated to escape via a normally spawned descendant. This is a boundary of the evidence, not a demonstrated decoder sandbox escape. |
| Restart orphans and root boundaries | `restart_counts_and_reconciles_orphans_instead_of_forgetting_bytes` passed; actual orphan bytes are charged and only unique-owner reconciliation removes them. Bookworm symlink-root test passed. Full abrupt Hub/container-crash recovery and durable Store reconciliation remain integration work. |
| Chunk generations and readers | Existing stale-reference/reader-lease tests and the independent one-reader probe passed. Unique filenames plus closed access prevent old references opening the next chunk. |
| Six formats, tail moov and right-channel mix | Independent synthetic six-format command probes all decode, and right-only audio remains audible in mono; tail-moov M4A succeeds. WAV/FLAC concatenated slices are byte-identical to full decode. WebM continuity fails as above. The existing six-format product test passes on Windows, but its Bookworm variant fails and must not be called accepted. |
| External references, fake playlists, zero output | Existing real MOV alias, Ogg codec/playlist, and empty-output tests passed locally; matching Bookworm tests passed. The separate input-review positive controls establish the alias fixture can actually dereference when enabled. This is format/protocol restriction, not an OS arbitrary-file/network sandbox. |
| Privacy | Executed `stderr_spawn_errors_paths_and_arguments_never_reach_logs_or_errors`, `input_command_is_seekable_fixed_format_and_does_not_inherit_environment`, and `parent_environment_canary_is_not_available_to_child`; passed. Source clears environment, discards stderr at the OS boundary, restricts probe JSON, and returns fixed errors. The fake-child environment test exercises the test command builder; the production builder is separately inspected/tested structurally. Full future provider/blob/HTTP token/transcript logging is not implemented or covered by these media-only results. |

The reader FD test does not exhaust the host: it caps requests at 4,096 and closes all handles. Synthetic media is generated in temporary directories. Probes never print PCM bytes, raw decoder stderr, arbitrary metadata, inherited environment values, tokens or real recordings.

## Formal CI, checked independently

[Run 47063956020](https://github.com/micsnq2yoma-lgtm/AgenTeam-Hub/actions/runs/47063956020) reports head SHA **`1d604b6305ce90e522231f6488ae45a1fb59cd7d`** and conclusion **failure**.

- [Ubuntu test job](https://github.com/micsnq2yoma-lgtm/AgenTeam-Hub/actions/runs/47063956020/job/144106063615): success, including fmt, standalone fake-child rustfmt, all-target clippy and cargo test. The workflow supplies its PostgreSQL service; this is not speech Store conformance, which does not yet exist.
- [Bookworm media job](https://github.com/micsnq2yoma-lgtm/AgenTeam-Hub/actions/runs/47063956020/job/144106063975): actual **FFmpeg 5.1.9-0+deb12u1**, **22 passed, 1 failed**. Failure: `real_ffmpeg_decodes_all_six_containers_and_seeks_tail_moov_without_reusing_paths`, `decoded frame count out of range`. This run does not identify the container/count in its safe failure message, so it is not evidence that the exact Windows WebM case is the same failure. No thresholds were relaxed by the reviewer.

These CI results exercise Linux in CI. They do not establish a built deployment image, capacity of the shared host, production limits, or provider acceptance.

## Portable reproduction handoff

The reviewer supplies these source-only files beside this report for the implementation owner to add explicitly if desired:

- `additional-tests.rs`: two small Rust adversarial tests intended for the existing media test module. They reuse its synthetic fixture helpers. Run `cargo test --locked -p hub --lib l4_independent` in an isolated checkout after adding them. At `1d604b6` both fail; at `5aeebb9` MIME rejection passes and WebM sample conservation fails.
- `ffmpeg_probe.py`: standard-library Python, `ffmpeg`/`ffprobe` on PATH; generates six formats and compares whole versus sliced PCM internally. Run `python ffmpeg_probe.py`. It writes only numeric/boolean/version JSON and uses temporary generated media.
- `webm_seek_probe.py`: standard-library Python; run `python webm_seek_probe.py` to reproduce first/final chunk counts and numeric alignment diagnostics for 16/48 kHz synthetic WebM sources.

The local Rust build helper depends on the review machine's prebuilt rlibs and is not a portable build recipe; it need not be published. Generated audio, executables, rlibs and exported source trees must not be committed as review fixtures.

## Remaining unverified scope

The added independent Rust probes and seek diagnostics have not yet been run by the reviewer on FFmpeg 5.1.9; their actual dynamic counts above are Windows 9.1. Bookworm's existing failure is separately recorded, not inferred equivalent. Final-candidate CI, full multi-stream mix continuity, adversarial timestamp/codec-delay combinations, container crash/shutdown cleanup, and actual deployment capacity remain unverified. There is no speech HTTP/Store/provider/blob/quota flow or credentialed S2/S5 acceptance in this report. There was no main merge, deployment, production SSH, paid-provider call, client replacement or new owner/process architecture.
