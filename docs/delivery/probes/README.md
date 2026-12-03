# Independent media review probes

These source-only diagnostics accompany [the independent L4 review](../S2-review.md)
of frozen implementation `5aeebb998cb9ca824c1194f92f90868de8af02bb`.
They are reproductions, not a fix or acceptance of the media phase.

- `additional-tests.rs` contains two tests for the existing media test module.
  In an isolated checkout of the reviewed commit, append the file to
  `crates/hub/src/speech/media/tests.rs` and run
  `cargo test --locked -p hub --lib l4_independent`. The WebM conservation test
  is expected to fail at that commit; Matroska MIME rejection is expected to pass.
  Do not add these to a concurrently used checkout or weaken the failing check.
- `ffmpeg_probe.py` generates six synthetic formats and compares full decoding,
  the existing seek path and diagnostic variants. It needs Python 3 and FFmpeg
  on PATH with AAC, FLAC, libopus and libmp3lame encoders.
- `webm_seek_probe.py` additionally needs ffprobe on PATH and diagnoses numeric
  alignment/first/final counts for 16/48 kHz synthetic WebM chirps.

Copy the Python sources to a scratch directory before running
`python ffmpeg_probe.py` and `python webm_seek_probe.py`. They write JSON beside
themselves and print only numeric/boolean/version or selected numeric timing
metadata; generated audio uses temporary directories. They use complete small
synthetic PCM fixtures in memory and are **not production resource enforcement**.
Never point these scripts at user audio, providers, tokens or real credentials.
Do not commit generated JSON, audio, binaries, exported trees or dependency rlibs.

The review's observed counts came from Windows FFmpeg 9.1. Linux/Bookworm
independent-probe results remain unverified; existing Bookworm product CI is
reported separately in [S2 delivery](../S2.md). Decoder variants are diagnostic
controls, not approved production changes.

Provenance: the independent review and Rust test source are preserved unchanged.
The six-format Python copy replaces its original hardcoded `Windows` label with
the detected platform, removes an unused ffprobe lookup and uses the same cleared
environment/stderr-discard policy for its version query. Both Python copies add
bounded command waits and fixed missing-tool/command-launch errors without
changing media arguments, fixtures or comparison logic. Syntax was checked after
copying; results in the review are from the original probes, not a claim that
these portable copies were rerun on every platform.
