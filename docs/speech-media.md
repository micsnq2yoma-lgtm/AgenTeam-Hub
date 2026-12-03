# Speech media execution boundary

The approved L2 design replaces per-chunk seeks. One bounded FFmpeg pass writes a canonical private WAV. Chunk extraction reads exact PCM byte ranges from that file.

`MediaExecutor` owns resource reservations and process handles. The Hub speech
job owner uses it for admission, decoding, chunk delivery and restart recovery.
The existing Hub Store commits checkpoints and quota transitions together.
See the [S2 delivery report](delivery/S2.md) for test evidence and outstanding
deployment checks.

## Inputs and outputs

- `ingest` accepts a bounded byte stream, MIME essence and an owner-selected
  random attempt UUID. It never accepts an upload filename, local path or URL.
  Header checks precede fixed-demuxer probing. Parameters cannot widen codecs;
  Ogg must be Opus and WebM must be audio Opus/Vorbis. Non-audio streams are
  rejected. Multiple audio streams are mixed rather than silently discarded.
  WebM requires one exact `webm` EBML DocType in a finite header of at most
  64 KiB; the shared Matroska decoder does not authorize a Matroska upload.
- A private administrator-selected root contains UUID directories, fixed input
  names and unique output names. A root lock excludes another executor process.
  Symlinks in the root path are rejected. The root must not be writable by other
  users; protocol allowlists are not an OS filesystem sandbox.
- Both tools explicitly select a demuxer and allow only the `file` input
  protocol. MOV disables external references and absolute alias paths. No shell
  is used. Seekable originals preserve valid tail-moov MP4/M4A and long-input
  seeking on Debian Bookworm FFmpeg 5.1; modern `fd:` support is not assumed.
- `declared_duration_ms` is an untrusted planning hint, not a quota or completion
  authority. Chunks report actual decoded samples (mono 16 kHz PCM in WAV).
  Successful empty decoding at a nonzero offset reports EOF; empty first audio
  is an error. The owner must not stop at the declared container duration.
- The defaults accept four decoded hours per recording and submit the entire
  recording as one WAV. The Hub preserves the provider's speaker IDs on this
  path. A deployment that accepts files above the provider's single-file limit
  uses the default `chunk_ms = 43,200,000` (twelve hours). A smaller value is appropriate only for
  a documented tighter provider limit. In the resulting multi-file job the
  Hub prefixes each provider ID with the chunk start in milliseconds. Speaker
  identities and sentences can change at these boundaries.
  Old chunk references fail after replacement/cleanup and never reopen a later
  generation through a reused filename.
- `PreparedChunk::open` returns a leased `Read + Seek` reader, not a raw File.
  Only one reader may be open per chunk; another open returns Busy.
  An open reader blocks chunk replacement and retains the same file/spool lease.
  Explicit cleanup rejects new opens and reports deferred cleanup until existing
  readers close. Unlink is never treated as freeing bytes held by a reader FD.
  The provider/blob owner must drop readers when cancelled and use its existing
  generation CAS before publication; this module does not authorize publication.

## Default resource limits

| Resource | Enforcement |
|---|---|
| Input | 200 MiB streaming counter; excess block not written |
| Shared spool | 4 GiB. A reservation covers a 200 MiB input and two four-hour WAVs (decoded file and leased chunk), 1,131,315,288 bytes total. Three such reservations fit. Reopen accounts for orphans. |
| Decoded duration | max_decoded_seconds = 14,400. Mono PCM consumes 32,000 bytes/sec (115.2 MB/hour), or 460,800,044 bytes including the four-hour WAV header. The smaller of this cap and the bytes available after reserving the input and chunk applies while consuming stdout, before each disk write. Excess fails with OutputLimit. |
| Processes | One shared semaphore; busy response rather than another queue |
| Decoder/encoder/filter threads | One each |
| Address space | Linux hard/soft `RLIMIT_AS` 1 GiB before exec |
| CPU time | Linux hard/soft `RLIMIT_CPU` 120 accumulated CPU seconds per invocation |
| Wall time | 60 seconds per probe, 300 per complete decode |
| Output | 16 KiB IO buffer, 8 KiB probe JSON cap, PCM byte ceiling before writes |
| Other child limits | Core off, 64 descriptors, regular-file writes disabled (`RLIMIT_FSIZE=0`; PCM uses stdout pipe) |

`-max_alloc` additionally limits one native allocation to 32 MiB; it is not the
total memory limit. CPU time is not a CPU percentage. Cgroup CPU/RAM/PID limits
and actual volume capacity remain deployment requirements. These defaults do
not assert the shared 2-core host passed a capacity test. The spool budget is
not an OS filesystem quota or protection against unrelated host writers.

## Provider file and transfer limits

Paraformer-v2's hard file limits are 2 GB and 12 hours. Canonical PCM uses
32,000 bytes/s, so a twelve-hour WAV is 1,382,400,044 bytes. The four-hour
default is 460,800,044 bytes. Alibaba recommends at most two hours with
diarization enabled. Jobs between two and four hours keep a single speaker
namespace and may fail or time out at the provider. See the official
[file limits](https://help.aliyun.com/zh/model-studio/non-realtime-speech-recognition-user-guide)
and [Paraformer HTTP API](https://help.aliyun.com/zh/model-studio/paraformer-recorded-speech-recognition-restful-api).

Decoding runs once for the full input, under the existing fixed 120 CPU-second
and 300 wall-second limits. Larger chunks change file copying and transmission,
not the samples that FFmpeg decodes. After the provider claims a download
within ten minutes, the reader streams until completion, cancellation or the
six-hour job deadline. The claim expiry does not cut off an open response.
At 1 MiB/s, a full default WAV takes about 440 seconds to transfer; at
256 KiB/s it takes about 1,758 seconds. The callback advertises its exact WAV
Content-Length. Production throughput has not been measured.

## Cancellation, cleanup and recovery

The owner supplies a CancellationToken. Cancel, timeout, output/IO failure and
future abort terminate the Linux process group. Normal exit observes the
unreaped parent before killing leftover descendants and reaping it, preventing
PID reuse races. Parent death uses PDEATHSIG. Tokio kill-on-drop/reaping is the
abort fallback; normal cancellation explicitly awaits the child. On abort,
the same invocation's async reaper retains both its owned process permit and
file/budget lease until wait confirms exit. New work cannot reuse the process
slot or unlink/release still-open input bytes in that window. If the runtime
itself disappears before reaping, capacity/root lock is retained fail-closed
until process shutdown; startup reconciliation must clean the orphan. This
rare shutdown case is not advertised as immediate deletion. Cancellation wins
before returning output, but final publication still requires owner CAS.

The owner must call `MediaJob::cleanup` on terminal outcomes; Drop is a fallback
that removes the original and intermediates. Failed deletion emits only the
fixed `cleanup_deferred` warning, retains its reservation and leaves the attempt
discoverable. On startup the owner reconciles `attempts` against Store, then
restores active attempts using `restore` with the Store-owned checkpoint and calls `discard_orphan` for inactive attempts only. Missing or length-mismatched WAVs are rebuilt from the original. The checkpoint binds actual FFmpeg version output, mix/PCM recipe and source SHA256. This requires unique executor
ownership to prevent live-job deletion. Container shutdown is not deletion;
the media spool must never enter backups. No timer or Store recovery is wired
by this component alone.

The checkpoint also preserves the submitted chunk width across a subsequent
configuration change. For a pre-migration checkpoint Hub reads the sample
count from its private outstanding slice and checks the canonical WAV header
before resuming. If the previous boundary cannot be established or exceeds
the new resource budget, the job fails and releases its hold.

Spawn clears the inherited environment, including credentials and FFREPORT.
Stderr goes directly to the null device. Only selected probe fields enter a
bounded buffer. OS errors, command Debug, argv, paths and raw output are never
attached to errors/logs. Error values have fixed messages. Tests contain no real
recording or transcript; failing privacy assertions do not print their canaries.

## Quota and deployment verification

Successful provider completion confirms usage. The first successful result
read retains that charge. If the result expires uncollected, or a backup is
restored without its private job checkpoint, Hub releases uncollected usage
because the client cannot collect that result. Collected charges survive.
Production callback reachability, machine capacity and a real provider call
remain deployment checks.

References: [FFmpeg protocols](https://ffmpeg.org/ffmpeg-protocols.html),
[MOV demuxer](https://ffmpeg.org/ffmpeg-formats.html#mov_002fmp4_002f3gp),
[Linux limits](https://man7.org/linux/man-pages/man2/getrlimit.2.html).
