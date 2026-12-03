# Continuous speech decoding proposal — pending resource-model decision

**Superseded by the approved L2 media decision.** The job decodes once to private bounded WAV storage and slices by sample offset. This proposal is retained for historical review.

## Status and reason to stop

This is a design for review, **not implemented or approved for deployment**.
The media implementation is frozen at `5aeebb998cb9ca824c1194f92f90868de8af02bb`.
[Independent review](delivery/S2-review.md) rejects its per-chunk input seek:
WebM/Opus loses samples, and matching aggregate sample counts alone can still
hide shifted boundaries. Neither relaxed assertions nor more seek flags solve
the demonstrated defect. [S2 delivery](delivery/S2.md) records the latest CI.

The user already authorized FFmpeg/ffprobe under the intended S2 job owner.
A retained decoder and stdout pipe remain within that process boundary. The
decision that needs confirmation is the **CPU enforcement tradeoff** below:
replacing a fixed cumulative kernel CPU limit for decoding with sampled
per-block CPU accounting and a separately deployed hard CPU-rate limit. The
current fixed limit cannot remain unchanged for a decoder of unbounded total
audio duration. No daemon, second durable owner, external cgroup delegation,
subreaper or new service-to-service protocol is proposed.

The production Hub has **no verified effective CPU quota**. Previously inspected
Hub/PostgreSQL Compose sections did not specify `cpus`/`mem_limit`; no proposed
test environment has been deployed. Nothing in this document treats a future
container configuration as an existing safeguard. Until the resource decision,
implementation and deployment gates pass, speech remains disabled.

[Independent design review of the first proposal](delivery/S2-streaming-review.md)
is preserved at its reviewed `f7c072b` snapshot. The requirements below now
incorporate its lifecycle, atomic accounting and provider-holding corrections.
**These are documented requirements, not implemented or dynamically verified
protections.** The reviewer did not approve implementation or deployment.

## One decoder, consecutive samples

1. The same attempt ingests a private seekable regular file, validates MIME,
   precise container/codec boundaries and audio streams, then probes it with
   the existing restricted ffprobe invocation. Keep MOV external references
   disabled, exact demuxer/protocol allowlists, cleared environment and dropped
   stderr. A file protocol allowlist is not an OS filesystem sandbox.
2. Start **one** FFmpeg process for the attempt, with the same downmix and 16 kHz
   resampling graph used for a complete decode. Remove per-chunk `-ss` and `-t`.
   Retain its stdout pipe, process permit and file/spool lease in that attempt.
3. The parent reads at most the existing 16 KiB buffer and cuts PCM on exact
   sample boundaries. A 10-minute block contains 9,600,000 mono samples; the
   next block starts at the previous block's cumulative sample count. Preserve
   an odd trailing byte in a bounded carry buffer; odd bytes at EOF are an
   error. Limit each pipe read to the remaining block bytes (and account for
   the carry), so even-byte overflow is never discarded or put into another
   uncharged buffer. Container timestamps/duration never decide the sample offset.
4. Materialize at most one WAV block under a unique filename. Preserve the
   generation check and one active leased reader; the next block cannot replace
   a block whose reader remains open. The internal API becomes sequential
   (`next_chunk`/expected sample offset), rather than arbitrary timestamp seek.
   This changes no HTTP wire contract or quota/accounting definition.

Whole-decode PCM and concatenated blocks must be byte-identical for the same
input, decoder version and mixing options. First, middle and final boundaries
must also match; total length alone is insufficient. This preserves decoder
and resampler state across chunks without repeatedly decoding earlier audio.

## Backpressure and provider waits

While a provider/blob reader consumes the prepared block, stop reading FFmpeg
stdout. The finite OS pipe applies backpressure; FFmpeg may retain its bounded
decoder buffers and consume some CPU before it blocks. Do not claim zero CPU
use. There is no second prepared block, unbounded output queue or background
decode-to-disk stream.

**Keep** the process permit, address-space budget, original, current WAV and
spool reservation throughout the wait. With the current global process limit
of one, another attempt receives Busy rather than displacing this decoder.
Provider latency therefore reduces media throughput. Do not return capacity
while a child or reader still holds the corresponding resource. The existing
intended S2 owner must bound provider polling/retries and cancel the attempt
when that workflow terminates; this component does not add a second scheduler.

Those provider bounds are **not defined or implemented by this media phase**.
Before S2 enables it, explicitly define the provider operation deadline,
retry/backoff budget, maximum prepared-block/reader holding time and terminal
action at each limit. Persist the applicable deadline/budget in the existing
job/attempt so a retry or process restart cannot reset an unlimited holding
period. If indefinite provider waiting is desired, an explicit owner-controlled
resource-release/restart policy must be chosen and its prefix-replay cost
reviewed. Do not silently invent numeric limits, that policy or a scheduler
inside the media helper. The CPU-model decision does not satisfy these gates.

The child remains monitored during provider waits. A backpressured pipe is not assumed
to prevent every CPU loop. Waiting does not reset or exempt its CPU budget.
Cancellation must interrupt both active reading and provider-wait phases.

### Active-call cancellation versus legitimate idle

Keeping the decoder in `MediaJob` means dropping a borrowed
`next_chunk(&mut job)` future does **not** drop its child guard. On the first
poll, arm an active-call guard tied to the same attempt cancellation state and
generation, before the first await. A never-polled future starts no operation.
Disarm only when a complete block has successfully returned to the caller, or
an unambiguous successful terminal EOF has returned. A `select!`/timeout drop
of an armed future synchronously invalidates its generation and requests the
same invocation's kill/reap cleanup, even if the caller retains `MediaJob`.
That cleanup must run without another call/poll, provider response or job drop.
Its shared ephemeral resource lease holds the child/permit/files until reap;
the surviving job refuses subsequent work for the terminated generation.

After successful block handoff, the disarmed state is legitimate provider wait;
it must not be confused with an abandoned in-progress read. CPU monitoring and
explicit cancellation remain active in that state. Dropping the whole job uses
the same idempotent terminal path. Cancellation racing with handoff must be
ordered by the shared generation state so a late block is never published.
No new durable job authority is introduced by this active-call guard.

## Proposed limits and their real strength

| Resource | Proposed treatment |
|---|---|
| Input, shared spool, processes | Keep 200 MiB, 2 GiB reservation accounting, one process; unchanged cleanup/reader leases |
| Native address space | Keep hard/soft `RLIMIT_AS=1 GiB` before exec; not total Hub/container memory |
| Threads, descriptors, core, child file writes | Keep thread caps of one, `RLIMIT_NOFILE=64`, `RLIMIT_CORE=0`, `RLIMIT_FSIZE=0`; parent writes bounded PCM from pipe |
| Output | One WAV, 16 KiB read buffer plus at most one-byte carry, bounded kernel pipe; no complete PCM retained in memory |
| ffprobe CPU/wall | Keep its short-lived hard/soft cumulative CPU limit and 60-second wall deadline |
| Continuous decoder CPU | Proposed 120 CPU seconds per completed output block, measured from Linux process CPU counters at 100 ms target intervals; not a kernel per-block limit |
| Active decoding wall time | Keep 300 seconds per block; provider wait pauses active-reading wall time, not CPU monitoring |
| Container CPU rate/RAM/PIDs | Required future deployment limits and capacity verification; no current effective values established |

CPU accounting would use the same invocation's process identity and Linux
cumulative user+system CPU counters (including decoder threads), not wall time
or a duration field supplied by the media. PID observation must remain coupled
to the unreaped child guard so a monitor never signals a reused PID. Monitor
failure, unparseable counters or a disappearing live-process identity must fail
closed with a fixed error. A per-invocation async monitor is an ephemeral part
of the same resource lease, not a durable Task, daemon or separate owner.

Start that monitor when the decoder starts; it must run independently of whether
`next_chunk` is being polled. It continues while the caller awaits a provider or
holds a reader. A limit breach must close that generation and trigger group kill
and the existing invocation reaper even if the consumer never polls again.
Normal EOF, cancellation and abort all close the monitor's signal gate before
reaping can release the pinned PID; stop/join the monitor as part of that same
terminal cleanup, not after a new child can reuse the permit. Monitor-triggered
failure must not self-join or leave cleanup dependent on provider completion.
The child guard/reaper retains process and file leases throughout this sequence.
Test those orders with a held provider, a stalled consumer and delayed reap.

Each block has an immutable identity: attempt generation, block sequence and
decoded sample interval. Baseline advancement is one one-way transition under
the same state lock/order as the CPU monitor: obtain a **current** CPU reading,
charge/check every CPU tick since the old baseline, reject a terminal/expired
generation, verify the old block has actually completed and been handed off and
its reader closed, then advance the identity and baseline exactly once. Only
then may the owner begin the next block. A stale last-monitor reading cannot
erase CPU consumed just before the boundary; failure cannot reopen a generation.

Provider waits, reader reopens, API retries and repeating the same expected
offset retain the old identity/baseline. Fast calls without corresponding
complete PCM cannot replenish the budget. Unused allowance is discarded, not
banked. Prefix replay uses equivalent actual completed-block transitions while
discarding acknowledged samples. A final partial block receives one block
budget. There is no number-of-blocks or aggregate audio-duration limit.

**Sampling is weaker than the present kernel CPU-seconds cap.** A 100 ms target
interval does not guarantee a 100 ms maximum overshoot: OS scheduling, runtime
stall and CPU counter granularity add delay. The monitor must report/test that
limitation, not advertise a strict CPU-seconds ceiling. Keeping a fixed hard
`RLIMIT_CPU=120` on the retained process would eventually kill valid long audio;
simply raising or ignoring SIGXCPU is not the proposed protection. FFmpeg 5.1
installs its own SIGXCPU handler, so signal behavior is not a substitute for a
verified resource model.

A hard **CPU-rate** cgroup/container quota can bound contention even when the
Hub monitor is delayed, but does not bound total CPU seconds and does not
replace per-block accounting. Its actual value, RAM/PID caps and host headroom
must be reviewed against the shared 2-vCPU host, configured in the isolated
deployment, authorized and measured there before enabling speech. The supplied
container/Compose state has not established those controls. If strict kernel
CPU-seconds limits per block are required, this proposal does not satisfy that
requirement; do not implement it under a claim of equivalent enforcement.

If Hub and decoder share the same quota, it covers their combined CPU use; it
neither reserves CPU for the monitor nor guarantees its scheduling latency.

`-max_alloc` remains only a single-allocation bound. Neither the spool ledger
nor container memory is a filesystem quota. Unrelated host writers, total Hub
FDs and arbitrary executable descendants are not bounded by these statements.

## EOF, failure, cancellation and restart

- EOF is successful only after child success and aligned final PCM. Hold a
  final partial block until the successful exit is confirmed. A decoder error
  after complete earlier blocks fails the attempt; it does not authorize a
  successful terminal result. All earlier full blocks are provisional, not a
  successfully completed recording. Expose distinct successful versus failed/
  cancelled end signals. Only successful decoder end plus provider/Store
  generation checks can publish aggregate success; an error after submission
  must not leave the prefix labelled as a successfully completed recording.
  Earlier provider artifacts are governed by the existing intended owner/
  contract, not settled by the media component.
- Cancellation closes new reader access, invalidates the generation and kills
  the process group. Explicit paths await child reap; future-abort cleanup keeps
  the owned permit and file reservation until the same child is confirmed
  reaped. Open leased readers retain bytes until actually closed. Late read,
  monitor or provider results must fail the owner's generation/CAS check before
  publication. Full Store CAS is still unimplemented S2 work.
- Cleanup failure remains discoverable and charged for owner reconciliation.
  A container stop does not prove deletion. The existing group-kill/direct-child
  wait tests prove eventual descendant termination, not that all descendant FDs
  close before the direct-child permit releases; retain that evidence limit.
- After a crash, reconcile the same durable job/attempt before restart. Reopen
  the validated original and decode **once from the beginning**, discarding the
  previously acknowledged sample prefix with bounded buffers and block budgets.
  Verify the stored input identity, generation, acknowledged sample boundary
  and decode recipe identity (FFmpeg version/build, resampling/mixing policy and
  relevant options) before exposing new output. Recipe mismatch invalidates
  offset resume; any retry/restart must use the existing owner's explicit
  attempt/generation policy. Do not use container duration as the restart point
  or decode every prefix again for every later block. A restart is linear in the
  prefix length and can be expensive; retries must remain under the existing
  job owner, including repeated prefix replays across restarts. Per-block CPU
  accounting does not bound aggregate recovery cost. Durable acknowledgement/
  retry semantics are not added by this plan.

## Required implementation and acceptance checks

1. Compare whole PCM against concatenated sequential blocks byte-for-byte for
   all six allowed formats, 16/48 kHz inputs, stereo right-only and multiple audio
   streams, tail-moov M4A, codec delay, legal nonzero timestamps, first/middle/
   final boundaries and a recording crossing WebM clusters. Include the exact
   52,020- and 196,020-sample independent reproductions. No relaxed assertions.
2. Use a fake continuous process and controllable clock/CPU counters: many
   blocks exceeding 120 cumulative CPU seconds but each under budget; over-budget
   current block; CPU activity while provider waits; no budget banking; missing
   counters; delayed monitoring; PID lifetime; bounded pipe/buffer/file use.
   Exercise a delayed CPU observation at a block boundary, CPU consumed during
   provider wait just before advancement, and repeated starts/retries of one
   identity. A monitor failure racing with advancement must remain terminal.
   Verify real Linux CPU behavior separately, including monitor-delay limits.
3. Verify process/spool capacity stays reserved during backpressure and provider
   wait, single-reader enforcement, cancellation in each phase, future abort,
   timeout, output overflow, immediate retry before reap, cleanup failure and
   orphan recovery. Cover failed empty output, odd PCM EOF, terminal races and
   refusal of late generation output. Separately drop a pending borrowed chunk
   future while keeping the job alive, drop the whole job, and race cancellation
   with successful handoff; only completed handoff enters legal provider idle.
   Verify non-block-aligned pipe reads preserve every complete sample and that
   earlier full chunks cannot publish aggregate success after a later failure.
   Do not equate eventual exit with immediate physical resource reclamation.
4. Verify restart discards the acknowledged prefix in one pass, never republishes
   old blocks, keeps per-block work bounded and does not impose aggregate duration
   limits. Reject mismatched decode recipe identity and cover repeated restart
   budget handling. Integrate with real Store/CAS tests only after those S2
   semantics exist; define and test provider deadline/retry/reader holding
   policies there before enabling the component.
5. Preserve environment clearing, stderr discard and fixed errors on spawn,
   monitoring, decode, cleanup and abort failures. Fake canaries, argv, paths,
   audio, transcript and token values must not enter logs, snapshots or assertion
   diagnostics. Only synthetic fixtures and safe counts/booleans are allowed.
6. Run Ubuntu and Debian Bookworm/FFmpeg 5.1 tests independently; Windows 9.1
   results cannot substitute. Inspect built-image tool versions. After separate
   deployment authorization, verify actual CPU/RAM/PID controls, isolated test
   identity/DB/spool, backup exclusion and shared-host capacity. Before that,
   deployment and provider acceptance remain **unverified**.

Only after the resource tradeoff is approved should implementation resume.
Passing component tests will still not complete S2 HTTP/Store/provider/quotas or
S5 integration, nor authorize merge or deployment.

References: [FFmpeg options](https://ffmpeg.org/ffmpeg.html),
[Linux resource limits](https://man7.org/linux/man-pages/man2/getrlimit.2.html),
[FFmpeg 5.1 signal handling](https://github.com/FFmpeg/FFmpeg/blob/n5.1/fftools/ffmpeg.c).
