# Independent review of the continuous-decoding proposal

## Scope and conclusion

Read-only design review of [`docs/speech-media-streaming-plan.md` at `f7c072bb35870bde6bf129d1768db42c8a45806a`](https://github.com/micsnq2yoma-lgtm/AgenTeam-Hub/blob/f7c072bb35870bde6bf129d1768db42c8a45806a/docs/speech-media-streaming-plan.md), snapshot SHA-256 `a75910f50a1ef98ec878f11f9cd7f724d172d3d571813cfaced6ff0cde86948e` (197 lines). Product code remains frozen at `5aeebb998cb9ca824c1194f92f90868de8af02bb`. No source changes, builds, process probes or deployment actions were performed for this design review. This is proposal review, **not implementation acceptance**.

The proposal is suitable for asking the user to choose the resource model. It is **not an equivalent replacement for the current kernel CPU-seconds limit, and is not implementation or deployment approval**. Its retained decoder fixes the reason independent seeking cannot establish consecutive samples; actual correctness still requires the proposed whole-output versus sliced-output tests.

The document correctly acknowledges sampling delays, retained capacity during provider waits, linear prefix-replay cost, unverified deployment controls and incomplete S2 owner/Store integration. Its monitor-start/stop paragraph (lines 94–103) also correctly requires monitoring independently of `next_chunk` polling, closes the signalling gate before PID release, and avoids self-join. No new durable owner, daemon or subreaper is inherently needed by that design. The remaining concrete ambiguities are below.

## Clarifications required before implementation

### 1. A dropped chunk future is not the same as a dropped retained job

References: sequential API, lines 42–46; monitor lifetime, lines 94–103; future-abort promise, lines 141–146.

Moving the child guard into a long-lived `MediaJob` changes the previous cancellation mechanism. Consider an owner using `select!` or a timeout to drop a pending `next_chunk(&mut job)` future **while retaining `job`**. Dropping that future does not automatically drop the child guard stored in the job. The monitor can keep running, but if the child blocks on its full pipe it might consume no further CPU; a CPU limit will not close the abandoned attempt or release its slot. An existing test that moves the entire job into a spawned task and aborts that task does not exercise this case.

Specify an active-call guard or equivalent shared cancellation transition: abandoning an in-progress chunk terminates that invocation, invalidates the generation, stops the monitor safely and kills/reaps before releasing resources. Disarm that guard only at a defined successful block handoff. Intentional idle time after a successfully returned chunk must remain valid provider-wait state, rather than being mistaken for abandonment. Test both job-drop and borrowed-future-drop, plus cancellation during the transition to provider wait. The same ephemeral resource lease can own this cleanup; no new job authority is required.

### 2. CPU baseline advancement needs one atomic accounting transition

Reference: lines 105–110.

“Complete block handed off, reader closed, owner begins next block” gives useful prerequisites but does not yet define an indivisible transition. Two concrete risks remain:

- CPU spent between the monitor's last observation and a baseline reset can disappear if the reset simply stores a newer counter without first checking the previous budget.
- Retrying an API call, re-opening/retrying a provider operation, or presenting the same expected offset could refresh a budget for the same logical block.

Specify one block identity/sample interval and a one-way state transition. Under the same state lock/order used by the monitor, take a current CPU reading, charge and check all CPU since the old baseline, reject an expired/failed generation, verify the prior block was completed and released, then advance the block identity and baseline exactly once. Provider waits and retries retain the old identity and baseline. Unused allowance is discarded, not banked. A fast consumer must not be able to advance budgets without corresponding complete samples. This transition must not reopen a generation already failed by the monitor.

Include tests with a delayed sample exactly at the boundary, two starts/retries for the same block, and provider-wait CPU immediately before the next block starts. Mock counters can verify ordering, but do not turn the sampled mechanism into a hard CPU-seconds limit.

### 3. Provider wait/retry limits must be explicit enablement gates

Reference: lines 61–70.

The document states that the intended owner bounds polling/retries, but those bounds/configuration are not implemented or defined here. With `max_processes=1`, a single provider wait retains the only process slot, the original, one WAV, the native address space and spool capacity. A provider that repeatedly returns a retryable state can otherwise prevent every later attempt from decoding, even while the decoder itself consumes no CPU. Pipe backpressure does not solve that availability problem.

Before enabling this component through S2, define the provider operation deadline, retry/backoff budget, maximum time holding a prepared block/reader, and the terminal action when those bounds expire. Bind them to durable job/attempt state so retries or restarts do not silently reset an unlimited holding period. If the product intentionally permits indefinite waiting, explicitly choose an alternative resource-retention/restart policy and disclose its prefix-replay cost. Do not silently invent such a policy inside the media helper. This is an integration gate, not authorization for another queue or scheduler.

## CPU-model decision: what is and is not protected

The current checked `docker-compose.yml` has no `cpus`, `cpu_quota`, `cpu_period` or equivalent `deploy.resources` CPU configuration for Hub. No effective runtime quota was inspected or verified. The proposal correctly does not claim otherwise.

`RLIMIT_CPU` counts cumulative CPU time consumed by a process; keeping a fixed hard value on one retained decoder eventually constrains the total amount it can decode. It is not a CPU-rate setting. [Linux resource-limit documentation](https://man7.org/linux/man-pages/man2/getrlimit.2.html)

A cgroup `cpu.max` limit restricts group CPU consumption in each scheduling period. It does not bound the total CPU seconds accumulated by a long-running job. If Hub and its decoder share that group, the limit applies to their combined workload and does not reserve CPU for the Hub monitor or guarantee its scheduling latency. [Linux cgroup v2 CPU documentation](https://docs.kernel.org/admin-guide/cgroup-v2.html#cpu-interface-files)

Consequently, a 100 ms sampling target has no finite overshoot guarantee while the runtime is stalled. A verified group quota would still bound the group's rate during that stall, but would not make per-block accounting exact or make the monitor run. The user is deciding whether sampled per-block enforcement plus a separately verified rate cap is acceptable. If strict kernel-enforced CPU seconds per block are required, this proposal explicitly does not meet that requirement and implementation must stay paused. Selecting and measuring actual rate/RAM/PID values and shared-host headroom remains separately authorized deployment work.

## Integration details to preserve

- **EOF and partial results:** The final partial block is correctly withheld until successful process exit. Add the explicit rule that earlier full chunks are provisional: receiving one is not successful completion of the recording. Only a successful terminal decoder outcome plus the intended provider/Store generation checks can publish a successful aggregate result. An error after one or more submitted chunks must not leave a user-visible successful prefix. The component must expose an unambiguous successful-end versus failed/cancelled-end signal; this is not a second result store.
- **Recovery identity:** The stated one-pass prefix replay is linear in the acknowledged prefix and may be expensive; that is accurately disclosed. Resume validation should also bind the decode recipe/version/mixing policy to the durable boundary, not only input identity and sample count. A decoder/configuration change can alter what a sample boundary represents. Define whether such a change invalidates resume and restarts the existing owner-controlled attempt. Bound repeated replay retries at that owner, without pretending one per-block budget bounds total recovery cost.
- **Read boundaries:** To keep the “16 KiB plus one odd byte” claim exact, either limit each read to the remaining block bytes or retain any even-byte overflow within the already charged 16 KiB buffer. Do not preserve only an odd byte while discarding complete samples read beyond the block boundary. Add a boundary test where pipe reads do not align with WAV-block size.
- **Descendants:** Preserve the current evidence limit: group signalling plus waiting for the direct child does not establish synchronous closure of every descendant FD. This design review found no need or authorization to introduce subreaping or another supervisor service to change that claim.

## Outcome

Keep implementation paused for the user's resource-model choice. The design should incorporate the three concrete lifecycle/accounting/holding-limit clarifications above before coding. The resource-model choice does not resolve S2 quota semantics, provider behavior, Store CAS, runtime deployment controls, or the existing failing media implementation by itself. No new code or protection was validated by this review.
