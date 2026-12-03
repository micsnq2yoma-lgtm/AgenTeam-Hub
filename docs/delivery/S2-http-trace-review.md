# Independent L4 review: existing Hub HTTP request tracing

> Integration note: this report preserves the independent pre-commit review.
> Its source probes are published in [http-trace-probes](http-trace-probes/);
> copy both files to scratch before replay. The exact-head CI result is tracked
> in [Hub PR #1](https://github.com/micsnq2yoma-lgtm/AgenTeam-Hub/pull/1), separately
> from the reviewer's original no-CI-yet observation below. Product source and
> probe bytes remain as reviewed; no captured request logs or generated outputs
> are published.

**Result: PASS for this narrow privacy patch. No blocking finding.** This is not
S2 completion, a passing overall Hub CI result, or permission to enable speech,
merge, deploy or alter the paused media/acoustic design.

Reviewed working-tree changes based on commit
`7a9979b032229f67ca61065659970731a35dd490`, branch
`feat/speech-transcription`: `crates/hub/src/http.rs`,
`crates/hub/tests/masked_logging.rs`, `docs/delivery/S2-http-trace.md` and the
scoped status update in `docs/delivery/S2.md`. The reviewer wrote only scratch
files and reused the agreed Cargo target cache while no other Cargo job ran.
Product sources, index and branch were not modified by this review. The replay
program checks all copied source hashes again after each run.

## Independent findings

- The effective direct dependency is `tower-http` 0.7.1. Inspection of its
  `DefaultMakeSpan` confirms that disabling request headers leaves raw URI and
  arbitrary HTTP method in the span. This was independently reproduced below.
- The replacement reads Axum `MatchedPath`, which is a router template, and
  uses fixed `unknown` for unmatched paths. It never falls back to the URI.
  The nine standard method labels are constants; all extension methods become
  `OTHER`. Percent-encoded parameters, unknown paths, query and absolute URI
  authority do not cross that boundary in the actual router probes.
- The trace layer remains outside the existing timeout. Actual 408 responses
  therefore retain safe completion tracing. Layer order, 30-second timeout,
  body limits, HTTP routes and authentication behavior are unchanged.
- Response headers are explicitly disabled. Inspection of `DefaultOnRequest`
  and `DefaultOnResponse` found no request/body reads in the selected callbacks;
  the response callback logs status and latency. Existing default failure
  tracing is retained, with a safe request span and a 5xx classification. This
  does not certify future streaming body errors or arbitrary handler error
  strings; those are outside this patch and must receive their own tests.
- The developer regression requires actual response/completion events, checks
  markers across the entire capture and uses fixed failure diagnostics. The
  independent probe uses different markers and additional URI/method/timeout
  cases. Neither can pass on empty or disabled trace output.

## Independent dynamic evidence

`l4_http_trace.rs` creates the existing real router through the in-memory test
harness. No network listener or real upstream is used. For timeout only, an
isolated fake `MailSender` returns a pending future; the production 30-second
router timeout is not patched, shortened or bypassed. Log captures live only in
memory; test diagnostics never print captured logs, requests or markers.

| Probe group | Requests | Result |
|---|---:|---|
| All nine standard methods plus one extension method | 10 | Pass; GET/HEAD 200, other methods 405; safe method labels required |
| Unknown path, encoded unknown path, absolute URI authority, dynamic skill/version path, encoded dynamic parameter, device path | 6 | Pass; 200/401/404 and registered route or fixed `unknown` required |
| Malformed JSON, unexpected JSON field, oversize body, fake mail provider failure | 4 | Pass; 400/400/413/502; 502 also requires a safe failure event |
| Real 30-second request timeout with pending fake mail provider | 1 | Pass; 408 after at least 29 seconds, bounded by a 40-second safety deadline |
| Old `http.rs` restored only in an isolated copy | First matrix request | Expected failure; old trace leaks a synthetic request marker |

All **21 candidate requests** require a start event and exactly one completion
event with expected safe route, method, status and latency. Authorization,
cookie, API-key, user-agent, referer, query, path and body markers are absent
from the complete capture. The timeout fixture's ordinary valid email is a
synthetic test address, not a user's data.

The first candidate run passed. After formatting the standalone probe, the
exact final source was replayed and passed again:

```text
running 2 tests
test l4_independent_trace_matrix ... ok
test l4_real_router_timeout_trace ... ok
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 30.05s
exit_code=0
```

The isolated baseline run uses `git show` of the fixed base commit for only
`http.rs`, leaving the independent probe unchanged. The wrapper requires the
specific leak assertion and the single failed-test summary; a compilation
failure cannot count as successful red evidence:

```text
test l4_independent_trace_matrix ... FAILED
synthetic request data reached logs
test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.01s
baseline_expected_failure=True
exit_code=101
```

Independently reran `cargo fmt --check` (exit 0) and `git diff --check` (no
whitespace errors). Developer-reported Clippy and full-suite results were read
and checked for appropriate scope; this reviewer did not rerun the whole suite.

## Replay

Keep `replay.py` and `l4_http_trace.rs` in the same scratch directory. Python 3,
Git and the repository-pinned Rust toolchain are needed. Cargo dependencies must
already be cached because replay is `--locked --offline`. Output names must be
new direct children of the script directory; existing outputs are never erased.
The target cache argument may be a fresh scratch cache or an existing cache
with no concurrent Cargo build.

```text
python replay.py <Hub-repository> candidate <Cargo-target-cache>
python replay.py <Hub-repository> baseline <Cargo-target-cache> --baseline
```

The wrapper copies only tracked `Cargo.toml`, `Cargo.lock`,
`rust-toolchain.toml` and `crates/` files. It does not copy `.env`, deployment
configuration, credentials or the Git directory. It runs:

```text
cargo test --locked --offline --target-dir <cache> -p hub --test l4_http_trace -- --test-threads=1
```

Baseline adds the `l4_independent_trace_matrix` test filter. Each output has
`source-hashes.json` and `test-output.txt`; the latter contains fixed test and
build output only, with no captured trace snapshot. Build output can contain
local paths, so the full local outputs are not needed for publication.

## Boundaries and remaining gates

- **D1/D2 scoped check:** independent format/whitespace checks and both new
  adversarial tests pass. No lint suppression, test ignore or disabled check
  was added. Normal auth/provider suites remain the developer's separately
  reported verification.
- **D3:** synthetic in-memory fixtures, offline dependencies, no real account,
  recording, token, provider request, SSH or secret read. Only presence of
  `HUB_TEST_DATABASE_URL` was checked, without printing a value; it is unset.
- **D4: not met for overall S2.** This uncommitted patch has no formal CI yet.
  The pre-existing Bookworm failure is explicitly preserved in S2's report:
  [CI 47064968653](https://github.com/micsnq2yoma-lgtm/AgenTeam-Hub/actions/runs/47064968653),
  media baseline `5aeebb998cb9ca824c1194f92f90868de8af02bb`, WebM first-block
  sample-count failure. This review checked that record and unchanged media
  source scope, but did not rerun Linux/Bookworm or independently fetch that
  historical CI. It cannot be treated as a new passing result.
- PostgreSQL is **unverified locally**. Inspection of
  `tests/store_conformance.rs` confirms early return when the database variable
  is absent; its reported green case is not an executed database check.
- **AC-S2-4 is only partially covered:** existing request trace/auth boundary;
  speech upload/blob/provider routes are not implemented or exercised here.
  No production logging filter or actual historical production leakage was
  inspected. Proxy/Caddy logs, Linux transport/server-parser behavior and
  deployment are unverified. The probes enter Axum through `oneshot`, not a
  real TCP/TLS server. In particular, response-header exclusion is verified by
  source inspection, not by inventing a secret-bearing production endpoint.
- S2's media continuity and resource model, the acoustic inheritance gate,
  real vendor tests and S5 remain unresolved. This narrow patch changes none of
  them. No merges, pushes, deployments or installed-client updates were done by
  this reviewer.

## Reviewed source identity

SHA256 of the reviewed bytes (these files use LF; the normalized LF hash is
identical). The table below is sufficient to verify the published sources; local
output/hash JSON files do not need to be committed.

| File | SHA256 |
|---|---|
| `crates/hub/src/http.rs` | `1dc9a03af5ac77f722d2fb0054f76563ea56b66ba6007e85c2516f0c185adb75` |
| `crates/hub/tests/masked_logging.rs` | `8d8d96844ab0a02a08dc4276ee1650b473ce2e58da00d46f9c0616d624a43472` |
| `Cargo.lock` | `90b8f13ad12e2589c1d7bc624ebc525521598293ba86dd13cc6d38268b817291` |
| `l4_http_trace.rs` | `aa0721d0cd89754133b375473e38af85ac08d00556b75c91ff220efd857fd002` |
| `replay.py` | `22aef3e42139a9bcbc77f4f9c404d1609cc41b53a325147d78202d8598e17018` |
