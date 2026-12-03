# S2 HTTP request trace redaction

## Scope and status

This is the existing Hub HTTP tracing privacy fix within tasks.md §0.3 and
AC-S2-4, **not completion of S2 or authorization to enable speech**. Base:
`7a9979b032229f67ca61065659970731a35dd490`, branch
`feat/speech-transcription`. No speech route, owner, process, media algorithm,
quota definition, acoustic contract or deployment changes are included.

The directly selected `tower-http` version is **0.7.1**. Its
`DefaultMakeSpan::include_headers(false)` still records `request.uri()` and
`request.method()`. A credential in a query or dynamic path therefore reaches
the request span even when request headers are disabled. Extension HTTP methods
also contain arbitrary client input.

This reproduces a leak **when request tracing is enabled** (the test captures at
TRACE). No production log level/filter was inspected or changed, and this report
does not claim that production actually recorded such data.

## Change and tradeoffs

- `crates/hub/src/http.rs` creates the request span from Axum's registered
  `MatchedPath`, with the fixed `unknown` label for unmatched routes. It never
  falls back to a request URI. Dynamic parameter values and query strings are
  excluded.
- The nine standard HTTP methods retain their fixed labels; every extension
  method becomes `OTHER`. This deliberately sacrifices extension-method detail
  so arbitrary client strings cannot enter this field.
- Existing DEBUG request/response tracing, status and latency, and ERROR server
  failure events remain. Response headers are explicitly excluded. Request
  headers and bodies are not read by the span builder. Layer order, routing,
  authentication, JSON error mapping, 30-second timeout and body limits are
  unchanged.
- `crates/hub/tests/masked_logging.rs` adds real-router JSON-log capture with a
  future-scoped subscriber, not a global subscriber. Each case requires the
  expected response and an actual completion event carrying safe route, method,
  status and latency. The 502 case also requires the failure event. Empty or
  disabled logging cannot pass. Existing auth log assertion diagnostics now use
  fixed text instead of printing captured logs or tokens on failure.

## Red/green evidence

Before modifying `http.rs`, the new test was run twice:

```text
cargo test --locked -p hub --test masked_logging http_trace_uses_safe_route_templates_on_success_and_rejection
test http_trace_uses_safe_route_templates_on_success_and_rejection ... FAILED
HTTP request data reached trace output
test result: FAILED. 0 passed; 1 failed; 0 ignored; 1 filtered out
```

The first run used a health request with a query marker first. The second used
an unmatched path marker **without any query** first. Thus both leaks were
observed dynamically, independently of code inspection. Captures remained in
memory; neither run printed request content or captured logs. No snapshot of
private content was created.

After the fix, the single new regression exercises eleven real-router requests:
normal 200, unmatched 404 with and without query, known-route 405, dynamic
skill-name/version and device-ID paths returning 401, malformed JSON and unknown
JSON fields returning 400, over-limit JSON returning 413, fake mail-provider
failure returning 502, and an extension method returning 405. Request bodies,
authorization/custom headers, queries and dynamic paths carry synthetic markers;
none may appear anywhere in captured output. No actual speech blob route exists
yet; the dynamic skill/device routes test the same template boundary without
inventing a new endpoint.

```text
cargo test --locked -p hub --test masked_logging --test auth_flows --test skills_flows
auth_flows:     32 passed; 0 failed; 0 ignored
masked_logging:  2 passed; 0 failed; 0 ignored
skills_flows:    8 passed; 0 failed; 0 ignored
```

An initial expansion of the test to a generated over-limit body needed an owned
`Body` rather than a borrowed non-static string; that compile error was corrected
before the passing run. No tests were disabled or weakened.

```text
cargo fmt --check
[exit 0]
cargo clippy --locked --all-targets -- -D warnings
Finished `dev` profile [unoptimized + debuginfo] target(s)
[exit 0]
cargo test --locked
lib:                39 passed; 0 failed; 0 ignored
admin_cli:           5 passed; 0 failed; 0 ignored
aliyun_loopback:     2 passed; 0 failed; 0 ignored
auth_flows:         32 passed; 0 failed; 0 ignored
masked_logging:     2 passed; 0 failed; 0 ignored
skills_flows:       8 passed; 0 failed; 0 ignored
store_conformance:  2 reported passed; PG case returned early without a connection
[exit 0]
```

These are Windows-local results. The full run reports 90 passing tests, but one
is the PostgreSQL early return described below; it is not 90 executed backend
checks. The final auth-test diagnostic hardening was rechecked with its affected
test and format/lint commands.

## Verification and limits

| Definition / acceptance | Result |
|---|---|
| D1 | `cargo fmt --check` and `cargo clippy --locked --all-targets -- -D warnings` passed |
| D2 | 42 affected integration tests passed; full-library run passed locally with the PG limitation below |
| D3 | In-memory store, fake mail/SMS, manual clock and synthetic markers; full suite also uses local loopback and synthetic media. No external network, real credentials or recordings |
| D4 | Implementation `c09640816ed424d259b79c0edfbe4a4bbf8e2882`: [CI 47094821413](https://github.com/micsnq2yoma-lgtm/AgenTeam-Hub/actions/runs/47094821413) completed/failure. Ubuntu test job passed; Bookworm media job failed at the unchanged known WebM assertion. Overall D4 remains unmet; later report-only CI is tracked separately in [Hub PR #1](https://github.com/micsnq2yoma-lgtm/AgenTeam-Hub/pull/1) |
| D5 | Code comments and this report describe the same logging boundary; [S2 report](S2.md) links this scoped status |
| AC-S2-4 | Existing HTTP trace cases and auth masking pass locally; full speech/blob/provider logging remains unimplemented and unverified |
| Other S2 acceptance items | Unchanged; this fix does not satisfy them |

`HUB_TEST_DATABASE_URL` is not set locally. The existing PostgreSQL conformance
test returns early in that condition; a local green test count is **not** real
PostgreSQL validation. Formal CI separately ran on Ubuntu with its PostgreSQL
service and configured test database: fmt, all-target Clippy, full cargo tests
and `postgres_store_conforms` passed. The full run passed lib 43, admin 5,
aliyun 2, auth 32, logging 2, skills 8 and store 2 tests. Both
`http_trace_uses_safe_route_templates_on_success_and_rejection` and
`identifiers_codes_and_tokens_never_reach_logs` passed there.

The same run's Bookworm media job remained **24 passed, 1 failed**, with
`synthetic webm sample count out of range: 15880` in the unchanged six-container
test. This matches the previously recorded media defect, not a new trace-test
failure or a transient network error. It was not retried or suppressed.
Reverse-proxy/Caddy logs, deployed configuration and real vendor calls remain
unverified. The independent standalone trace probes below were run only on
Windows; the CI evidence above concerns the repository's committed tests.

The [independent L4 review](S2-http-trace-review.md) passed this narrow patch:
21 real-router requests, including a real 30-second timeout, and a failing
old-code control. Its [Rust probe](http-trace-probes/l4_http_trace.rs) and
[offline replay wrapper](http-trace-probes/replay.py) are published as source
only. The reviewer did not repeat the entire developer suite or validate the
production transport, proxy or speech routes. These results do not resolve D4
or the other acceptance items for overall S2.

The fix prevents request data entering the HTTP request span. It is not a claim
that every future handler, internal error string, upstream client or proxy is
automatically safe. Speech-specific provider/blob paths must receive their own
tests before activation. No server connection, secret read, deployment, main
merge or installed-client update occurred.
