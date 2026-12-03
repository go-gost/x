# 2026-12-03 tungo live request records

## Problem

The Wisper TUN split (tungo) request list is a completed-flow ledger, not a
live view: `x/handler/tungo` writes its `HandlerRecorderObject` only when a
flow ends (TCP connection close, HTTP response end, UDP session idle
timeout). Long-lived TLS connections and QUIC sessions — the bulk of phone
traffic — are invisible for their whole life, so during continuous use the
list's ↑↓ looks far below the entrypoint totals.

Measured on the in-process netstack harness: a completed TLS flow records
`in=1747 out=2111172` for a 2 MB payload, so the accounting itself is right;
the gap is visibility while a flow runs.

## Decision (2026-12-03)

The user chose a **live request list**: rows appear while the flow runs and
their bytes grow in place, and the list is **sorted by the flow's end / last
activity time**. Reuse x's `SessionRecorder` interim mechanism
(`recorder.period` metadata, already used by the http/socks/redirect
handlers) rather than adding a new sampler; carry an `updated` timestamp so
sorting does not have to sacrifice the row's start time (which is also the
stable key the UI uses to keep an expanded row expanded).

Non-goals: no change to the default when `recorder.period` is unset (0 = one
record at the end).

## Tasks

### Task 1 — x: tungo handler emits live session records

Files:
- `x/handler/tungo/metadata.go`: parse `recorder.period` /
  `recorder.reportPeriod` into `md.recorderPeriod`.
- `x/handler/tungo/handler.go`: own a `*xrecorder.SessionRecorder`, create it
  in `Init` from the service-handler recorder, hand it to the transport
  handler, close it in `Close`.
- `x/handler/tungo/stack.go`: per TCP/UDP flow create a session, put it in the
  ctx (`ictx.ContextWithSession`), start it once the destination is known
  (TLS starts through `sniffer_tls.go`'s existing `SessionFromContext` call;
  HTTP through the sniffer's per-request sessions; plain TCP and UDP start
  after `Router.Dial`), and finish it instead of the bare `ro.Record`.
  Pass the recorder to the Sniffer so HTTP/h2 sessions are live too.
- `x/handler/tungo/session_recorder_test.go`: netstack-driven test that a
  slow HTTP response and a piped TLS response each produce an interim record
  with partial bytes while the flow is open, then a final record with the
  full bytes.

Implementation record:
- Date/status: 2026-12-03, done.
- Repository + commit: `go-gost/x` @ `b4f69ce`.
- Files changed: `handler/tungo/metadata.go`, `handler/tungo/handler.go`,
  `handler/tungo/stack.go`, `handler/tungo/session_recorder_test.go` (new),
  `docs/plans/2026-12-03-tungo-live-request-records.md` (new).
- Tests:
  - `go test ./handler/tungo/ -count=1` — ok.
  - `CGO_ENABLED=1 go test -race ./handler/tungo/ -run
    'TestRecorderPeriodReportsAFlowWhileItRuns|TestHandlerCloseRacesHandle'
    -count=1` — ok.
  - Red check: with the `SessionRecorder` creation removed, the new test
    fails with `no interim record while the flow was still open` for both
    HTTP and TLS; restored, it passes in ~2.1 s.
- Review findings/fixes: the first test draft passed a `time.Duration` as the
  metadata value; `mdutil.GetDuration` only understands `int`/`string`, so
  the recorder stayed disabled. Production metadata must use a duration
  string (`"2s"`), which Task 2 pins.
- Deferred: UDP sessions still finalize on the 30 s idle timeout; interim
  records make them visible while they run. The long-flow positioning is
  handled by Task 2's `updated` ordering.

### Task 2 — wisper: live rows ordered by end time

Files:
- `wisper/tunnel/entrypoint/tungo.go`: add `recorder.period: "2s"` to the
  handler metadata (string form, see Task 1) and pin it in
  `tungo_test.go`.
- `wisper/tunnel/entrypoint/requests.go` / `requests_test.go`: add
  `Updated` (JSON `updated`) set on every write and merged as the later
  value; `Time` remains the start.
- `wisper/web-src/src/api/types.ts`,
  `web-src/src/pages/entrypoint-requests-page.ts`: sort and display by
  `updated` (fall back to `time` for fixtures/old rows).
- `wisper/web-e2e/tests/entrypoint-tungo-requests.spec.ts`: pin
  updated-over-time ordering.

Implementation record:
- Date/status: 2026-12-03, done.
- Repository + commit: `go-gost/wisper` @ `c6e0812`.
- Files changed: `tunnel/entrypoint/requests.go`,
  `tunnel/entrypoint/requests_test.go`, `tunnel/entrypoint/tungo.go`,
  `tunnel/entrypoint/tungo_test.go`, `web-src/src/api/types.ts`,
  `web-src/src/pages/entrypoint-requests-page.ts`,
  `web-src/src/utils/entrypoint-request.ts`,
  `web-e2e/tests/entrypoint-tungo-requests.spec.ts`, `web/index.html`, and
  the rebuilt `web/assets/*`.
- Tests:
  - `go test ./tunnel/entrypoint/ ./api/ -count=1` — ok (api ~132 s).
  - `go vet ./tunnel/entrypoint/` — ok.
  - `go build -o /tmp/wisper-build .` — ok.
  - `cd web-src && npm run typecheck` — ok.
  - `cd web-src && npx vite build` — ok.
  - `./scripts/ui-test.sh tests/entrypoint-tungo-requests.spec.ts` — 17/17
    passed, including the new last-activity ordering test.
- Review findings/fixes: `TestRequestRingMergeCapacityAndEviction` asserted
  the old "merge keeps ring position" order; it now asserts the merged row
  moves first because the merge is its latest activity, while its start time
  stays the earlier one. The `updated` field is optional in the UI type so
  fixtures without it keep ordering/displaying by `time`.
- Deferred/limitation: `wisper/go.mod` still pins `x v0.33.0`; the live
  records need the next x release and a dependency bump (the workspace build
  already uses the local x). Row ordering by `updated` uses the server's
  clock; no client-side timestamp is involved.

### Task 3 — verification

- `cd x && go test ./handler/tungo/ ./recorder/`
- `cd wisper && go test ./tunnel/entrypoint/ ./api/`
- `cd wisper/web-src && npm run typecheck && npm run build`
- `cd wisper/web-e2e && npx playwright test tests/entrypoint-tungo-requests.spec.ts`

Implementation record:
- Date/status: 2026-12-03, done.
- Repository + commit: covered by `go-gost/x` @ `b4f69ce` and
  `go-gost/wisper` @ `c6e0812`.
- Commands/results:
  - `cd x && go test ./handler/tungo/ -count=1` — ok.
  - `cd x && CGO_ENABLED=1 go test -race ./handler/tungo/ -run
    'TestRecorderPeriodReportsAFlowWhileItRuns|TestHandlerCloseRacesHandle'
    -count=1` — ok.
  - `cd x && go test ./recorder/ ./internal/util/sniffing/ -count=1` — ok.
  - `cd wisper && go test ./tunnel/entrypoint/ ./api/ -count=1` — ok.
  - `cd wisper/web-src && npm run typecheck` — ok.
  - `cd wisper && ./scripts/ui-test.sh
    tests/entrypoint-tungo-requests.spec.ts` — 17/17 passed.
- Deferred: x release + wisper `go.mod` bump (see Task 2); UDP row
  finalization still waits for the 30 s idle timeout, though interims now
  show it while it runs.
