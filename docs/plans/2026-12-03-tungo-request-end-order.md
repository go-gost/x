# 2026-12-03 tungo request list ordering by end time

## Problem

The Wisper TUN split (tungo) request list's ↑↓ looked far below the
entrypoint totals during continuous use. The list is a completed-flow
ledger: `x/handler/tungo` writes its record when a flow ends, and the ring
kept the flow's **start** time, so a long TLS/QUIC flow sat where it began —
often below the 200 rendered rows — even though its row carried the bytes.

Measured on an in-process netstack harness: a completed TLS flow records
`in=1747 out=2111172` for a 2 MB payload, so the accounting is right; the
ordering hid it.

## Decision (2026-12-03, revised)

The recorder's report timestamp **is** the request's end time. The list
therefore orders (and displays) the completed records by the time the
recorder delivered them, newest first. No interim/live records: the
inspector already owns live data, and a live request list was tried first
and rejected.

`Request.Time` stays the flow start (the row's stable identity, so an
expanded row stays open); `Request.Updated` is the record write time and is
the sort/display key.

## Tasks

### Task 1 — x live records (implemented, then reverted)

First attempt: `x/handler/tungo` gained `recorder.period` support and wrote
interim session records while a flow ran.

- `a957eac` implemented it (handler session recorder, sniffer sharing,
  plain-TCP/UDP start points, netstack red/green test).
- Reverted after the user's feedback: the live list is not wanted, and the
  recorder's report time is already the end time, so no x change is needed.
- `014660d` restores `handler/tungo` byte-for-byte to its pre-feature state
  (`git diff a957eac^ -- handler/tungo` is empty) and removes the test.

Implementation record:
- Date/status: 2026-12-03, implemented then reverted.
- Repository + commits: `go-gost/x` @ `a957eac` (add), `014660d` (revert).
- Final x delta for the feature: none.
- Tests while it existed: `go test ./handler/tungo/`, `-race` on the new
  test, `./recorder/`, `./internal/util/sniffing/` — all ok; red check
  failed without the session recorder as expected.
- Review finding kept from the attempt: `mdutil.GetDuration` only accepts
  `int`/`string`, never a `time.Duration` — relevant if a period is ever
  added to metadata again.

### Task 2 — wisper: order completed records by their report time

Files:
- `tunnel/entrypoint/requests.go` / `requests_test.go`: `Request.Updated`
  (JSON `updated`) is set to the record write time in `Record` — the
  request end — and merged as the later value; `Time` remains the start.
  The ring's `list` sorts by `Updated` desc, then `Time` desc, before the
  limit, so the API's newest-first order matches the list.
- `web-src/src/api/types.ts`,
  `web-src/src/pages/entrypoint-requests-page.ts`,
  `web-src/src/utils/entrypoint-request.ts`: sort and display by `updated`
  (fallback `time`), matching the inspector's reading of a record it has
  just received.
- `web-e2e/tests/entrypoint-tungo-requests.spec.ts`: pin end-time-over-start
  ordering and the displayed time.
- `tunnel/entrypoint/tungo.go` / `tungo_test.go`: the interim opt-in
  (`recorder.period`) is removed again; no handler metadata change remains.

Implementation record:
- Date/status: 2026-12-03, done.
- Repository + commits: `go-gost/wisper` @ `c6e0812` (updated + ordering +
  live attempt) and `748a73b` (live removed, ordering kept).
- Files changed (final): `tunnel/entrypoint/requests.go`,
  `tunnel/entrypoint/requests_test.go`, `web-src/src/api/types.ts`,
  `web-src/src/pages/entrypoint-requests-page.ts`,
  `web-src/src/utils/entrypoint-request.ts`,
  `web-e2e/tests/entrypoint-tungo-requests.spec.ts`, plus the built
  `web/assets` from `c6e0812` (unchanged by the revert).
- Tests:
  - `go test ./tunnel/entrypoint/ ./api/ -count=1` — ok (api ~132 s).
  - `go vet ./tunnel/entrypoint/` — ok.
  - `go build -o /tmp/wisper-build .` — ok.
  - `cd web-src && npm run typecheck && npx vite build` — ok.
  - `./scripts/ui-test.sh tests/entrypoint-tungo-requests.spec.ts` —
    17/17 passed (re-run after the revert).
- Review findings/fixes: `TestRequestRingMergeCapacityAndEviction` asserted
  the old "merge keeps ring position" order; it now asserts the merged row
  moves first (its report is the latest) while its start time stays the
  earlier one.
- Deferred/limitation: no live rows by design; in-progress flows appear
  when they end (the inspector is the live view). UDP rows finalize on the
  30 s idle timeout.

### Task 3 — verification

Implementation record:
- Date/status: 2026-12-03, done.
- Repositories + commits: `go-gost/x` @ `014660d` (revert),
  `go-gost/wisper` @ `748a73b`.
- Commands/results:
  - `cd x && go test ./handler/tungo/ -count=1` — ok.
  - `cd wisper && go test ./tunnel/entrypoint/ ./api/ -count=1` — ok.
  - `cd wisper/web-src && npm run typecheck` — ok.
  - `cd wisper && ./scripts/ui-test.sh
    tests/entrypoint-tungo-requests.spec.ts` — 17/17 passed.
- Deferred: none. `wisper/go.mod` stays on `x v0.33.0`; the feature needs no
  x release because the x change was reverted.
