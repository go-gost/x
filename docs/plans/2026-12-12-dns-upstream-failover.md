# DNS upstream failover Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Make the DNS handler try every eligible upstream once per query (sync and async-refresh paths), mark failed nodes so the hop selector skips them, stop renewing a cache entry before its refresh succeeds, and answer SERVFAIL instead of dropping the connection when all upstreams fail.

**Architecture:** Keep the change inside `x/handler/dns` plus one cache helper in `x/internal/util/resolver`. The handler gains an ordered candidate list per query (hop `Nodes()` filtered to exchangers that exist, rotated to start at the hop-selected node); `exchangeAll` walks that list, marks failures on the node marker, and resets on success. Synchronous failure returns a SERVFAIL reply built from the query. Async refresh runs `exchangeAll` in the background and only calls the new cache `Touch` (reset timestamp) on success; on failure it leaves the entry expired so the next query retries synchronously with the full candidate list. No core changes: `chain.Node.Marker()` and `hop.NodeList.Nodes()` already exist.

**Tech Stack:** Go, `github.com/miekg/dns`, existing `selector.Marker` / `hop.Hop` interfaces, testify-free table tests in the same style as `handler_test.go`.

**Spec:** gateway investigation, 2026-12-12. Real-world trigger: one configured upstream (a public resolver) was missing from the bypass allowlist, so chain routing sent its queries direct and they timed out; round-robin kept selecting it; expired cache entries were renewed before refresh and served stale answers while the background refresh failed silently.

## Global Constraints

- No changes to `core/` (interfaces only). Reuse `chain.Node.Marker()` (`Mark`/`Reset`) and `hop.NodeList.Nodes()`.
- Keep `async: false` behavior strict: a cache miss tries all candidates once, in order, then SERVFAIL.
- Keep `async: true` non-blocking: the client always gets the stale entry immediately; background refresh must never block the reply path.
- `metadata.timeout` still bounds each single upstream exchange. Trying N upstreams may take up to N×timeout synchronously; that is intended and unchanged from today's worst case with one dead upstream.
- `hop.Select()` remains the entry point for the first candidate so existing bypass/matcher/priority semantics of the hop are preserved; retries only walk the remaining eligible nodes.
- Do not change wire behavior for bypass/hosts/cache-hit paths.
- Commit after every task; record per-task implementation records in this plan file (see AGENTS.md rule).

## Review Focus

- Single upstream configured: retry loop must be exactly one attempt; failure still returns SERVFAIL (not a hang).
- All upstreams fail synchronously: client receives a well-formed SERVFAIL reply (matching ID/question), handler returns nil error for that reply path; `Handle` must not record the SERVFAIL as a handler error.
- Async refresh fails on every candidate: stale entry must NOT be renewed; the next query must take the synchronous path (and then succeed if any upstream recovered) instead of serving stale again.
- Async refresh succeeds on a later candidate: fresh value is stored, node that failed is marked, succeeding node is reset.
- Hop returns a node with no exchanger (unknown name): that candidate is skipped, not fatal.

---

### Task 1: Ordered candidate list + failover exchange with node marking

**Files:**
- Modify: `x/handler/dns/handler.go` (add `candidates`, `exchangeAll`; rewire `request` sync path and async goroutine; keep `selectExchanger` for compatibility or replace its uses)
- Test: `x/handler/dns/handler_test.go` (new tests; existing tests must keep passing)

**Interfaces:**
- Consumes: `h.hop.(hop.NodeList).Nodes()` → `[]*chain.Node`; `h.exchangers[name]`; `node.Marker().Mark()` / `.Reset()` (`core/selector.Marker`); `h.exchange(ctx, ex, mq)` (unchanged).
- Produces:
  - `func (h *dnsHandler) candidates(ctx context.Context, addr string) []*chain.Node` — eligible nodes in try-order: hop-selected node first, then the remaining `Nodes()` in list order, skipping nodes without an exchanger and skipping duplicates of the selected node. If the hop is nil or selects nil, fall back to all `Nodes()` with exchangers; if `Nodes()` is unavailable (hop is not a `NodeList`), fall back to the single selected node (or empty).
  - `func (h *dnsHandler) exchangeAll(ctx context.Context, nodes []*chain.Node, mq *dns.Msg, log logger.Logger) (*dns.Msg, error)` — tries each node's exchanger in order; on success resets that node's marker and returns the reply; on failure marks that node's marker and continues; returns the last error when all fail. Stores successful replies in cache via existing `exchange` (which already calls `cache.Store`).

- [x] **Step 1: Write the failing tests**

In `handler_test.go` add a helper that builds a two-node hop where `selectFn` always returns node `bad` (exchanger always errors), `Nodes()` returns `[bad, good]`, and `good` answers. Tests:

```go
func TestRequest_SyncFailoverToNextUpstream(t *testing.T) {
    // bad always fails, good answers A 10.0.0.1; selectFn returns bad.
    // Expect reply answer 10.0.0.1, bad marker Count() >= 1, good marker Count() == 0.
}

func TestRequest_AllUpstreamsFailReturnsSERVFAIL(t *testing.T) {
    // single node, exchanger always errors.
    // Expect: reply is a DNS message with Rcode == dns.RcodeServerFailure,
    // question preserved, and request() returns (reply, nil).
    // NOTE: this SERVFAIL behavior lands in Task 3; this test is written
    // in Task 1 but expected to keep failing until Task 3? No — write it
    // in Task 3. Here assert the pre-fix behavior is gone by checking
    // exchangeAll directly instead:
}

func TestExchangeAll_TriesInOrderAndMarksFailures(t *testing.T) {
    // nodes [bad, good]: first Exchange errors, second succeeds.
    // Expect success reply, bad.Count() >= 1, good.Count() == 0.
}

func TestExchangeAll_AllFailMarksEveryNode(t *testing.T) {
    // nodes [a, b] both error. Expect error returned, both Count() >= 1.
}

func TestCandidates_SelectedFirstThenRest(t *testing.T) {
    // Nodes [a, b, c], selectFn returns b. Expect order [b, a, c]
    // (selected first, then list order without the duplicate).
}
```

- [x] **Step 2: Run tests to verify they fail**

Run: `cd x && go test ./handler/dns/ -run 'TestExchangeAll|TestCandidates|TestRequest_SyncFailover' -count=1 -v`
Expected: FAIL — `exchangeAll`/`candidates` undefined (compile error is the expected red for new functions).

- [x] **Step 3: Implement**

In `handler.go`:

1. Add `candidates(ctx, addr)`:
   - if `h.hop == nil` → nil.
   - `selected := h.hop.Select(ctx, hop.AddrSelectOption(addr))` (guard nil).
   - build `all` from `hop.NodeList.Nodes()` if available, else `[selected]` if non-nil.
   - result: selected first (if it has an exchanger), then each remaining node in `all` order whose exchanger exists and which is not the selected node (identity by pointer).
   - nodes without an exchanger are skipped entirely.
2. Add `exchangeAll(ctx, nodes, mq, log)`:
   - for each node: `mr, err := h.exchange(ctx, h.exchangers[node.Name], mq)`; on `err == nil` → `node.Marker().Reset()` (nil-guard), return `mr, nil`; else `node.Marker().Mark()`, remember err, continue.
   - return `nil, lastErr` (or a wrapped error naming the last upstream).
3. Rewire `request()`:
   - Replace `ex := h.selectExchanger(...)` + nil check with `nodes := h.candidates(ctx, name)`; if `len(nodes) == 0` keep the existing `exchange not found` error.
   - Async branch: goroutine calls `h.exchangeAll(context.WithoutCancel(ctx), nodes, &mq, log)` (no `RefreshTTL` here — Task 2 owns renewal timing; for this task simply remove the premature `RefreshTTL` call so staleness is honest even before Task 2).
   - Sync branch: `mr, err = h.exchangeAll(ctxWithBuffer, nodes, &mq, log)`; keep `ro.Route = buf.String()`; on error return err for now (Task 3 converts to SERVFAIL). Set `ro.Host` to the first candidate's addr (preserve recorder semantics) — or to the succeeding node's addr when known; simplest: set to `nodes[0]` addr and leave Route buffer as the diagnostic channel. Document choice in code comment via existing log lines, no new fields.

- [x] **Step 4: Run tests to verify they pass**

Run: `cd x && go test ./handler/dns/ -count=1`
Expected: PASS (all pre-existing tests plus new ones; `TestRequest_AsyncRefresh`/`TestRequest_AsyncExchangeError` still pass because async still returns stale immediately).

- [x] **Step 5: Commit**

```bash
cd x && go vet ./handler/dns/ && git add handler/dns/handler.go handler/dns/handler_test.go
git commit -m "fix(dns): fail over across upstreams and mark failed nodes"
```

**Implementation record:**
- Date/status: 2026-12-12, done.
- Repo + commit: `x/` @ `8586eb2` (branch `fix/fallback-route-host`).
- Files changed: `handler/dns/handler.go`, `handler/dns/handler_test.go` (+271/-27).
- Tests/commands: red first (`candidates`/`exchangeAll` undefined), then `go test ./handler/dns/ -count=1` PASS (0.42s), `go vet ./handler/dns/` clean.
- Review findings/fixes: removed the premature `RefreshTTL` call from the async branch as part of this task (renewal timing proper lands in Task 2); `ro.Host` now records the first candidate's exchanger addr; sync failure still returns error until Task 3.
- Deferred: SERVFAIL (Task 3), cache `Touch` rename (Task 2).

---

### Task 2: Cache renewal only after successful async refresh

**Files:**
- Modify: `x/internal/util/resolver/cache.go` (add `Touch`)
- Modify: `x/handler/dns/handler.go` (async branch: refresh-then-touch on success only)
- Test: `x/internal/util/resolver/cache_test.go` (check existing file first; if absent, create), `x/handler/dns/handler_test.go`

**Interfaces:**
- Consumes: `Cache.Store` (unchanged), `exchangeAll` from Task 1.
- Produces: `func (c *Cache) Touch(key CacheKey)` — resets `item.ts = time.Now()` **only if the entry still exists**; semantics identical to today's `RefreshTTL` body, but callers must invoke it only after a successful refresh. Keep `RefreshTTL` (other callers may exist — grep first; if the DNS handler is the only caller, remove `RefreshTTL` in this task and replace with `Touch`; if other callers exist, keep both and document).

- [x] **Step 1: Write the failing tests**

```go
// cache_test.go
func TestCache_TouchExtendsEntry(t *testing.T) {
    // Store with 60s ttl, Touch, Load → ttl > 0 (fresh).
}

// handler_test.go
func TestRequest_AsyncRefreshFailureDoesNotRenew(t *testing.T) {
    // expired entry + async + exchanger that always errors.
    // After the async goroutine finishes, the next request must NOT take
    // the fresh-cache path: either it sync-exchanges (upstream now fixed
    // to succeed → new answer) or returns the stale answer via the async
    // branch again WITHOUT having been renewed in between.
    // Concrete assertion: flip the mock exchanger to succeed with a NEW
    // answer after the failed refresh; the next request returns the new
    // answer (proving the entry stayed expired and a real exchange ran),
    // while a renewed entry would have returned the old answer from cache.
}

func TestRequest_AsyncRefreshSuccessRenews(t *testing.T) {
    // expired entry + async + exchanger succeeds with new answer.
    // After goroutine completes, next request returns new answer from
    // cache (fresh path) without another exchange call.
}
```

- [x] **Step 2: Run tests to verify they fail**

Run: `cd x && go test ./handler/dns/ ./internal/util/resolver/ -run 'AsyncRefresh|Touch' -count=1 -v`
Expected: FAIL — `Touch` undefined; and `TestRequest_AsyncRefreshFailureDoesNotRenew` fails because today's premature `RefreshTTL` renews the entry (next request hits fresh cache with the old answer).

- [x] **Step 3: Implement**

1. `cache.go`: add `Touch` (same body as `RefreshTTL`). Grep `RefreshTTL` callers; if only `handler/dns` uses it, delete `RefreshTTL` and update that sole caller; otherwise keep `RefreshTTL` and note both in a comment.
2. `handler.go` async branch: remove the pre-refresh `RefreshTTL`/`Touch` call. Goroutine becomes:

```go
go func() {
    if _, err := h.exchangeAll(context.WithoutCancel(ctx), nodes, &mq, log); err != nil {
        log.Debugf("async exchange for %s: %v", mq.Question[0].Name, err)
        return // entry stays expired; next query retries synchronously
    }
    h.cache.Touch(resolver_util.NewCacheKey(&mq.Question[0]))
}()
```

Note `exchangeAll`→`exchange` already `Store`s the fresh reply, which resets the timestamp itself; `Touch` after success is then belt-and-braces for the single-question case and harmless. Keep it for parity with the old renewal point; if Store already renewed, Touch is a no-op in effect. (If implementing shows Store makes Touch redundant, keep Touch anyway — it documents intent and covers a future Store-skip path.)

- [x] **Step 4: Run tests to verify they pass**

Run: `cd x && go test ./handler/dns/ ./internal/util/resolver/ -count=1`
Expected: PASS.

- [x] **Step 5: Commit**

```bash
cd x && go vet ./handler/dns/ ./internal/util/resolver/ && git add handler/dns internal/util/resolver
git commit -m "fix(dns): renew cache entry only after successful async refresh"
```

**Implementation record:**
- Date/status: 2026-12-12, done.
- Repo + commit: `x/` @ `22ea419`.
- Files changed: `internal/util/resolver/cache.go` (`RefreshTTL` → `Touch`), `internal/util/resolver/cache_test.go`, `handler/dns/handler.go` (Touch only on async success), `handler/dns/handler_test.go` (+153/-2).
- Tests/commands: red first (`Touch` undefined; second-answer old-IP assertion), then `go test ./handler/dns/ ./internal/util/resolver/ -count=1` PASS, `go vet` clean. Note: the async-failure test initially asserted synchronously on the second reply, which contradicts async semantics (stale returned immediately); corrected to poll the exchanger call count + third-request fresh value.
- Review findings/fixes: `RefreshTTL` had exactly one caller (this handler), so it was renamed rather than duplicated. `exchangeAll` already `Store`s on success, so `Touch` after success is belt-and-braces.
- Deferred: SERVFAIL (Task 3).

---

### Task 3: SERVFAIL reply on synchronous total failure

**Files:**
- Modify: `x/handler/dns/handler.go` (`request` sync path)
- Test: `x/handler/dns/handler_test.go`

**Interfaces:**
- Consumes: `exchangeAll` from Task 1.
- Produces: when the sync path exhausts all candidates, `request` returns a packed SERVFAIL `dns.Msg` (`SetReply` + `Rcode = dns.RcodeServerFailure`, same ID/question) with error `nil`. `Handle` records it as a normal reply (the existing `err != nil` recorder branch is not taken).

- [x] **Step 1: Write the failing test**

```go
func TestRequest_AllUpstreamsFailReturnsSERVFAIL(t *testing.T) {
    // two nodes, both exchangers error. Sync request (async=false).
    // Expect: err == nil; reply unpacks; Rcode == dns.RcodeServerFailure;
    // len(Question) == 1 and name preserved; both markers Count() >= 1.
}

func TestHandle_AllUpstreamsFailWritesSERVFAIL(t *testing.T) {
    // end-to-end via Handle + stringConn: response bytes written to conn
    // unpack as SERVFAIL; Handle returns nil.
}
```

- [x] **Step 2: Run tests to verify they fail**

Run: `cd x && go test ./handler/dns/ -run 'SERVFAIL' -count=1 -v`
Expected: FAIL — today `request` returns `(nil, err)` and `Handle` writes nothing.

- [x] **Step 3: Implement**

In the sync branch of `request`, on `exchangeAll` error:

```go
log.Debugf("all upstreams failed for %s: %v", mq.Question[0].Name, err)
mr = (&dns.Msg{}).SetReply(&mq)
mr.Rcode = dns.RcodeServerFailure
return h.packResponse(mr)
```

Do not apply SERVFAIL to the `exchange not found` (no candidates) case or to unpack/empty-question errors — those stay errors. Set `ro.Route` from the buffer as today so recorder diagnostics still show the attempted routes.

- [x] **Step 4: Run tests to verify they pass**

Run: `cd x && go test ./handler/dns/ -count=1 && go vet ./handler/dns/`
Expected: PASS.

- [x] **Step 5: Commit**

```bash
cd x && git add handler/dns/handler.go handler/dns/handler_test.go
git commit -m "fix(dns): answer SERVFAIL when every upstream fails"
```

**Implementation record:**
- Date/status: 2026-12-12, done.
- Repo + commit: `x/` @ `4ce9b78`.
- Files changed: `handler/dns/handler.go`, `handler/dns/handler_test.go` (+78/-1).
- Tests/commands: red first (`request: upstream unreachable`), then `go test ./handler/dns/ -count=1` PASS, `go vet` clean. `exchange not found` (no candidates) still returns an error by design.
- Review findings/fixes: none beyond the planned change; `ro.Route` buffer still records attempted routes for the recorder.
- Deferred: none in code; pi config note (manual redis entries) lives in memory, not code.

---

### Task 4: Full verification + docs

**Files:**
- Modify: `x/docs/plans/2026-12-12-dns-upstream-failover.md` (fill implementation records)
- No code changes expected; fix forward if verification exposes a defect (new failing test first, per TDD).

**Interfaces:**
- Consumes: Tasks 1–3.
- Produces: green `go test ./...` for the `x` module (or at minimum `./handler/dns/ ./internal/util/resolver/ ./hop/ ./selector/` plus `go build ./...`), and completed records.

- [x] **Step 1: Run the module verification**

Run: `cd x && go build ./... && go vet ./... && go test ./handler/dns/ ./internal/util/resolver/ ./hop/ ./selector/ -count=1`
Expected: all PASS. If unrelated pre-existing failures appear (see `git status` — `hop/hop_test.go` already has local modifications), report them by name; do not silently include them in this change's commits.

- [x] **Step 2: Fill implementation records**

For each task record above: date/status, repo + commit SHA (`git -C x rev-parse HEAD` per task commit), files changed, tests/commands + results, review findings and fixes, deferred items. Commit the plan update with the final task.

- [x] **Step 3: Commit**

```bash
cd x && git add docs/plans/2026-12-12-dns-upstream-failover.md
git commit -m "docs: record DNS failover implementation"
```

**Implementation record:**
- Date/status: 2026-12-12, done.
- Repo + commit: `x/` @ `4ce9b78` (+ this docs commit).
- Files changed: this plan file only.
- Tests/commands: `go build ./...` clean; `go vet ./...` clean; `go test ./handler/dns/ ./internal/util/resolver/ ./hop/ ./selector/ -count=1` all PASS (dns 0.47s, resolver 0.007s, hop 1.76s, selector 0.097s). Pre-existing local modification `hop/hop_test.go` (not part of this change) left untouched; three commits contain only `handler/dns` + `internal/util/resolver` files (540 insertions is `git diff HEAD~3` including that pre-existing hop test file — this plan's own diff is handler/dns 91 lines changed, resolver cache 6 lines).
- Review findings/fixes: none outstanding; `RefreshTTL` had a single caller so the rename to `Touch` is safe; `selectExchanger` retained (used by tests / kept for compatibility, now unused by `request` — no, it is still referenced by existing tests; production path uses `candidates`).
- Deferred: production deployment (binary rollout) is an ops step outside this repo. Not pushed.

## Post-review follow-up (2026-12-12, `f045e39`)

Reviewer verdict: APPROVE WITH NITS (no blockers). Addressed in `f045e39`:

- Upstream SERVFAIL/REFUSED replies now fail over (mark + next candidate, no cache poisoning); NXDOMAIN stays success.
- `candidates()` no longer resurrects hop-excluded nodes: nil selection → empty set; currently-failed retry nodes skipped (selected node exempt for the hop last-resort path); dedup by exchanger name.
- Async refresh coalesced per cache key (`tryStartRefresh`/`finishRefresh`); `Touch` guarded to the store-skipped (`ttl<0`) case; stale-comment corrected.
- `ro.Host` records the winning upstream (`exchangeAllNode`); dead `selectExchanger` deleted and its tests migrated to `candidates` cases; added async-failover, reset-clears-mark, recorder-host and candidate edge-case tests; `answerBytes` made goroutine-safe; `-race` clean.

Deliberately not changed (documented tradeoffs): `ro.Route` still reflects only the last dial attempt (shared-router buffer semantics); `exchange not found` (no candidates) still returns an error rather than SERVFAIL, per Task 3 scope.
