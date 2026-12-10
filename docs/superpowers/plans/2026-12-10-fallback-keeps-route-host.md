# Fallback Keeps the Sniffed Host for Routing — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `sniffing.fallback` must stop re-deciding the route from the bare destination IP, so a host the deployment requires to be proxied can never fall back to a direct connection.

**Architecture:** A dial can carry the host its route was decided by, separate from the address being dialed. `x/internal/ctx` stores it on the dial context, `x/chain.Router` consumes it for `chain.WithHostRouteOption` and for the dial-address recorder, and `handler/redirect/tcp` plus `handler/tungo` set it on every fallback dial that follows a sniffed host.

**Tech Stack:** Go, `go-gost/x` module, testify (chain tests), stdlib (handler tests).

**Spec:** `docs/superpowers/specs/2026-12-10-fallback-keeps-route-host-design.md`

## Global Constraints

- x-only. `core` unchanged; no exported interface changes, no new configuration keys.
- Behavior that must not change: hosts no rule names keep falling back to a direct dial; flows with no sniffed host keep dialing `dstAddr` with no route host.
- #163 invariants stay intact: never replay a connection that already forwarded, never fall back on `xbypass.ErrBypass`.
- Code comments in English. Conventional commits, one task per commit, no push until reviewed.

## Review Focus

- A whitelisted host whose proxy dial fails must never reach the origin.
- A hop whitelist written for a domain must still select the hop when only the IP is dialed.
- Unhandled protocols and hosts with no rule must keep today's direct fallback.
- The `forwarded` / `ErrBypass` guards from #163 must not regress.
- The recorder must name what actually decided the route, not the IP.

---

### Task 1: Route-host seam in `internal/ctx` and `chain.Router`

**Files:**
- Create: `internal/ctx/routehost.go`, `internal/ctx/routehost_test.go`
- Modify: `chain/router.go` (`Dial`, `dial`, plus a `routeHost` helper)
- Create: `chain/router_routehost_test.go` (`package chain`), `chain/routehost_integration_test.go` (`package chain_test`)

**Interfaces:**
- Produces: `ictx.ContextWithRouteHost(ctx, host)` / `ictx.RouteHostFromContext(ctx)`; `Router.Dial` honours the stored host for route selection and for `RecorderServiceRouterDialAddress`.

- [x] **Step 1: Helper test** — `TestRouteHost`: unset returns `""`, set returns the value, `ContextWithRouteHost(ctx, "")` does not shadow an existing value. Observed failing with `undefined: RouteHostFromContext`.
- [x] **Step 2: Implement the helper** — empty host returns `ctx` unchanged.
- [x] **Step 3: Integration test (the leak regression)** — `TestFallbackRouteHostKeepsWhitelistedHop`: a hop whose whitelist names a domain, a single node that fails with `errNodeDial`, `Router.Dial` against an IP. With the route host carried, the error is `errNodeDial` (routed through the hop); without it, the destination is dialed directly. Observed failing with `dial tcp ...: connect: connection refused` (direct dial).
- [x] **Step 4: Router unit tests** — `TestRouterDialUsesRouteHost`, `TestRouterDialRouteHostDefaultsToAddress`, `TestRouterDialRecordsRouteHost`. Observed failing: route host and recorder both reported the IP.
- [x] **Step 5: Implement the router side** — `routeHost(ctx, address)` helper; `Dial` records the routing host with the port stripped; `dial` passes it to `chain.WithHostRouteOption`.
- [x] **Step 6: Suite** — `go test -race -count=1 ./chain/ ./internal/ctx/` pass.

**Implementation record (Task 1)** — 2026-12-10 · done · commit `1704284`.
Files: `internal/ctx/routehost.go`, `internal/ctx/routehost_test.go`, `chain/router.go`, `chain/router_routehost_test.go`, `chain/routehost_integration_test.go`.
Tests: helper RED (build failure) -> GREEN; integration test RED (direct dial) -> GREEN; router units RED (IP reported) -> GREEN; package suite with `-race` green.
Notes: the plan's sketch named `xchain.ChainRouterOption` / `LoggerRouterOption`, which are declared in `core/chain`; used the core constructors. `chain/chain_test.go` is already unformatted upstream and was left alone.

---

### Task 2: `handler/redirect/tcp` keeps the sniffed host on every fallback dial

**Files:**
- Modify: `handler/redirect/tcp/handler.go`, `handler/redirect/tcp/handler_test.go`

**Interfaces:**
- Consumes: the Task 1 helpers.

- [x] **Step 1: Failing tests** — `routeHostRouter` records `(addr, routeHost)` per dial. `TestHandler_FallbackKeepsRouteHost` (TLS SNI `example.com`, router fails every dial): dial 1 targets the sniffed host with no override; dials 2 and 3 (in-sniffer fallback, raw forward) target the destination IP and must carry the host. `TestHandler_NoHostFallbackHasNoRouteHost` (SSH greeting): one dial, no override. Observed failing: `split "": missing port in address` — no route host on the fallback.
- [x] **Step 2: Implement** — `routeHostFor(address)` normalises to `host:dstPort`; the fallback, the `sniffingDialOriginalDst` override and the raw-forward dial carry it.
- [x] **Step 3: Suite** — `go test -race -count=1 ./handler/redirect/tcp/ ./internal/util/sniffing/` pass.

**Implementation record (Task 2)** — 2026-12-10 · done · commit `13c2b1e`.
Files: `handler/redirect/tcp/handler.go`, `handler/redirect/tcp/handler_test.go`.
Tests: RED (`split "": missing port in address`) -> GREEN; four packages with `-race` green. #163's guards (#913/#899 tests) unaffected.

---

### Task 3: Acceptance run against a real deployment

**Files:** none; produces evidence recorded here.

- [x] **Step 1: Build** — cross-compile the binary against the workspace `x` (the module graph shows `github.com/go-gost/x (devel)`), verify the new symbol is present.
- [x] **Step 2: Run an isolated harness** — privileged container with a NAT redirect into gost, `so_mark` to avoid a redirect loop, an origin answering a fixed response, chain node unreachable, hop whitelist naming one host.
- [x] **Step 3: Compare** — patched binary: `route(retry=0) node-0@<node> > <sniffed host>` then `route(retry=0) node-0@<node> > <destination IP>` (fallback still routed through the hop), origin never reached. Shipped binary: `route(retry=0) <destination IP>` (no node), origin reached.

**Implementation record (Task 3)** — 2026-12-10 · done.
Both runs reproduced the expected route lines above; the shipped binary reached the origin, the patched one did not.

---

## Final review

Range reviewed: the four code commits. Verdict: do not merge as-is — 1 Critical, 2 Important, 1 Minor.

| # | Severity | Finding | Disposition |
|---|---|---|---|
| 1 | Critical | `handler/redirect/tcp`: cleartext HTTP/2 runs one goroutine per stream, so the shared route-host variable raced and one stream could borrow another's host (fallback routed direct) | **fixed** `279b16b`: per-call host, atomic value for the raw-forward path |
| 2 | Important | `handler/tungo/stack.go` has the same fallback and the same leak | **fixed** `a5db824` |
| 3 | Important | `handler/redirect/udp`: the QUIC primary dial is IP-only, so hostname rules never select the hop | deferred — different defect (the primary dial never had a host), and the reporting deployment intercepts TCP only |
| 4 | Minor | under `sniffing.dialOriginalDst`, chain-entry/node matchers now see the sniffed host instead of the IP | accepted — it is what #115 and the spec intend |

Fix pass:

- `279b16b` — `TestHandler_H2StreamsKeepTheirOwnRouteHost` (gated stub router forces the interleaving). RED: both fallbacks routed by the same host. GREEN after the fix. The test runs without the race detector because connection recording is shared per connection by design.
- `a5db824` — `TestHandleTCPConnFallbackKeepsRouteHost` (fake tun endpoint). RED: `fallback dial routed by ""`. GREEN after the fix.
- Suites: `go test -race -count=1 ./handler/redirect/tcp/ ./handler/tungo/ ./internal/util/sniffing/ ./chain/ ./internal/ctx/` pass; `go test -count=1 ./handler/redirect/tcp/` passes with the HTTP/2 test included.

---

## Follow-ups (not in this plan)

- `handler/redirect/udp`: route the primary dial by the sniffed SNI as well.
- A tri-state `sniffing.fallback` for flows that never yield a host.
- `handler/tungo` lacks #163's `forwarded` / `ErrBypass` guards.
- `ro.Host` is still overwritten with the bare IP on the fallback branch.
