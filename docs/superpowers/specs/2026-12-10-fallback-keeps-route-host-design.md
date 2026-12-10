# sniffing.fallback keeps the sniffed host for routing (design)

Date: 2026-12-10
Status: approved
Scope: `go-gost/x` only (no `core` changes)

## Background

A transparent-proxy deployment (gost 3.3.3, x v0.28.1) runs "only whitelisted
sites through the proxy":

- `tproxy` service: `handler: red`, `sniffing: true`, `sniffing.fallback: true`,
  `chain: relay-wss`
- the chain hop's bypass is a **whitelist** of domains: matching hosts use the
  proxy, everything else stays direct

Some hosts **must** be proxied (the upstream refuses a direct connection from
the local region). Today, when the proxy dial for such a host fails, the flow
ends up on a direct connection:

- the sniffer names the host, the hop whitelist matches, the dial goes through
  the chain;
- the chain dial fails (proxy node unreachable);
- `sniffing.fallback` re-dials `dstAddr` — the already-resolved destination
  **IP** — and the route is decided again from that IP, which no domain rule
  matches, so the hop is skipped and `DefaultRoute` dials directly.

Production evidence (same connection, captured at debug level):

```
bypass: example.com:443, whitelist: true
route(retry=0) node-0@relay.example:443 > example.com:443   <- proxied
dial 198.51.100.7:443: i/o timeout (dialTimeout 10s)
route(retry=0) context deadline exceeded
route(retry=0) 203.0.113.9:443                              <- direct, no node
192.0.2.10:50421 <-> 203.0.113.9:443                        <- connected, unproxied
```

Code path (`origin/master`, unchanged since v0.28.1):

```go
// handler/redirect/tcp/handler.go, sniffing dial closure
cc, err = Router.Dial(ctx, "tcp", address)           // address = sniffed host:dstPort
if err != nil && !h.md.sniffingFallback { return nil, err }
if cc == nil {
    ...
    cc, err = Router.Dial(ctx, "tcp", dstAddr.String())   // <- re-dials by IP, route identity lost
}
```

`Router.dial` passes `chain.WithHostRouteOption(address)`, so a single string
serves both as "what to dial" and "what to route by". The second dial's string
is an IP, so the hop's domain rule stops matching. The chain layer itself never
falls back to a direct dial (`chainRoute.Dial` returns the error when the route
has nodes); this is a route *identity* problem, not a route fallback problem.

Upstream state at the time: no issue or PR covers this path. #163 (“prevent
fallback replay/bypass”) guards fallback after a bypass denial and after
forwarding, not after a failed dial; #899 is about the pre-sniffing IP check;
`sniffing.dropUnhandled` (#144) and `bypass.resolved` (#160) are adjacent but
different.

## Goals

1. A fallback dial must not change the route identity: it still dials the
   destination IP, but bypass/route decisions keep using the sniffed host.
2. A whitelisted host whose proxy dial fails keeps trying the proxy; if the
   proxy is unusable the connection fails rather than going direct.
3. Hosts no rule names, and flows with no sniffed host, keep today's direct
   fallback.
4. x-only fix: no `core` interface change, no new configuration key.

## Non-goals

- A tri-state / fail-closed `sniffing.fallback` (covers flows that never yield a
  host: unparsable ClientHello, no SNI, raw TCP). Separate change.
- Changing `ro.Host` recording on the fallback branch.
- Changing `sniffing.dialOriginalDst` semantics (it still dials `dstAddr`).

## Constraints

- Base on `x@origin/master`.
- Keep #163's invariants: never replay a forwarded connection, never fall back
  on `xbypass.ErrBypass`.
- No new configuration key; the change applies to every fallback that knows a
  host.
- Code comments in English.

## Approaches considered

| Approach | Shape | Trade-off |
|---|---|---|
| A. `HostDialOption` in `core/chain` | new `DialOptions.Host` consumed by `x/chain/router.go` | cleanest API, but requires a `core` release (core -> x -> gost) |
| **B. `internal/ctx` carries the route host** (chosen) | `ictx.ContextWithRouteHost` / `RouteHostFromContext`, consumed by the router | x-only, no interface change; matches how the handler already talks to the router (`Buffer`, `RecorderObject`, `DialBypass`); implicit context |
| C. x-only `Router.DialHost` method | type assertion on the concrete router | implicit dependency on the implementation |

## Design

### 1. `x/internal/ctx/routehost.go`

```go
// ContextWithRouteHost records the host the caller based its routing decision
// on, for the case where the dialed address cannot carry it.
func ContextWithRouteHost(ctx context.Context, host string) context.Context
func RouteHostFromContext(ctx context.Context) string   // "" when unset
```

The value is `host:port`, matching what `chain.WithHostRouteOption` already
receives.

### 2. `x/chain/router.go`

- `dial`: `routeHost := ictx.RouteHostFromContext(ctx)`; when set, use it for
  `chain.WithHostRouteOption`, otherwise the dialed address (today's behavior).
- `Dial`: the recorded dial host (`RecorderServiceRouterDialAddress` and its
  error variant) follows the same value, port stripped as before.

### 3. `x/handler/redirect/tcp/handler.go`

- The sniffed host is named once per dial (`host:dstPort`) and carried on the
  context of the fallback dial.
- Three sites: the in-sniffer fallback, the raw-forward dial, and the
  `sniffing.dialOriginalDst` override.
- The host is kept per dial call; the value the raw-forward path reads is stored
  atomically, because a cleartext HTTP/2 connection dials from one goroutine per
  stream.

### 4. `x/handler/tungo/stack.go`

Same fallback fix for the TUN entrypoint (identical sniffing code).

### Behavior table

| Case | Host used for routing | After |
|---|---|---|
| Whitelisted host, proxy dial succeeds | host | unchanged |
| Whitelisted host, proxy dial fails, fallback dials the IP | **IP -> direct** | host -> stays proxied, fails if the proxy is down |
| Host no rule names, proxy dial fails | IP -> direct | unchanged |
| No sniffed host (SSH, timeout, parse failure) | IP -> direct | unchanged |
| `sniffing.dialOriginalDst` | IP -> direct | host -> follows the hostname rules, still dials the IP |

## Tests

1. Chain integration: a hop whitelist naming a domain selects the hop when only
   the IP is dialed (`errors.Is(err, errNodeDial)`), and does not when no host is
   carried.
2. Router units: the carried host drives `RouteOptions.Host`; the dialed address
   is unchanged; the recorder names the routing host.
3. Handler tests: the sniffed-host fallback and the raw-forward dial carry the
   host; a flow with no host carries none.
4. Handler HTTP/2 test: two concurrent streams keep their own host (gated
   interleaving; before the fix both fallbacks report the same host). Runs
   without `-race` because recording is shared per connection by design.
5. TUN test: the fallback dial carries the sniffed host.

Each test was watched to fail before its implementation.

## Risks

- A proxy outage now costs two dial attempts for a whitelisted host (host, then
  IP) instead of one attempt plus a direct connection. The second attempt can
  still succeed when only in-tunnel name resolution is broken.
- `ro.Route` now shows the chain node on the fallback as well, so connection
  history is more accurate.
- Under `sniffing.dialOriginalDst`, chain-entry and node matchers see the
  sniffed hostname instead of the IP on the first dial too; this matches the
  intent of #115 (sniffing still drives hostname matching).

## Deferred

- Fail-closed `sniffing.fallback` for flows without a host.
- `handler/redirect/udp`: the QUIC primary dial is IP-only, so hostname rules
  never select the hop for UDP/QUIC.
- `handler/tungo` still lacks #163's `forwarded` / `ErrBypass` guards.
