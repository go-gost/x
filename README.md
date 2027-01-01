# x

The implementation layer for the GOST proxy framework. Every interface defined in [core/](../core/) is implemented here — handlers, listeners, dialers, connectors, plus config parsing, registries, and all cross-cutting concerns.

## Package layout

| Directory | Purpose |
|-----------|---------|
| `handler/` | Protocol handlers (http, socks4/5, ss, ssh, tunnel, tun, dns, redirect, etc.) |
| `listener/` | Protocol listeners (tcp, tls, ws, http2/3, quic, kcp, icmp, tun, udp, etc.) |
| `dialer/` | Outbound dialers (tcp, tls, ws, http2/3, quic, grpc, ssh, wg, kcp, icmp, etc.) |
| `connector/` | Destination connectors (http, socks4/5, ss, ssh, relay, tunnel, direct, etc.) |
| `config/` | Config struct, YAML/JSON parsing, and service construction |
| `registry/` | Typed global registries for all component types |
| `service/` | Accept loop wiring listener + handler |
| `chain/` | Multi-hop forwarding chain and route implementation |
| `router/` | Route table router (destination-based routing) |
| `hop/` | Node group with load-balanced selection |
| `selector/` | Load-balancing strategies (round-robin, random, weighted, hash) |
| `auth/`, `bypass/`, `admission/` | Authentication, bypass rules, admission control |
| `resolver/`, `hosts/` | DNS resolution and host mapping |
| `limiter/` | Traffic, connection, and rate limiters |
| `recorder/`, `observer/` | Traffic recording and observability |
| `ingress/`, `sd/`, `routing/` | Ingress control, service discovery, routing rules |
| `logger/`, `metrics/`, `api/` | Logging, Prometheus metrics, Web API |
| `metadata/`, `ctx/` | Metadata key-value system and context propagation |
| `internal/` | Shared internals — not importable externally |

## Named admission checks

An embedding application can gate new connections on a local health check.
Register the check once at startup, before loading configuration. This
example uses the `admission` and `registry` packages from `github.com/go-gost/x`.

```go
err := registry.AdmissionCheckRegistry().Register("tunnel-up",
    admission.CommandCheck(2*time.Second, "check-tunnel"))
if err != nil {
    return err
}
```

The registry starts empty. Only application code can register a command,
its fixed arguments and timeout. Configuration and the REST API reference
it by name. The example runs `check-tunnel` directly without a shell.
Exit status zero means success. A local script can handle any output parsing.

```yaml
admissions:
  - name: tunnel-access
    check: tunnel-up
    reload: 30s
    whitelist: true
    matchers: ["192.0.2.0/24"]
```

Reference `tunnel-access` from a service's `admission` field. In this example
only clients in `192.0.2.0/24` can connect, and only while the check passes.
In blacklist mode a matching address is still denied. With no matchers or
external address sources, the check alone decides, even in whitelist mode.

The rule runs the check at startup and on its `reload` interval (minimum one
second). Each rule has one polling goroutine and at most one in-flight check;
if a poll overruns its interval, it waits another interval rather than catching
up on missed ticks. Connections read the cached result and never start a check. The rule denies access before
the first success, on error or timeout, and once the last success is one
interval old. A fresh success restores access. Reloading a rule cancels its
old check and waits for it to return. Command checks use the local timeout;
custom Go checks must honor context cancellation. Local command checks should
not detach background jobs. Unknown names, duplicate rule names, non-positive
intervals and combining a check with an admission plugin are configuration
errors rejected before reload
replaces running registries. A rule's check refers to locally registered code;
it cannot supply executable arguments or a timeout via config or API.

## Component pattern

Every handler, listener, dialer, and connector follows the same pattern: `init()` registers a constructor into a global registry, the constructor takes functional options, and `Init(metadata.Metadata)` extracts typed configuration from the metadata key-value map.

See [CLAUDE.md](CLAUDE.md) for detailed architecture and conventions.
