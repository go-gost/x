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

## SOCKS5 UDP routing

By default, `UDP ASSOCIATE` opens one outbound connection before replying to the client. A dial failure fails the request. All destinations in that association share the same route.

To apply routing rules separately to each destination, set the following on the SOCKS5 handler:

```yaml
handler:
  type: socks5
  metadata:
    udp: true
    udp.routeByDestination: true
    udp.maxDestinations: 128  # per association, including pending dials
    udp.idleTimeout: 2m
```

With `udp.routeByDestination` enabled, success means the client-facing UDP socket is bound, not that any upstream is reachable. The first allowed datagram for each destination calls the configured router with the original domain or IP and port from its SOCKS5 header. The client must send a domain for hostname rules to apply. Normal router resolution, retries and strict chain selection still apply; the handler never retries a failed route directly.

Each destination reuses its connection until a dial or I/O error, idle expiry, or the end of the TCP control connection. A failure drops that destination's queued datagrams without a second SOCKS reply. A later datagram can open a new route. Other destinations continue independently. Replies retain the source reported by the outbound connection, subject to `udp.resolveDomain`.

The limits shown are the defaults, also used for non-positive values. The idle timer starts at the first datagram and resets on successful traffic in either direction. At capacity, new destinations are dropped rather than evicting active ones. Each destination queues up to 16 datagrams; excess datagrams are dropped. The client IP filter, traffic limits and byte counters still apply to the association as a whole.

## Component pattern

Every handler, listener, dialer, and connector follows the same pattern: `init()` registers a constructor into a global registry, the constructor takes functional options, and `Init(metadata.Metadata)` extracts typed configuration from the metadata key-value map.

See [CLAUDE.md](CLAUDE.md) for detailed architecture and conventions.
