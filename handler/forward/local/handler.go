// Package local implements a low-level forwarding handler for raw TCP and UDP
// connections. It serves as the fallback handler for protocols that cannot be
// matched to a dedicated handler, and supports optional protocol sniffing to
// detect HTTP and TLS traffic for deep inspection (MITM, WebSocket recording).
//
// The handler is registered under the names "tcp", "udp", and "forward" via
// NewHandler in init().
//
// # Connection processing flow
//
// Each inbound net.Conn is processed by Handle, which wraps the connection
// with I/O stats, checks the rate limiter, and dispatches to one of two
// forwarding paths:
//
//	Handle()
//	  ├─ stats_wrapper.WrapConn (per-connection I/O counters)
//	  ├─ newRecorderObject (session metadata: service, SID, addresses)
//	  ├─ checkRateLimit (connection rate limiter, if configured)
//	  ├─ Router nil check → errRouterNotAvailable
//	  ├─ [sniffing enabled] sniffing.Sniff (peek buffer, detect protocol)
//	  │     └─ handleSniffedProtocol()
//	  │           ├─ sniffing.ProtoHTTP → SnifferBuilder.Build().HandleHTTP()
//	  │           ├─ sniffing.ProtoTLS  → SnifferBuilder.Build().HandleTLS()
//	  │           └─ default → fall through to raw forwarding
//	  └─ [sniffing disabled / unrecognised] handleRawForwarding()
//
// # Protocol sniffing dispatch (handleSniffedProtocol)
//
// When sniffing is enabled and the initial bytes match HTTP or TLS, the
// connection is delegated to the forwarder package for protocol-aware
// handling:
//
//   - HTTP: parses the request, applies MITM if configured, forwards to
//     the upstream, and records WebSocket frames when enabled.
//   - TLS: parses the ClientHello to extract the server name, applies
//     MITM or SNI-based routing through the hop, and records the TLS
//     handshake.
//
// SnifferBuilder is populated once during Init and reused via Build()
// to create per-connection forwarder.Sniffer instances.
//
// # Raw forwarding (handleRawForwarding)
//
// The default path for unrecognised traffic. It selects a target node
// from the hop, dials the upstream through the router, wraps the
// connection with proxy protocol (HAProxy) when enabled, and pipes
// data bidirectionally:
//
//  1. Node selection — getHop().Select() with optional protocol hint.
//  2. Router dial — Router.Dial() through the configured chain.
//  3. Proxy protocol — proxyproto.WrapClientConn() prepends HAProxy
//     header when metadata proxyProtocol is set.
//  4. Bidirectional pipe — xnet.Pipe(ctx, conn, cc) with read timeout.
//
// # Hop management
//
// The handler implements handler.Forwarder. Forward() is called during
// service startup (and on reload) to install or update the hop. The hop
// is protected by a mutex because Forward() runs on the loader goroutine
// while Handle() reads it from per-connection goroutines.
package local

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	quicdissector "github.com/go-gost/quic-dissector"
	dissector "github.com/go-gost/tls-dissector"

	"github.com/go-gost/core/bypass"
	"github.com/go-gost/core/handler"
	"github.com/go-gost/core/hop"
	md "github.com/go-gost/core/metadata"
	"github.com/go-gost/core/observer/stats"
	"github.com/go-gost/core/recorder"
	xbypass "github.com/go-gost/x/bypass"
	xnet "github.com/go-gost/x/internal/net"
	"github.com/go-gost/x/internal/util/httpcache"
	"github.com/go-gost/x/internal/util/sniffing"
	tls_util "github.com/go-gost/x/internal/util/tls"
	rate_limiter "github.com/go-gost/x/limiter/rate"
	xstats "github.com/go-gost/x/observer/stats"
	stats_wrapper "github.com/go-gost/x/observer/stats/wrapper"
	xrecorder "github.com/go-gost/x/recorder"
	"github.com/go-gost/x/registry"
)

func init() {
	registry.HandlerRegistry().Register("tcp", NewHandler)
	registry.HandlerRegistry().Register("udp", NewHandler)
	registry.HandlerRegistry().Register("forward", NewHandler)
}

type forwardHandler struct {
	hop      hop.Hop
	hopMu    sync.Mutex
	md       metadata
	options  handler.Options
	recorder recorder.RecorderObject
	certPool tls_util.CertPool
	sniffer  *SnifferBuilder
}

// NewHandler creates a local forwarding handler with the given options.
// The handler registers for "tcp", "udp", and "forward" protocols.
func NewHandler(opts ...handler.Option) handler.Handler {
	options := handler.Options{}
	for _, opt := range opts {
		opt(&options)
	}

	return &forwardHandler{
		options: options,
	}
}

func (h *forwardHandler) Init(md md.Metadata) (err error) {
	if err = h.parseMetadata(md); err != nil {
		return
	}

	for _, ro := range h.options.Recorders {
		if ro.Record == xrecorder.RecorderServiceHandler {
			h.recorder = ro
			break
		}
	}

	if h.md.certificate != nil && h.md.privateKey != nil {
		h.certPool = tls_util.NewMemoryCertPool()
	}

	h.sniffer = &SnifferBuilder{
		Websocket:           h.md.sniffingWebsocket,
		WebsocketSampleRate: h.md.sniffingWebsocketSampleRate,
		Recorder:            h.recorder.Recorder,
		RecorderOptions:     h.recorder.Options,
		Certificate:         h.md.certificate,
		PrivateKey:          h.md.privateKey,
		ALPN:                h.md.alpn,
		CertPool:            h.certPool,
		MitmBypass:          h.md.mitmBypass,
		ReadTimeout:         h.md.readTimeout,
		Cache:               httpcache.FromMetadata(h.options.Cache, md),
	}

	return
}

// Forward implements handler.Forwarder.
func (h *forwardHandler) Forward(hop hop.Hop) {
	h.hopMu.Lock()
	h.hop = hop
	h.hopMu.Unlock()
}

func (h *forwardHandler) getHop() hop.Hop {
	h.hopMu.Lock()
	defer h.hopMu.Unlock()
	return h.hop
}

// Handle forwards the accepted connection to a node selected from the hop.
// When sniffing is enabled it inspects the initial bytes to detect HTTP or TLS
// traffic and delegates to the protocol-specific sniffer; otherwise it pipes the
// raw stream through the router.
func (h *forwardHandler) Handle(ctx context.Context, conn net.Conn, opts ...handler.HandleOption) (err error) {
	defer conn.Close()

	start := time.Now()
	ro := h.newRecorderObject(ctx, conn, start)
	network := ro.Network

	log := h.options.Logger.WithFields(map[string]any{
		"network": ro.Network,
		"remote":  conn.RemoteAddr().String(),
		"local":   conn.LocalAddr().String(),
		"client":  ro.ClientAddr,
		"sid":     ro.SID,
	})
	log.Infof("%s <> %s", conn.RemoteAddr(), conn.LocalAddr())

	pStats := xstats.Stats{}
	conn = stats_wrapper.WrapConn(conn, &pStats)

	defer func() {
		if err != nil {
			ro.Err = err.Error()
		}
		ro.InputBytes = pStats.Get(stats.KindInputBytes)
		ro.OutputBytes = pStats.Get(stats.KindOutputBytes)
		ro.Duration = time.Since(start)
		if err := ro.Record(ctx, h.recorder.Recorder); err != nil {
			log.Errorf("record: %v", err)
		}

		log.WithFields(map[string]any{
			"duration":    time.Since(start),
			"inputBytes":  ro.InputBytes,
			"outputBytes": ro.OutputBytes,
		}).Infof("%s >< %s", conn.RemoteAddr(), conn.LocalAddr())
	}()

	if !h.checkRateLimit(conn.RemoteAddr()) {
		return rate_limiter.ErrRateLimit
	}

	if h.options.Router == nil {
		log.Error(errRouterNotAvailable)
		return errRouterNotAvailable
	}

	if h.md.stateless {
		return h.handleRawDatagram(ctx, conn, ro, log, network)
	}

	var proto string
	var clientDgrams [][]byte

	if h.md.sniffing {
		if network == "tcp" {
			if h.md.sniffingTimeout > 0 {
				conn.SetReadDeadline(time.Now().Add(h.md.sniffingTimeout))
			}

			br := bufio.NewReader(conn)
			proto, err = sniffing.Sniff(ctx, br)
			ro.Proto = proto
			if err != nil {
				log.Debugf("sniff: %v", err)
			}

			if h.md.sniffingTimeout > 0 {
				conn.SetReadDeadline(time.Time{})
			}

			conn = xnet.NewReadWriteConn(br, conn, conn)
			handled, sniffErr := h.handleSniffedProtocol(ctx, conn, ro, log, proto)
			if handled {
				ro.Time = time.Time{}
				return sniffErr
			}
		} else {
			var info *dissector.ClientHelloInfo
			clientDgrams, info, err = h.readQUICClientHello(conn)
			if err != nil {
				log.Debugf("udp sniff read: %v", err)
				return err
			}
			if info != nil {
				proto = sniffing.ProtoQUIC
				sniffing.PopulateQUICClientHello(clientDgrams[0], info, ro)

				if info.ServerName != "" {
					ro.Host = net.JoinHostPort(info.ServerName, "443")
					log = log.WithFields(map[string]any{
						"host":  ro.Host,
						"proto": ro.Proto,
					})

					if h.options.Bypass != nil &&
						h.options.Bypass.Contains(ctx, "udp", ro.Host, bypass.WithService(h.options.Service)) {
						log.Debug("bypass: ", ro.Host)
						return xbypass.ErrBypass
					}
				}
			}
		}
	}

	return h.handleRawForwarding(ctx, conn, ro, log, network, proto, clientDgrams)
}

const (
	defaultQUICSniffTimeout = 500 * time.Millisecond
	// quic-dissector checks this lower bound only for the first client datagram.
	minQUICHeaderLen = 7
)

// readQUICClientHello retains every consumed datagram for replay, even if a
// fragmented ClientHello never completes. Only a failed first read is fatal.
func (h *forwardHandler) readQUICClientHello(conn net.Conn) ([][]byte, *dissector.ClientHelloInfo, error) {
	const maxDatagrams = 8
	var dgrams [][]byte
	if h.md.sniffingTimeout > 0 {
		conn.SetReadDeadline(time.Now().Add(h.md.sniffingTimeout))
		defer conn.SetReadDeadline(time.Time{})
	}
	for len(dgrams) < maxDatagrams {
		if len(dgrams) == 1 && h.md.sniffingTimeout <= 0 {
			conn.SetReadDeadline(time.Now().Add(defaultQUICSniffTimeout))
			defer conn.SetReadDeadline(time.Time{})
		}
		d := make([]byte, h.md.bufferSize)
		n, err := conn.Read(d)
		if err != nil && n == 0 {
			if len(dgrams) == 0 {
				return nil, nil, err
			}
			break
		}
		dgrams = append(dgrams, d[:n])
		if n < minQUICHeaderLen {
			break
		}
		// Header protection is removed in place. Each attempt needs fresh copies.
		packets := make([][]byte, len(dgrams))
		for i, dgram := range dgrams {
			packets[i] = bytes.Clone(dgram)
		}
		info, sniffErr := quicdissector.SniffQUIC(packets...)
		if sniffErr == nil {
			return dgrams, info, nil
		}
		// Only a truncated TLS handshake warrants another read.
		if err != nil || (!errors.Is(sniffErr, io.ErrUnexpectedEOF) && !errors.Is(sniffErr, io.EOF)) {
			break
		}
	}
	return dgrams, nil, nil
}
