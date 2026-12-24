package local

import (
	"bytes"
	"context"
	"net"
	"time"

	"github.com/go-gost/core/bypass"
	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/hop"
	"github.com/go-gost/core/logger"
	quicdissector "github.com/go-gost/quic-dissector"
	xbypass "github.com/go-gost/x/bypass"
	xctx "github.com/go-gost/x/ctx"
	ictx "github.com/go-gost/x/internal/ctx"
	xnet "github.com/go-gost/x/internal/net"
	"github.com/go-gost/x/internal/net/proxyproto"
	"github.com/go-gost/x/internal/util/sniffing"
	xrecorder "github.com/go-gost/x/recorder"
)

// dialResult is returned by dialTarget, carrying the dialed connection
// and associated state that callers need for subsequent I/O and logging.
type dialResult struct {
	cc     net.Conn
	log    logger.Logger
	target *chain.Node
}

// dialTarget performs node selection, Router.Dial, proxy protocol wrapping,
// and recorder population — the shared preamble for both stream forwarding
// (handleRawForwarding) and datagram forwarding (handleRawDatagram).
//
// The caller must close cc when done.
func (h *forwardHandler) dialTarget(ctx context.Context, conn net.Conn, ro *xrecorder.HandlerRecorderObject, log logger.Logger, network, proto string) (*dialResult, error) {
	ctx = ictx.ContextWithRecorderObject(ctx, ro)

	maxTries := h.md.maxTries
	if maxTries <= 0 {
		maxTries = 1
	}
	tried := make(map[string]struct{}, maxTries)
	var lastErr error

	for attempt := 1; attempt <= maxTries; attempt++ {
		if err := ctx.Err(); err != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, err
		}

		target := &chain.Node{}
		if curHop := h.getHop(); curHop != nil {
			target = curHop.Select(ctx,
				hop.ProtocolSelectOption(proto),
			)
		}
		if target == nil {
			log.Error(errNodeNotAvailable)
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, errNodeNotAvailable
		}

		attemptNetwork := network
		addr := target.Addr
		if opts := target.Options(); opts != nil {
			if opts.Network != "" {
				attemptNetwork = opts.Network
			}
		}
		if attemptNetwork != "unix" {
			if _, _, err := net.SplitHostPort(addr); err != nil {
				addr += ":0"
			}
		}

		// The selector may return a target that was already tried, for
		// example the hop's last-resort candidate when every node is marked
		// failed. Dialing it again cannot help, so stop here.
		key := target.Name + "\x00" + addr
		if _, ok := tried[key]; ok {
			break
		}
		tried[key] = struct{}{}

		ro.Node = target.Name
		ro.Network = attemptNetwork
		ro.Host = addr

		attemptLog := log.WithFields(map[string]any{
			"node":    target.Name,
			"dst":     addr,
			"network": attemptNetwork,
		})

		attemptLog.Debugf("%s >> %s", conn.RemoteAddr(), addr)

		var buf bytes.Buffer
		cc, err := h.options.Router.Dial(ictx.ContextWithRecorderObject(ictx.ContextWithBuffer(ctx, &buf), ro), attemptNetwork, addr)
		ro.Route = buf.String()
		if err != nil {
			lastErr = err
			attemptLog.Error(err)
			// TODO: the router itself may be failed due to the failed node in the router,
			// the dead marker may be a wrong operation.
			if marker := target.Marker(); marker != nil {
				marker.Mark()
			}
			if ctx.Err() != nil {
				break
			}
			continue
		}
		if marker := target.Marker(); marker != nil {
			marker.Reset()
		}

		cc = proxyproto.WrapClientConn(
			h.md.proxyProtocol,
			xctx.SrcAddrFromContext(ctx),
			xctx.DstAddrFromContext(ctx),
			cc)

		attemptLog = attemptLog.WithFields(map[string]any{"src": cc.LocalAddr().String(), "dst": cc.RemoteAddr().String()})
		ro.SrcAddr = cc.LocalAddr().String()
		ro.DstAddr = cc.RemoteAddr().String()

		return &dialResult{
			cc:     cc,
			log:    attemptLog,
			target: target,
		}, nil
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errNodeNotAvailable
}

// handleRawForwarding performs node selection, dials the target through the
// router, and pipes the raw connection. It is used when sniffing is disabled
// or the protocol was not HTTP/TLS.
// Send sniffed datagrams before waiting for a QUIC ServerHello.
func (h *forwardHandler) handleRawForwarding(ctx context.Context, conn net.Conn, ro *xrecorder.HandlerRecorderObject, log logger.Logger, network, proto string, clientDgrams [][]byte) error {
	dr, err := h.dialTarget(ctx, conn, ro, log, network, proto)
	if err != nil {
		return err
	}
	defer dr.cc.Close()

	for _, d := range clientDgrams {
		if _, err := dr.cc.Write(d); err != nil {
			return err
		}
	}

	if proto == sniffing.ProtoQUIC && len(clientDgrams) > 0 {
		timeout := h.md.sniffingTimeout
		if timeout <= 0 {
			timeout = defaultQUICSniffTimeout
		}
		dr.cc.SetReadDeadline(time.Now().Add(timeout))
		sdgram := make([]byte, h.md.bufferSize)
		n, readErr := dr.cc.Read(sdgram)
		dr.cc.SetReadDeadline(time.Time{})

		if readErr != nil {
			dr.log.Debugf("udp server sniff read: %v", readErr)
		}
		if n > 0 {
			sdgram = sdgram[:n]
			recordQUICServerHello(clientDgrams[0], sdgram, ro)
			if _, err := conn.Write(sdgram); err != nil {
				return err
			}
		}
	}

	t := time.Now()
	log.Infof("%s <-> %s", conn.RemoteAddr(), dr.target.Addr)
	if err := xnet.Pipe(ctx, conn, dr.cc, xnet.WithReadTimeout(h.md.idleTimeout)); err != nil {
		log.Debugf("pipe: %v", err)
	}
	log.WithFields(map[string]any{
		"duration": time.Since(t),
	}).Infof("%s >-< %s", conn.RemoteAddr(), dr.target.Addr)

	return nil
}

// handleRawDatagram forwards a single UDP datagram to the selected node and
// writes the response back. Unlike handleRawForwarding (which uses xnet.Pipe
// for bidirectional stream copy), this performs a single request-response
// cycle — appropriate for stateless UDP forwarding where each packet is
// independent and no session is maintained.
//
// The method reuses dialTarget for the shared hop-selection, Router.Dial,
// proxyproto, and recorder preamble.
func (h *forwardHandler) handleRawDatagram(ctx context.Context, conn net.Conn, ro *xrecorder.HandlerRecorderObject, log logger.Logger, network string) error {
	bufp := make([]byte, h.md.bufferSize)
	n, err := conn.Read(bufp)
	if err != nil {
		log.Debugf("conn read: %v", err)
		return err
	}
	clientDgram := bufp[:n]

	if h.md.sniffing {
		if info, sniffErr := quicdissector.SniffQUIC(bytes.Clone(clientDgram)); sniffErr == nil {
			sniffing.PopulateQUICClientHello(clientDgram, info, ro)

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

	dr, err := h.dialTarget(ctx, conn, ro, log, network, ro.Proto)
	if err != nil {
		return err
	}
	defer dr.cc.Close()

	t := time.Now()
	log.Infof("%s <-> %s", conn.RemoteAddr(), dr.target.Addr)

	if _, err := dr.cc.Write(clientDgram); err != nil {
		log.Debugf("outbound write: %v", err)
		return err
	}

	// Read the response.
	if err := dr.cc.SetReadDeadline(time.Now().Add(h.md.readTimeout)); err != nil {
		log.Debugf("set read deadline: %v", err)
		return err
	}
	// Preserve the original client DCID for ServerHello parsing.
	if ro.Proto == sniffing.ProtoQUIC {
		bufp = make([]byte, h.md.bufferSize)
	}
	n, err = dr.cc.Read(bufp)
	if err != nil {
		log.Debugf("outbound read: %v", err)
		return err
	}
	dr.cc.SetReadDeadline(time.Time{})

	respDgram := bufp[:n]

	if ro.Proto == sniffing.ProtoQUIC {
		recordQUICServerHello(clientDgram, respDgram, ro)
	}

	if _, err := conn.Write(respDgram); err != nil {
		log.Debugf("conn write: %v", err)
		return err
	}

	log.WithFields(map[string]any{
		"duration": time.Since(t),
	}).Infof("%s >-< %s", conn.RemoteAddr(), dr.target.Addr)

	return nil
}

func recordQUICServerHello(client, server []byte, ro *xrecorder.HandlerRecorderObject) {
	if len(server) < minQUICHeaderLen {
		return
	}
	// The dissector reads the client DCID but modifies the server header.
	if sh, err := quicdissector.SniffQUICServerHello(client, bytes.Clone(server)); err == nil {
		sniffing.PopulateQUICServerHello(sh, ro)
	}
}
