package redirect

import (
	"bytes"
	"context"
	"io"
	"net"
	"time"

	quicdissector "github.com/go-gost/quic-dissector"

	"github.com/go-gost/core/bypass"
	"github.com/go-gost/core/handler"
	md "github.com/go-gost/core/metadata"
	"github.com/go-gost/core/observer/stats"
	"github.com/go-gost/core/recorder"
	xbypass "github.com/go-gost/x/bypass"
	xctx "github.com/go-gost/x/ctx"
	ictx "github.com/go-gost/x/internal/ctx"
	xnet "github.com/go-gost/x/internal/net"
	"github.com/go-gost/x/internal/util/sniffing"
	rate_limiter "github.com/go-gost/x/limiter/rate"
	xstats "github.com/go-gost/x/observer/stats"
	stats_wrapper "github.com/go-gost/x/observer/stats/wrapper"
	xrecorder "github.com/go-gost/x/recorder"
	"github.com/go-gost/x/registry"
)

func init() {
	registry.HandlerRegistry().Register("redu", NewHandler)
}

type redirectHandler struct {
	md              metadata
	options         handler.Options
	recorder        recorder.RecorderObject
	sessionRecorder *xrecorder.SessionRecorder
}

func NewHandler(opts ...handler.Option) handler.Handler {
	options := handler.Options{}
	for _, opt := range opts {
		opt(&options)
	}

	return &redirectHandler{
		options: options,
	}
}

func (h *redirectHandler) Init(md md.Metadata) (err error) {
	if err = h.parseMetadata(md); err != nil {
		return
	}

	for _, ro := range h.options.Recorders {
		if ro.Record == xrecorder.RecorderServiceHandler {
			h.recorder = ro
			break
		}
	}

	h.sessionRecorder = xrecorder.NewSessionRecorder(h.recorder.Recorder, xrecorder.SessionRecorderOptions{
		Period: h.md.recorderPeriod,
	})

	return
}

func (h *redirectHandler) Handle(ctx context.Context, conn net.Conn, opts ...handler.HandleOption) (err error) {
	defer conn.Close()

	start := time.Now()

	ro := &xrecorder.HandlerRecorderObject{
		Network:    "udp",
		Service:    h.options.Service,
		RemoteAddr: conn.RemoteAddr().String(),
		LocalAddr:  conn.LocalAddr().String(),
		SID:        xctx.SidFromContext(ctx).String(),
		Time:       start,
	}

	if srcAddr := xctx.SrcAddrFromContext(ctx); srcAddr != nil {
		ro.ClientAddr = srcAddr.String()
	}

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

	session := h.sessionRecorder.NewSession(ctx, &pStats)

	defer func() {
		if err != nil {
			ro.Err = err.Error()
		}
		ro.Duration = time.Since(start)
		ro.InputBytes = pStats.Get(stats.KindInputBytes)
		ro.OutputBytes = pStats.Get(stats.KindOutputBytes)
		if err := session.Finish(ctx, *ro); err != nil {
			log.Error("record: %v", err)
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

	dstAddr := conn.LocalAddr()
	ro.Network = dstAddr.Network()
	ro.Host = dstAddr.String()

	log = log.WithFields(map[string]any{
		"dst":  dstAddr,
		"host": dstAddr.String(),
	})

	log.Debugf("%s >> %s", conn.RemoteAddr(), dstAddr)

	if h.options.Bypass != nil &&
		h.options.Bypass.Contains(ctx, dstAddr.Network(), dstAddr.String(), bypass.WithService(h.options.Service)) {
		log.Debug("bypass: ", dstAddr)
		return xbypass.ErrBypass
	}

	var clientDgram []byte // saved for QUIC ServerHello sniff from upstream
	var routeHost string

	if h.md.sniffing {
		if h.md.sniffingTimeout > 0 {
			conn.SetReadDeadline(time.Now().Add(h.md.sniffingTimeout))
		}

		dgram := make([]byte, 8192)
		n, readErr := conn.Read(dgram)
		dgram = dgram[:n]

		if h.md.sniffingTimeout > 0 {
			conn.SetReadDeadline(time.Time{})
		}

		if readErr != nil {
			log.Debugf("udp sniff read: %v", readErr)
			return readErr
		}

		info, sniffErr := quicdissector.SniffQUIC(dgram)
		if sniffErr == nil {
			clientDgram = dgram
			sniffing.PopulateQUICClientHello(dgram, info, ro)

			if info.ServerName != "" {
				port := "443"
				if _, p, err := net.SplitHostPort(dstAddr.String()); err == nil && p != "" {
					port = p
				}
				ro.Host = net.JoinHostPort(info.ServerName, port)
				routeHost = ro.Host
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

		conn = xnet.NewReadWriteConn(io.MultiReader(bytes.NewReader(dgram), conn), conn, conn)
	}

	var buf bytes.Buffer
	dialCtx := ictx.ContextWithRecorderObject(ictx.ContextWithBuffer(ctx, &buf), ro)
	if routeHost != "" {
		dialCtx = ictx.ContextWithRouteHost(dialCtx, routeHost)
	}
	cc, err := h.options.Router.Dial(dialCtx, dstAddr.Network(), dstAddr.String())
	ro.Route = buf.String()
	if err != nil {
		log.Error(err)
		return err
	}
	defer cc.Close()

	// QUIC ServerHello sniff from upstream response.
	if clientDgram != nil {
		if h.md.sniffingTimeout > 0 {
			cc.SetReadDeadline(time.Now().Add(h.md.sniffingTimeout))
		}

		sdgram := make([]byte, 8192)
		n, readErr := cc.Read(sdgram)

		if h.md.sniffingTimeout > 0 {
			cc.SetReadDeadline(time.Time{})
		}

		if readErr != nil {
			log.Debugf("udp server sniff read: %v", readErr)
		}
		if n > 0 {
			sdgram = sdgram[:n]
			if sh, shErr := quicdissector.SniffQUICServerHello(clientDgram, sdgram); shErr == nil {
				sniffing.PopulateQUICServerHello(sh, ro)
			}
			cc = xnet.NewReadWriteConn(io.MultiReader(bytes.NewReader(sdgram), cc), cc, cc)
		}
	}

	log = log.WithFields(map[string]any{"src": cc.LocalAddr().String(), "dst": cc.RemoteAddr().String()})
	ro.SrcAddr = cc.LocalAddr().String()
	ro.DstAddr = cc.RemoteAddr().String()

	session.Start(*ro)

	t := time.Now()
	log.Infof("%s <-> %s", conn.RemoteAddr(), dstAddr)
	// xnet.Transport(conn, cc)
	xnet.Pipe(ctx, conn, cc)
	log.WithFields(map[string]any{
		"duration": time.Since(t),
	}).Infof("%s >-< %s", conn.RemoteAddr(), dstAddr)

	return nil
}

func (h *redirectHandler) checkRateLimit(addr net.Addr) bool {
	if h.options.RateLimiter == nil {
		return true
	}
	host, _, _ := net.SplitHostPort(addr.String())
	if limiter := h.options.RateLimiter.Limiter(host); limiter != nil {
		return limiter.Allow(1)
	}

	return true
}

func (h *redirectHandler) Close() error { return h.sessionRecorder.Close() }
