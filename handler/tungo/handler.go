package tungo

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/go-gost/core/handler"
	"github.com/go-gost/core/limiter"
	"github.com/go-gost/core/limiter/traffic"
	md "github.com/go-gost/core/metadata"
	"github.com/go-gost/core/observer"
	"github.com/go-gost/core/recorder"
	xctx "github.com/go-gost/x/ctx"
	ictx "github.com/go-gost/x/internal/ctx"
	stats_util "github.com/go-gost/x/internal/util/stats"
	tun_util "github.com/go-gost/x/internal/util/tun"
	cache_limiter "github.com/go-gost/x/limiter/traffic/cache"
	xrecorder "github.com/go-gost/x/recorder"
	"github.com/go-gost/x/registry"
	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"github.com/xjasonlyu/tun2socks/v2/core/option"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func init() {
	registry.HandlerRegistry().Register("tungo", NewHandler)
}

type tungoHandler struct {
	options  handler.Options
	md       metadata
	stats    *stats_util.HandlerStats
	limiter  traffic.TrafficLimiter
	recorder recorder.RecorderObject
	// sessionRecorder reports a flow while it is still open when
	// recorder.period is set. It is shared by every flow this handler serves.
	sessionRecorder *xrecorder.SessionRecorder

	// mu guards the lifecycle fields below, which Close and Handle reach
	// concurrently. It is never held across stack.Wait or stack.Close.
	mu     sync.Mutex
	cancel context.CancelFunc
	stack  *stack.Stack
	closed bool
}

func NewHandler(opts ...handler.Option) handler.Handler {
	options := handler.Options{}
	for _, opt := range opts {
		opt(&options)
	}

	return &tungoHandler{
		options: options,
	}
}

func (h *tungoHandler) Init(md md.Metadata) (err error) {
	if err = h.parseMetadata(md); err != nil {
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	h.mu.Lock()
	h.cancel = cancel
	// Init starts a new lifecycle on this instance: clear the flag a previous
	// Close set, otherwise the next Handle would close its own stack at once.
	h.closed = false
	h.mu.Unlock()

	if h.options.Observer != nil {
		h.stats = stats_util.NewHandlerStats(h.options.Service, h.md.observerResetTraffic)
		go h.observeStats(ctx)
	}

	if h.options.Limiter != nil {
		h.limiter = cache_limiter.NewCachedTrafficLimiter(h.options.Limiter,
			cache_limiter.RefreshIntervalOption(h.md.limiterRefreshInterval),
			cache_limiter.CleanupIntervalOption(h.md.limiterCleanupInterval),
			cache_limiter.ScopeOption(limiter.ScopeClient),
		)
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

func (h *tungoHandler) Handle(ctx context.Context, conn net.Conn, opts ...handler.HandleOption) error {
	defer conn.Close()

	log := h.options.Logger

	var config *tun_util.Config
	if md := ictx.MetadataFromContext(ctx); md != nil {
		config, _ = md.Get("config").(*tun_util.Config)
	}
	if config == nil {
		err := errors.New("tun: wrong connection type")
		log.Error(err)
		return err
	}

	start := time.Now()
	log = log.WithFields(map[string]any{
		"remote": conn.RemoteAddr().String(),
		"local":  conn.LocalAddr().String(),
		"sid":    xctx.SidFromContext(ctx).String(),
	})

	log.Infof("%s <> %s", conn.RemoteAddr(), conn.LocalAddr())
	defer func() {
		log.WithFields(map[string]any{
			"duration": time.Since(start),
		}).Infof("%s >< %s", conn.RemoteAddr(), conn.LocalAddr())
	}()

	th := &transportHandler{
		service: h.options.Service,

		tcpQueue:   make(chan adapter.TCPConn),
		udpQueue:   make(chan adapter.UDPConn),
		udpTimeout: h.md.udpTimeout,
		procCancel: func() {},

		sniffing:                h.md.sniffing,
		sniffingUDP:             h.md.sniffingUDP,
		sniffingTimeout:         h.md.sniffingTimeout,
		sniffingResponseTimeout: h.md.sniffingResponseTimeout,
		sniffingFallback:        h.md.sniffingFallback,

		recorder:        h.recorder,
		sessionRecorder: h.sessionRecorder,
		stats:           h.stats,

		ipv6: h.md.ipv6,

		opts: &h.options,
	}

	th.ProcessAsync()
	defer th.Close()

	var cOpts []option.Option
	if h.md.tcpModerateReceiveBuffer {
		cOpts = append(cOpts, option.WithTCPModerateReceiveBuffer(h.md.tcpModerateReceiveBuffer))
	}
	if h.md.tcpSendBufferSize > 0 {
		cOpts = append(cOpts, option.WithTCPSendBufferSize(h.md.tcpSendBufferSize))
	}
	if h.md.tcpReceiveBufferSize > 0 {
		cOpts = append(cOpts, option.WithTCPReceiveBufferSize(h.md.tcpReceiveBufferSize))
	}

	stack, err := core.CreateStack(&core.Config{
		LinkEndpoint:     newEndpoint(conn, config.MTU, log),
		TransportHandler: th,
		MulticastGroups:  h.md.multicastGroups,
		Options:          cOpts,
	})
	if err != nil {
		return err
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		// Close ran while the stack was being created: this stack was never
		// published, so release it here instead of waiting on it forever.
		// stack.Close does not stop the link endpoint (see Close), so waiting is
		// only safe because this call owns conn: the deferred conn.Close below
		// releases the link endpoint's blocked read as soon as we return.
		stack.Close()
		return nil
	}
	h.stack = stack
	h.mu.Unlock()

	stack.Wait()

	return nil
}

// Close implements io.Closer interface.
//
// Close stops the stack, but gvisor's Stack.Close does not stop the link
// endpoint: the link endpoint has to be halted through its own mechanism, here
// by closing the device conn it reads from. Close therefore does not close the
// device, and Handle can stay parked in stack.Wait after Close has returned.
// The caller (the listener/service tearing the handler down) owns the device
// conn and must close it to unblock Handle.
func (h *tungoHandler) Close() error {
	h.mu.Lock()
	s := h.stack
	cancel := h.cancel
	h.stack = nil
	h.cancel = nil
	h.closed = true
	h.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if s != nil {
		s.Close()
	}
	return h.sessionRecorder.Close()
}

func (h *tungoHandler) observeStats(ctx context.Context) {
	if h.options.Observer == nil {
		return
	}

	var events []observer.Event

	ticker := time.NewTicker(h.md.observerPeriod)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			// Try to flush any buffered events from a previous failed attempt.
			if len(events) > 0 {
				if err := h.options.Observer.Observe(ctx, events); err != nil {
					continue
				}
			}

			// Collect and send fresh events.
			if evs := h.stats.Events(); len(evs) > 0 {
				if err := h.options.Observer.Observe(ctx, evs); err != nil {
					events = evs
					continue
				}
			}
			events = nil

		case <-ctx.Done():
			return
		}
	}
}
