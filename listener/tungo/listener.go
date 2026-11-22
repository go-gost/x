package tungo

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/go-gost/core/limiter"
	"github.com/go-gost/core/listener"
	"github.com/go-gost/core/logger"
	mdata "github.com/go-gost/core/metadata"
	"github.com/go-gost/core/router"
	ictx "github.com/go-gost/x/internal/ctx"
	traffic_limiter "github.com/go-gost/x/limiter/traffic"
	limiter_wrapper "github.com/go-gost/x/limiter/traffic/wrapper"
	mdx "github.com/go-gost/x/metadata"
	metrics "github.com/go-gost/x/metrics/wrapper"
	stats "github.com/go-gost/x/observer/stats/wrapper"
	"github.com/go-gost/x/registry"
)

func init() {
	registry.ListenerRegistry().Register("tungo", NewListener)
}

type tunListener struct {
	addr    net.Addr
	cqueue  chan net.Conn
	closed  chan struct{}
	active  net.Conn // wrapped conn currently accepted; closing it releases its device
	mu      sync.Mutex
	log     logger.Logger
	md      metadata
	options listener.Options
	routes  []*router.Route
}

func NewListener(opts ...listener.Option) listener.Listener {
	options := listener.Options{}
	for _, opt := range opts {
		opt(&options)
	}
	return &tunListener{
		log:     options.Logger,
		options: options,
	}
}

func (l *tunListener) Init(md mdata.Metadata) (err error) {
	if err = l.parseMetadata(md); err != nil {
		return
	}

	l.addr = &Addr{Name: l.options.Addr}

	l.cqueue = make(chan net.Conn, 1)
	l.closed = make(chan struct{})

	ctx, done := context.WithCancelCause(context.Background())
	go l.listenLoop(done)

	<-ctx.Done()
	if err := context.Cause(ctx); err != ctx.Err() {
		return err
	}

	return
}

func (l *tunListener) listenLoop(ready context.CancelCauseFunc) {
	for {
		select {
		case <-l.closed:
			return
		default:
		}

		ctx, cancel := context.WithCancel(context.Background())
		err := func() (err error) {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("panic in createTun: %v", r)
				}
			}()

			ifce, name, ip, err := l.createTun()
			if err != nil {
				if ifce != nil {
					ifce.Close()
				}
				return err
			}

			// The device name is not always resolvable to an interface: on
			// Android the device belongs to the host's VpnService, and the app
			// is not guaranteed to see it in the interface list. The device is
			// usable either way, so only the address report degrades.
			var addrs []net.Addr
			if itf, err := net.InterfaceByName(name); err != nil {
				l.log.Debugf("interface %s: %v", name, err)
			} else {
				addrs, _ = itf.Addrs()
			}
			l.log.Infof("name: %s, net: %s, mtu: %d, addrs: %s",
				name, ip, l.md.config.MTU, addrs)

			ctx = ictx.ContextWithMetadata(ctx, mdx.NewMetadata(map[string]any{
				"config": l.md.config,
			}))

			var c net.Conn
			c = &conn{
				ifce:   ifce,
				laddr:  l.addr,
				raddr:  &net.IPAddr{IP: ip},
				ctx:    ctx,
				cancel: cancel,
			}
			c = metrics.WrapConn(l.options.Service, c)
			c = stats.WrapConn(c, l.options.Stats)
			c = limiter_wrapper.WrapConn(
				c,
				l.options.TrafficLimiter,
				traffic_limiter.ServiceLimitKey,
				limiter.ScopeOption(limiter.ScopeService),
				limiter.ServiceOption(l.options.Service),
				limiter.NetworkOption(c.LocalAddr().Network()),
			)

			l.mu.Lock()
			l.active = c
			closed := l.isClosed()
			l.mu.Unlock()

			select {
			case l.cqueue <- c:
			case <-l.closed:
				// Close beat us to the queue: the conn is already being torn
				// down, so release its device instead of handing it out.
				closed = true
			}

			if closed {
				c.Close()
			}

			return nil
		}()
		if err != nil {
			l.log.Error(err)
			cancel()
		}

		ready(err)

		select {
		case <-ctx.Done():
		case <-l.closed:
			// Closing the accepted conn releases its device fd, which removes
			// the tun interface from the kernel, so a subsequent reload with
			// the same device name can recreate it instead of failing with
			// "device or resource busy" (gost#901).
			l.mu.Lock()
			if l.active != nil {
				l.active.Close()
				l.active = nil
			}
			l.mu.Unlock()
			return
		}

		time.Sleep(time.Second)
	}
}

func (l *tunListener) isClosed() bool {
	select {
	case <-l.closed:
		return true
	default:
		return false
	}
}

func (l *tunListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.cqueue:
		return conn, nil
	case <-l.closed:
	}

	return nil, listener.ErrClosed
}

func (l *tunListener) Addr() net.Addr {
	return l.addr
}

func (l *tunListener) Close() error {
	select {
	case <-l.closed:
		return net.ErrClosed
	default:
		close(l.closed)
	}

	// Close the accepted conn so its device is released even if the listen
	// loop is mid-iteration (e.g. blocked re-creating the device). conn.Close
	// is idempotent, so this is safe even when the handler closes it too.
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.active != nil {
		l.active.Close()
		l.active = nil
	}
	return nil
}

type Addr struct {
	Name string
}

func (a *Addr) Network() string {
	return "tun"
}

func (a *Addr) String() string {
	return a.Name
}
