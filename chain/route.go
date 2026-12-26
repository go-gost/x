package chain

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/connector"
	"github.com/go-gost/core/logger"
	"github.com/go-gost/core/metrics"
	"github.com/go-gost/core/selector"
	xnet "github.com/go-gost/x/internal/net"
	"github.com/go-gost/x/internal/net/dialer"
	"github.com/go-gost/x/internal/net/udp"
	xmetrics "github.com/go-gost/x/metrics"
	xrecorder "github.com/go-gost/x/recorder"
)

var (
	// ErrEmptyRoute is returned when the configured chain produces a route
	// with no nodes.
	ErrEmptyRoute = errors.New("empty route")
)

// retryableHandshaker is implemented by errors that signal the enclosing
// chain hop may retry the handshake once (e.g. TLS ECH retry configs).
type retryableHandshaker interface {
	RetryableHandshake() bool
}

// isRetryableHandshake reports whether err (or any error it wraps) signals a
// retryable handshake failure.
func isRetryableHandshake(err error) bool {
	var e retryableHandshaker
	return errors.As(err, &e) && e.RetryableHandshake()
}

var (
	// DefaultRoute is a fallback route that dials the target directly
	// without going through any proxy nodes.
	DefaultRoute chain.Route = &defaultRoute{}
)

// defaultRoute dials the target directly without any proxy nodes.
type defaultRoute struct{}

func (*defaultRoute) Dial(ctx context.Context, network, address string, opts ...chain.DialOption) (net.Conn, error) {
	var options chain.DialOptions
	for _, opt := range opts {
		opt(&options)
	}

	netd := dialer.Dialer{
		Interface: options.Interface,
		Netns:     options.Netns,
		Log:       options.Logger,
	}
	if options.SockOpts != nil {
		netd.Mark = options.SockOpts.Mark
	}

	tStart := time.Now()
	conn, err := netd.Dial(ctx, network, address)
	RecordTargetHop(ctx, address, time.Since(tStart), err)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (*defaultRoute) Bind(ctx context.Context, network, address string, opts ...chain.BindOption) (net.Listener, error) {
	var options chain.BindOptions
	for _, opt := range opts {
		opt(&options)
	}

	switch network {
	case "tcp", "tcp4", "tcp6":
		lc := net.ListenConfig{}
		lc.SetMultipathTCP(false)
		return lc.Listen(context.Background(), network, address)
	case "udp", "udp4", "udp6":
		addr, err := net.ResolveUDPAddr(network, address)
		if err != nil {
			return nil, err
		}
		conn, err := net.ListenUDP(network, addr)
		if err != nil {
			return nil, err
		}
		logger := logger.Default().WithFields(map[string]any{
			"network": network,
			"address": address,
		})
		ln := udp.NewListener(conn, &udp.ListenConfig{
			Backlog:        options.Backlog,
			ReadQueueSize:  options.UDPDataQueueSize,
			ReadBufferSize: options.UDPDataBufferSize,
			TTL:            options.UDPConnTTL,
			Keepalive:      true,
			Logger:         logger,
		})
		return ln, err
	case "unix":
		addr, err := net.ResolveUnixAddr(network, address)
		if err != nil {
			return nil, err
		}
		return net.ListenUnix(network, addr)
	default:
		err := fmt.Errorf("network %s unsupported", network)
		return nil, err
	}
}

func (r *defaultRoute) Nodes() []*chain.Node {
	return nil
}

type RouteOptions struct {
	Chain chain.Chainer
}

type RouteOption func(*RouteOptions)

// ChainRouteOption sets the parent chain on a route, enabling error
// tracking and metrics for the chain.
func ChainRouteOption(c chain.Chainer) RouteOption {
	return func(o *RouteOptions) {
		o.Chain = c
	}
}

type chainRoute struct {
	incomplete bool // a hop returned no node, even if earlier hops succeeded
	nodes      []*chain.Node
	options    RouteOptions
}

// NewRoute creates a new route with the given options.
func NewRoute(opts ...RouteOption) *chainRoute {
	var options RouteOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&options)
		}
	}

	return &chainRoute{
		options: options,
	}
}

func (r *chainRoute) addNode(nodes ...*chain.Node) {
	r.nodes = append(r.nodes, nodes...)
}

func (r *chainRoute) Dial(ctx context.Context, network, address string, opts ...chain.DialOption) (net.Conn, error) {
	if len(r.Nodes()) == 0 {
		return DefaultRoute.Dial(ctx, network, address, opts...)
	}

	var options chain.DialOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&options)
		}
	}
	conn, err := r.connect(ctx, options.Logger)
	if err != nil {
		return nil, err
	}

	tStart := time.Now()
	cc, err := r.getNode(len(r.Nodes())-1).Options().Transport.Connect(ctx, conn, network, address)
	RecordTargetHop(ctx, address, time.Since(tStart), err)
	if err != nil {
		if conn != nil {
			conn.Close()
		}
		return nil, err
	}
	return cc, nil
}

func (r *chainRoute) Bind(ctx context.Context, network, address string, opts ...chain.BindOption) (net.Listener, error) {
	if len(r.Nodes()) == 0 {
		return DefaultRoute.Bind(ctx, network, address, opts...)
	}

	var options chain.BindOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&options)
		}
	}

	conn, err := r.connect(ctx, options.Logger)
	if err != nil {
		return nil, err
	}

	ln, err := r.getNode(len(r.Nodes())-1).Options().Transport.Bind(ctx,
		conn, network, address,
		connector.BacklogBindOption(options.Backlog),
		connector.MuxBindOption(options.Mux),
		connector.UDPConnTTLBindOption(options.UDPConnTTL),
		connector.UDPDataBufferSizeBindOption(options.UDPDataBufferSize),
		connector.UDPDataQueueSizeBindOption(options.UDPDataQueueSize),
	)
	if err != nil {
		conn.Close()
		return nil, err
	}

	return ln, nil
}

func (r *chainRoute) connect(ctx context.Context, logger logger.Logger) (conn net.Conn, err error) {
	resetPath(ctx, chainName(r.options.Chain))
	network := "ip"
	node := r.nodes[0]
	failedNode := node
	recordChainName(ctx, chainName(r.options.Chain))

	defer func() {
		if r.options.Chain != nil {
			var marker selector.Marker
			if m, ok := r.options.Chain.(selector.Markable); ok && m != nil {
				marker = m.Marker()
			}
			// chain error
			if err != nil {
				if marker != nil {
					marker.Mark()
				}
				r.recordChainError(failedNode)
				return
			}

			if marker != nil {
				marker.Reset()
			}
		}
	}()

	start := time.Now()
	addrs, err := xnet.ResolveAll(ctx, network, node.Addr, node.Options().Resolver, node.Options().HostMapper, logger)
	marker := node.Marker()
	if err != nil {
		ChainRecorded(chainName(r.options.Chain), 0, node.Name, time.Since(start), errResolve)
		recordPath(ctx, xrecorder.PathHop{Chain: chainName(r.options.Chain), Hop: 0, Node: node.Name, Addr: node.Addr, ConnectMs: hopMs(time.Since(start)), Err: "resolve"})
		if marker != nil {
			marker.Mark()
		}
		return
	}

	var cn net.Conn
	var dialedAddr string
	for _, addr := range orderCandidates(node.Addr, addrs) {
		if ctx.Err() != nil {
			err = ctx.Err()
			return
		}
		dialedAddr = addr
		for attempt := 0; ; attempt++ {
			if ctx.Err() != nil {
				err = ctx.Err()
				break
			}
			cc, derr := node.Options().Transport.Dial(ctx, addr)
			if derr != nil {
				err = derr
				// Dialers that complete the TLS handshake inside Dial (quic,
				// grpc, h3, ...) report ECH retries from Dial, not Handshake.
				if attempt == 0 && isRetryableHandshake(derr) {
					continue
				}
				ChainRecorded(chainName(r.options.Chain), 0, node.Name, time.Since(start), errDial)
				recordPath(ctx, xrecorder.PathHop{Chain: chainName(r.options.Chain), Hop: 0, Node: node.Name, Addr: addr, ConnectMs: hopMs(time.Since(start)), Err: "dial"})
				markAddrFailed(node.Addr, addr)
				break
			}
			hn, herr := node.Options().Transport.Handshake(ctx, cc)
			if herr == nil {
				markAddrOK(node.Addr, addr)
				cn, err = hn, nil
				break
			}
			cc.Close()
			err = herr
			if attempt == 0 && isRetryableHandshake(herr) {
				continue
			}
			ChainRecorded(chainName(r.options.Chain), 0, node.Name, time.Since(start), errHandshake)
			recordPath(ctx, xrecorder.PathHop{Chain: chainName(r.options.Chain), Hop: 0, Node: node.Name, Addr: addr, ConnectMs: hopMs(time.Since(start)), Err: "handshake"})
			markAddrFailed(node.Addr, addr)
			break
		}
		if err == nil {
			break
		}
	}
	if err != nil {
		if marker != nil {
			marker.Mark()
		}
		return
	}
	if marker != nil {
		marker.Reset()
	}

	r.observeNodeConnectDuration(node, time.Since(start))
	ChainRecorded(chainName(r.options.Chain), 0, node.Name, time.Since(start), nil)
	recordPath(ctx, xrecorder.PathHop{Chain: chainName(r.options.Chain), Hop: 0, Node: node.Name, Addr: dialedAddr, ConnectMs: hopMs(time.Since(start))})

	preNode := node
	var (
		addr string
		cc   net.Conn
	)
	for index := 1; index < len(r.nodes); index++ {
		node = r.nodes[index]
		failedNode = node
		start := time.Now()

		marker := node.Marker()
		addr, err = xnet.Resolve(ctx, network, node.Addr, node.Options().Resolver, node.Options().HostMapper, logger)
		if err != nil {
			ChainRecorded(chainName(r.options.Chain), index, node.Name, time.Since(start), errResolve)
			recordPath(ctx, xrecorder.PathHop{Chain: chainName(r.options.Chain), Hop: index, Node: node.Name, Addr: node.Addr, ConnectMs: hopMs(time.Since(start)), Err: "resolve"})
			cn.Close()
			if marker != nil {
				marker.Mark()
			}
			return
		}
		cc, err = preNode.Options().Transport.Connect(ctx, cn, "tcp", addr)
		if err != nil {
			ChainRecorded(chainName(r.options.Chain), index, node.Name, time.Since(start), errDial)
			recordPath(ctx, xrecorder.PathHop{Chain: chainName(r.options.Chain), Hop: index, Node: node.Name, Addr: addr, ConnectMs: hopMs(time.Since(start)), Err: "dial"})
			if cc != nil {
				cc.Close()
			}
			cn.Close()
			if marker != nil {
				marker.Mark()
			}
			return
		}
		var cc2 net.Conn
		cc2, err = node.Options().Transport.Handshake(ctx, cc)
		if err != nil {
			ChainRecorded(chainName(r.options.Chain), index, node.Name, time.Since(start), errHandshake)
			recordPath(ctx, xrecorder.PathHop{Chain: chainName(r.options.Chain), Hop: index, Node: node.Name, Addr: addr, ConnectMs: hopMs(time.Since(start)), Err: "handshake"})
			if cc2 != nil {
				cc2.Close()
			}
			cc.Close()
			cn.Close()
			if marker != nil {
				marker.Mark()
			}
			return
		}
		cc = cc2
		if marker != nil {
			marker.Reset()
		}

		r.observeNodeConnectDuration(node, time.Since(start))
		ChainRecorded(chainName(r.options.Chain), index, node.Name, time.Since(start), nil)
		recordPath(ctx, xrecorder.PathHop{Chain: chainName(r.options.Chain), Hop: index, Node: node.Name, Addr: addr, ConnectMs: hopMs(time.Since(start))})

		cn = cc
		preNode = node
	}

	conn = cn
	return
}

func (r *chainRoute) recordChainError(node *chain.Node) {
	if r.options.Chain == nil || node == nil {
		return
	}
	var name string
	if cn, _ := r.options.Chain.(chainNamer); cn != nil {
		name = cn.Name()
	}
	if v := xmetrics.GetCounter(xmetrics.MetricChainErrorsCounter,
		metrics.Labels{"chain": name, "node": node.Name}); v != nil {
		v.Inc()
	}
}

func (r *chainRoute) observeNodeConnectDuration(node *chain.Node, d time.Duration) {
	if r.options.Chain == nil || node == nil {
		return
	}
	var name string
	if cn, _ := r.options.Chain.(chainNamer); cn != nil {
		name = cn.Name()
	}
	if v := xmetrics.GetObserver(xmetrics.MetricNodeConnectDurationObserver,
		metrics.Labels{"chain": name, "node": node.Name}); v != nil {
		v.Observe(d.Seconds())
	}
}

func (r *chainRoute) getNode(index int) *chain.Node {
	if r == nil || len(r.Nodes()) == 0 || index < 0 || index >= len(r.Nodes()) {
		return nil
	}
	return r.nodes[index]
}

func (r *chainRoute) Nodes() []*chain.Node {
	if r != nil {
		return r.nodes
	}
	return nil
}
