package chain

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/recorder"
	ictx "github.com/go-gost/x/internal/ctx"
	xlogger "github.com/go-gost/x/logger"
	"github.com/stretchr/testify/require"
)

// routeHostChainer records the host each route decision was made by and hands
// back a route that records the address it was asked to dial.
type routeHostChainer struct {
	hosts []string
	route chain.Route
}

func (c *routeHostChainer) Route(ctx context.Context, network, address string, opts ...chain.RouteOption) chain.Route {
	var options chain.RouteOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&options)
		}
	}
	c.hosts = append(c.hosts, options.Host)
	return c.route
}

// recordRoute is a route with no nodes: it reports the address the router
// asked it to dial and returns a conn that never talks to the network.
type recordRoute struct {
	dialed     []string
	routeHosts []string
}

func (r *recordRoute) Dial(ctx context.Context, network, address string, opts ...chain.DialOption) (net.Conn, error) {
	r.dialed = append(r.dialed, address)
	r.routeHosts = append(r.routeHosts, ictx.RouteHostFromContext(ctx))
	return &testConn{}, nil
}

func (r *recordRoute) Bind(ctx context.Context, network, address string, opts ...chain.BindOption) (net.Listener, error) {
	return nil, errors.New("bind unsupported")
}

func (r *recordRoute) Nodes() []*chain.Node { return nil }

// captureRecorder keeps every buffer the router records.
type captureRecorder struct {
	data []string
}

func (r *captureRecorder) Record(ctx context.Context, b []byte, opts ...recorder.RecordOption) error {
	r.data = append(r.data, string(b))
	return nil
}

func newRouteHostRouter(t *testing.T, c chain.Chainer, rec recorder.Recorder) *Router {
	t.Helper()
	var opts []chain.RouterOption
	opts = append(opts, chain.ChainRouterOption(c), chain.LoggerRouterOption(xlogger.Nop()))
	if rec != nil {
		opts = append(opts, chain.RecordersRouterOption(recorder.RecorderObject{
			Recorder: rec,
			Record:   recorder.RecorderServiceRouterDialAddress,
		}))
	}
	return NewRouter(opts...)
}

func TestRouterDialUsesRouteHost(t *testing.T) {
	rt := &recordRoute{}
	c := &routeHostChainer{route: rt}
	r := newRouteHostRouter(t, c, nil)

	conn, err := r.Dial(ictx.ContextWithRouteHost(context.Background(), "example.com:443"), "tcp", "203.0.113.9:443")
	require.NoError(t, err)
	conn.Close()

	require.Equal(t, []string{"203.0.113.9:443"}, rt.dialed, "the dialed address must stay the resolved IP")
	require.Equal(t, []string{"example.com:443"}, c.hosts, "the route must be decided by the caller's host")
}

func TestRouterDialRouteHostDefaultsToAddress(t *testing.T) {
	rt := &recordRoute{}
	c := &routeHostChainer{route: rt}
	r := newRouteHostRouter(t, c, nil)

	conn, err := r.Dial(context.Background(), "tcp", "203.0.113.9:443")
	require.NoError(t, err)
	conn.Close()

	require.Equal(t, []string{"203.0.113.9:443"}, rt.dialed)
	require.Equal(t, []string{"203.0.113.9:443"}, c.hosts, "without a route host the address decides")
}

func TestRouterDialRecordsRouteHost(t *testing.T) {
	rec := &captureRecorder{}
	r := newRouteHostRouter(t, &routeHostChainer{route: &recordRoute{}}, rec)

	conn, err := r.Dial(ictx.ContextWithRouteHost(context.Background(), "example.com:443"), "tcp", "203.0.113.9:443")
	require.NoError(t, err)
	conn.Close()

	require.Equal(t, []string{"example.com"}, rec.data, "the recorder must name what decided the route")
}

func TestRouterDialClearsRouteHostForDownstream(t *testing.T) {
	rt := &recordRoute{}
	c := &routeHostChainer{route: rt}
	r := newRouteHostRouter(t, c, nil)

	conn, err := r.Dial(ictx.ContextWithRouteHost(context.Background(), "example.com:443"), "tcp", "203.0.113.9:443")
	require.NoError(t, err)
	conn.Close()

	require.Equal(t, []string{"example.com:443"}, c.hosts, "outer route must be decided by the caller's host")
	require.Equal(t, []string{""}, rt.routeHosts, "downstream route.Dial must not inherit the outer route host")
}
