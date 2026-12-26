package chain

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/dialer"
	"github.com/go-gost/core/hop"
	xbypass "github.com/go-gost/x/bypass"
	xlogger "github.com/go-gost/x/logger"
	"github.com/go-gost/x/registry"
	xrouting "github.com/go-gost/x/routing"
	xs "github.com/go-gost/x/selector"
	"github.com/stretchr/testify/require"
)

func strictTestHop(d *testDialer) *testHop {
	n := chain.NewNode("proxy", "127.0.0.1:8080", chain.TransportNodeOption(NewTransport(d, &plainConnector{})))
	return &testHop{selectFn: func(context.Context, ...hop.SelectOption) *chain.Node { return n }}
}

func TestStrictRejectsIncompleteRoutes(t *testing.T) {
	for _, missing := range []string{"first", "second", "after mux"} {
		t.Run(missing, func(t *testing.T) {
			c := NewChain("proxy")
			if missing != "first" {
				c.AddHop(strictTestHop(&testDialer{hasMux: true, multiplexVal: missing == "after mux", dialFn: func(context.Context, string, ...dialer.DialOption) (net.Conn, error) {
					t.Fatal("partial chain dialed")
					return nil, nil
				}}))
			}
			c.AddHop(&testHop{})
			g := NewChainGroup(c).WithStrict(true)
			r := NewRouter(chain.ChainRouterOption(g), chain.LoggerRouterOption(xlogger.Nop()), chain.RetriesRouterOption(2))
			defer r.Close()
			dest := "127.0.0.1:0"
			require.Nil(t, g.Route(t.Context(), "tcp", dest, chain.WithHostRouteOption(dest)))
			conn, err := r.Dial(t.Context(), "tcp", dest)
			require.Nil(t, conn)
			require.ErrorIs(t, err, ErrEmptyRoute)
			// Existing groups still allow a bypass to truncate the chain.
			require.NotNil(t, NewChainGroup(c).Route(t.Context(), "tcp", dest))
		})
	}
}

func TestStrictRetryPinsEntryButReselectsNodes(t *testing.T) {
	const host = "a.test:443"
	primary, other := &hostMatcher{host: host}, &hostMatcher{}
	dials, selections := 0, 0
	refused := errors.New("refused")
	proxy := NewChain("proxy")
	h := strictTestHop(&testDialer{dialFn: func(context.Context, string, ...dialer.DialOption) (net.Conn, error) {
		dials++
		// Simulate a rule refresh between attempts.
		primary.host, other.host = "", host
		return nil, refused
	}})
	proxy.AddHop(&testHop{selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
		selections++
		return h.Select(ctx, opts...)
	}})
	fallback := NewChain("other")
	fallback.AddHop(strictTestHop(&testDialer{}))
	g := NewChainGroup().WithStrict(true).WithGroupEntries(NewChainEntry(proxy, primary, nil), NewChainEntry(fallback, other, nil))
	r := NewRouter(chain.ChainRouterOption(g), chain.LoggerRouterOption(xlogger.Nop()), chain.RetriesRouterOption(2))
	defer r.Close()
	conn, err := r.Dial(t.Context(), "tcp", host)
	require.Nil(t, conn)
	require.ErrorIs(t, err, refused)
	require.Equal(t, 3, dials)
	require.Equal(t, 3, selections)
	conn, err = r.Dial(t.Context(), "tcp", host)
	require.NoError(t, err, "next dial must see refreshed rules")
	conn.Close()
}

func TestStrictProbeFilterNoCandidates(t *testing.T) {
	c := NewChain("proxy")
	c.AddHop(strictTestHop(&testDialer{}))
	a, b := NewChainEntry(c, nil, nil), NewChainEntry(c, nil, nil)
	a.Marker().Mark()
	b.Marker().Mark()
	g := NewChainGroup().WithStrict(true).WithGroupEntries(a, b).WithSelector(xs.NewSelector(xs.FIFOStrategy[chain.Chainer](), xs.FailFilter[chain.Chainer](1, time.Minute)))
	r := NewRouter(chain.ChainRouterOption(g), chain.LoggerRouterOption(xlogger.Nop()))
	defer r.Close()
	conn, err := r.Dial(t.Context(), "tcp", "127.0.0.1:0")
	require.Nil(t, conn)
	require.ErrorIs(t, err, ErrEmptyRoute)
	b.Marker().Reset()
	conn, err = r.Dial(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	conn.Close()
}

// Put the explicit direct entry first to ensure FIFO cannot mask an
// accidentally eligible direct route. The first list owns the intersection.
func TestStrictDomainSplit(t *testing.T) {
	reg := registry.BypassRegistry()
	for name, domain := range map[string]string{"strict-a": "a.test", "strict-b": "b.test"} {
		bp := xbypass.NewBypass(xbypass.WhitelistOption(true), xbypass.MatchersOption([]string{domain, "both.test"}))
		require.NoError(t, reg.Register(name, bp))
		defer reg.Unregister(name)
	}
	entry := func(name, rule string) *ChainEntry {
		m, err := xrouting.NewMatcher(rule)
		require.NoError(t, err)
		return NewChainEntry(NewChain(name), m, nil)
	}
	a := entry("proxy-a", `Bypass("strict-a")`)
	b := entry("proxy-b", `!Bypass("strict-a") && Bypass("strict-b")`)
	direct := entry("direct", `!(Bypass("strict-a") || Bypass("strict-b"))`)
	g := NewChainGroup().WithStrict(true).WithGroupEntries(direct, b, a)
	defer g.Close()
	selectFor := func(host string) chain.Chainer {
		return g.selectChain(t.Context(), "tcp", "127.0.0.1:443", chain.WithHostRouteOption(host+":443"))
	}
	require.Same(t, a, selectFor("a.test"))
	require.Same(t, b, selectFor("b.test"))
	require.Same(t, a, selectFor("both.test"))
	require.Same(t, direct, selectFor("outside.test"))
	reg.Unregister("strict-a")
	require.Nil(t, selectFor("a.test"))
	require.Nil(t, selectFor("both.test"))
}
