package chain_test

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/connector"
	"github.com/go-gost/core/dialer"
	"github.com/go-gost/core/metadata"
	xbypass "github.com/go-gost/x/bypass"
	xchain "github.com/go-gost/x/chain"
	"github.com/go-gost/x/hop"
	ictx "github.com/go-gost/x/internal/ctx"
	xlogger "github.com/go-gost/x/logger"
	"github.com/stretchr/testify/require"
)

// errNodeDial marks a dial that reached the hop's proxy node, so a test can
// tell "routed through the chain" from "dialed the destination directly".
var errNodeDial = errors.New("node dial failed")

// failDialer fails every dial, standing in for an unreachable proxy node.
type failDialer struct{}

func (d *failDialer) Init(md metadata.Metadata) error { return nil }
func (d *failDialer) Dial(ctx context.Context, addr string, opts ...dialer.DialOption) (net.Conn, error) {
	return nil, errNodeDial
}

// nopConnector forwards over the given connection without a proxy handshake.
type nopConnector struct{}

func (c *nopConnector) Init(md metadata.Metadata) error { return nil }
func (c *nopConnector) Connect(ctx context.Context, conn net.Conn, network, address string, opts ...connector.ConnectOption) (net.Conn, error) {
	return conn, nil
}

// A hostname rule on a hop must decide the flow even when the dialed address is
// only the resolved IP: a fallback that dials the IP after the proxy attempt
// failed must not fall out of the chain and reach the destination directly.
func TestFallbackRouteHostKeepsWhitelistedHop(t *testing.T) {
	bp := xbypass.NewBypass(
		xbypass.WhitelistOption(true),
		xbypass.MatchersOption([]string{"example.com"}),
		xbypass.LoggerOption(xlogger.Nop()),
	)
	defer bp.(io.Closer).Close()

	node := chain.NewNode("node-0", "127.0.0.1:1",
		chain.TransportNodeOption(xchain.NewTransport(&failDialer{}, &nopConnector{})))
	h := hop.NewHop(
		hop.NameOption("hop-0"),
		hop.NodeOption(node),
		hop.BypassOption(bp),
		hop.LoggerOption(xlogger.Nop()),
	)
	defer h.(io.Closer).Close()

	c := xchain.NewChain("test", xchain.LoggerChainOption(xlogger.Nop()))
	c.AddHop(h)
	r := xchain.NewRouter(chain.ChainRouterOption(c), chain.LoggerRouterOption(xlogger.Nop()))

	// The caller names the host it routed by; the whitelist must see it even
	// though the dialed address is only an IP.
	_, err := r.Dial(ictx.ContextWithRouteHost(context.Background(), "example.com:443"), "tcp", "127.0.0.1:2")
	require.ErrorIs(t, err, errNodeDial, "whitelisted host did not route through the hop")

	// Without a route host the whitelist cannot match: the hop is skipped and
	// the destination is dialed directly (today's behavior for unknown hosts).
	_, err = r.Dial(context.Background(), "tcp", "127.0.0.1:2")
	require.NotErrorIs(t, err, errNodeDial, "unrouted dial should not reach the hop")
}
