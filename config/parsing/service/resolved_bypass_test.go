package service

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/resolver"
	xbypass "github.com/go-gost/x/bypass"
	xchain "github.com/go-gost/x/chain"
	ictx "github.com/go-gost/x/internal/ctx"
	"github.com/go-gost/x/internal/net/udp"
	xlogger "github.com/go-gost/x/logger"
	"github.com/stretchr/testify/require"
)

type udpDomainAddr string

func (addr udpDomainAddr) Network() string { return "udp" }
func (addr udpDomainAddr) String() string  { return string(addr) }

type loopbackUDPResolver struct{ t *testing.T }

func (r loopbackUDPResolver) Resolve(ctx context.Context, network, host string, _ ...resolver.Option) ([]net.IP, error) {
	r.t.Helper()
	bp, _ := ictx.DialBypassFromContext(ctx)
	require.Nil(r.t, bp, "the service resolver must not inherit the destination bypass")
	require.Equal(r.t, "ip", network)
	require.Equal(r.t, "relay.test", host)
	return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
}

func TestResolvedBypassUDPRelay(t *testing.T) {
	ctx := context.Background()
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer receiver.Close()
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer sender.Close()
	_, port, err := net.SplitHostPort(receiver.LocalAddr().String())
	require.NoError(t, err)
	dst := udpDomainAddr(net.JoinHostPort("relay.test", port))
	router := xchain.NewRouter(
		chain.ResolverRouterOption(loopbackUDPResolver{t: t}),
		chain.LoggerRouterOption(xlogger.Nop()),
	)
	defer router.Close()
	bp := xbypass.NewBypass(xbypass.NetworkOption("udp"), xbypass.MatchersOption([]string{"127.0.0.0/8"}))
	defer bp.(interface{ Close() error }).Close()
	resolvedRouter := &resolvedBypassRouter{Router: router, bypass: bp, service: "test"}

	checked := udp.ResolvePacketConn(ctx, sender, resolvedRouter, nil)
	n, err := checked.WriteTo([]byte("denied"), dst)
	require.NoError(t, err)
	require.Zero(t, n)

	unchecked := udp.ResolvePacketConn(ctx, sender, router, nil)
	n, err = unchecked.WriteTo([]byte("allowed"), dst)
	require.NoError(t, err)
	require.Equal(t, len("allowed"), n)

	require.NoError(t, receiver.SetReadDeadline(time.Now().Add(time.Second)))
	buf := make([]byte, 32)
	n, _, err = receiver.ReadFromUDP(buf)
	require.NoError(t, err)
	require.Equal(t, "allowed", string(buf[:n]))
}
