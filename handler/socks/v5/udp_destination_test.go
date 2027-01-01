package v5

import (
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/connector"
	"github.com/go-gost/core/hosts"
	"github.com/go-gost/core/limiter"
	"github.com/go-gost/core/limiter/traffic"
	"github.com/go-gost/core/logger"
	"github.com/go-gost/core/observer/stats"
	"github.com/go-gost/gosocks5"
	xbypass "github.com/go-gost/x/bypass"
	xchain "github.com/go-gost/x/chain"
	"github.com/go-gost/x/connector/forward"
	udp_dialer "github.com/go-gost/x/dialer/udp"
	"github.com/go-gost/x/hop"
	xmetadata "github.com/go-gost/x/metadata"
	xstats "github.com/go-gost/x/observer/stats"
	"github.com/go-gost/x/recorder"
	"github.com/stretchr/testify/require"
)

const udpTestTimeout = 3 * time.Second

type udpTestRouter struct {
	chain.Router
	dial func(context.Context, string) (net.Conn, error)
}

func (r udpTestRouter) Dial(ctx context.Context, network, address string, _ ...chain.DialOption) (net.Conn, error) {
	return r.dial(ctx, address)
}

type udpTestAssociation struct {
	control net.Conn
	client  *net.UDPConn
	stats   xstats.Stats
	done    chan struct{}
}

func udpSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { c.Close() })
	return c
}

func startAssociation(t *testing.T, h *socks5Handler, md map[string]any, want uint8) *udpTestAssociation {
	t.Helper()
	require.NoError(t, h.parseMetadata(xmetadata.NewMetadata(md)))
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	control, err := net.DialTimeout("tcp4", ln.Addr().String(), udpTestTimeout)
	require.NoError(t, err)
	server, err := ln.Accept()
	require.NoError(t, err)
	a := &udpTestAssociation{control: control, done: make(chan struct{})}
	ctx := t.Context()
	go func() {
		defer close(a.done)
		defer server.Close()
		h.handleUDP(ctx, server, "udp", &recorder.HandlerRecorderObject{}, &a.stats, testLogger())
	}()
	t.Cleanup(func() { a.close(t) })
	require.NoError(t, control.SetReadDeadline(time.Now().Add(udpTestTimeout)))
	reply, err := gosocks5.ReadReply(control)
	require.NoError(t, err)
	require.Equal(t, want, reply.Rep)
	if want == gosocks5.Succeeded {
		addr, err := net.ResolveUDPAddr("udp4", reply.Addr.String())
		require.NoError(t, err)
		a.client, err = net.DialUDP("udp4", nil, addr)
		require.NoError(t, err)
		t.Cleanup(func() { a.client.Close() })
	}
	return a
}

func (a *udpTestAssociation) close(t *testing.T) {
	t.Helper()
	a.control.Close()
	select {
	case <-a.done:
	case <-time.After(udpTestTimeout):
		t.Fatal("association did not stop")
	}
}

func (a *udpTestAssociation) send(t *testing.T, target, data string) int {
	t.Helper()
	addr, err := gosocks5.NewAddr(target)
	require.NoError(t, err)
	var frame bytes.Buffer
	_, err = gosocks5.NewUDPDatagram(gosocks5.NewUDPHeader(0, 0, addr), []byte(data)).WriteTo(&frame)
	require.NoError(t, err)
	n, err := a.client.Write(frame.Bytes())
	require.NoError(t, err)
	return n
}

// Observe which socket actually got the datagram and which source address
// the client gets back, rather than inferring either from the dial arguments.
func (a *udpTestAssociation) exchange(t *testing.T, target string, receiver *net.UDPConn) string {
	t.Helper()
	a.send(t, target, target)
	buf := make([]byte, 1024)
	deadline := time.Now().Add(udpTestTimeout)
	require.NoError(t, receiver.SetDeadline(deadline))
	n, peer, err := receiver.ReadFromUDP(buf)
	require.NoError(t, err)
	require.Equal(t, target, string(buf[:n]))
	_, err = receiver.WriteToUDP(buf[:n], peer)
	require.NoError(t, err)
	require.NoError(t, a.client.SetReadDeadline(deadline))
	n, err = a.client.Read(buf)
	require.NoError(t, err)
	var reply gosocks5.UDPDatagram
	_, err = reply.ReadFrom(bytes.NewReader(buf[:n]))
	require.NoError(t, err)
	require.Equal(t, target, string(reply.Data))
	require.Equal(t, receiver.LocalAddr().String(), reply.Header.Addr.String())
	return peer.String()
}

type loopbackHosts struct{}

func (loopbackHosts) Lookup(context.Context, string, string, ...hosts.Option) ([]net.IP, bool) {
	return []net.IP{net.IPv4(127, 0, 0, 1)}, true
}

func TestUDPAssociationMixedDestinations(t *testing.T) {
	if logger.Default() == nil {
		logger.SetDefault(testLogger())
	}
	upstream, direct := udpSocket(t), udpSocket(t)
	port := strconv.Itoa(direct.LocalAddr().(*net.UDPAddr).Port)
	bp := xbypass.NewBypass(xbypass.WhitelistOption(true), xbypass.MatchersOption([]string{"a.test"}), xbypass.LoggerOption(testLogger()))
	defer bp.(io.Closer).Close()
	tr := xchain.NewTransport(udp_dialer.NewDialer(), forward.NewConnector(connector.LoggerOption(testLogger())))
	node := chain.NewNode("upstream", upstream.LocalAddr().String(), chain.TransportNodeOption(tr))
	c := xchain.NewChain("proxy")
	c.AddHop(hop.NewHop(hop.NodeOption(node), hop.BypassOption(bp)))
	r := xchain.NewRouter(chain.ChainRouterOption(c), chain.HostMapperRouterOption(loopbackHosts{}), chain.LoggerRouterOption(testLogger()))
	defer r.Close()
	for _, mode := range []string{"default", "destination"} {
		t.Run(mode, func(t *testing.T) {
			h := &socks5Handler{}
			h.options.Router = r
			md := map[string]any{"udp": true}
			if mode == "destination" {
				md["udp.routeByDestination"] = true
			}
			a := startAssociation(t, h, md, gosocks5.Succeeded)
			first := a.exchange(t, "a.test:"+port, upstream)
			if mode == "default" {
				require.Equal(t, first, a.exchange(t, "b.test:"+port, upstream))
			} else {
				a.exchange(t, "b.test:"+port, direct)
				require.NotEqual(t, first, a.exchange(t, "a.test:1", upstream))
			}
			require.Equal(t, first, a.exchange(t, "a.test:"+port, upstream))
		})
	}
}

func TestUDPAssociationStrictFailure(t *testing.T) {
	r := xchain.NewRouter(chain.ChainRouterOption(xchain.NewChainGroup().WithStrict(true)), chain.LoggerRouterOption(testLogger()))
	defer r.Close()
	h := &socks5Handler{}
	h.options.Router = r
	startAssociation(t, h, map[string]any{"udp": true}, gosocks5.Failure)

	denied, allowed := udpSocket(t), udpSocket(t)
	failed := make(chan error, 1)
	h = &socks5Handler{}
	h.options.Router = udpTestRouter{dial: func(ctx context.Context, dst string) (net.Conn, error) {
		if dst == allowed.LocalAddr().String() {
			return net.DialUDP("udp4", nil, allowed.LocalAddr().(*net.UDPAddr))
		}
		c, err := r.Dial(ctx, "udp", dst)
		failed <- err
		return c, err
	}}
	a := startAssociation(t, h, map[string]any{"udp": true, "udp.routeByDestination": true}, gosocks5.Succeeded)
	a.exchange(t, allowed.LocalAddr().String(), allowed)
	a.send(t, denied.LocalAddr().String(), "must not leak")
	select {
	case err := <-failed:
		require.ErrorIs(t, err, xchain.ErrEmptyRoute)
	case <-time.After(udpTestTimeout):
		t.Fatal("missing strict dial")
	}
	a.exchange(t, allowed.LocalAddr().String(), allowed)
	require.NoError(t, denied.SetReadDeadline(time.Now().Add(100*time.Millisecond)))
	_, _, err := denied.ReadFromUDP(make([]byte, 64))
	var netErr net.Error
	require.ErrorAs(t, err, &netErr)
	require.True(t, netErr.Timeout())
}

func TestUDPAssociationWriteFailureAndRetry(t *testing.T) {
	healthy, retry := udpSocket(t), udpSocket(t)
	var attempts atomic.Int32
	failed := make(chan *net.UDPConn, 1)
	h := &socks5Handler{}
	h.options.Router = udpTestRouter{dial: func(ctx context.Context, dst string) (net.Conn, error) {
		if dst == "healthy.test:53" {
			return net.DialUDP("udp4", nil, healthy.LocalAddr().(*net.UDPAddr))
		}
		c, err := net.DialUDP("udp4", nil, retry.LocalAddr().(*net.UDPAddr))
		if err == nil && attempts.Add(1) == 1 {
			c.SetWriteDeadline(time.Now().Add(-time.Second))
			failed <- c
		}
		return c, err
	}}
	a := startAssociation(t, h, map[string]any{"udp": true, "udp.routeByDestination": true}, gosocks5.Succeeded)
	peer := a.exchange(t, "healthy.test:53", healthy)
	a.send(t, "retry.test:53", "do not replay")
	select {
	case c := <-failed:
		require.Eventually(t, func() bool { return c.SetReadDeadline(time.Time{}) != nil }, udpTestTimeout, time.Millisecond)
	case <-time.After(udpTestTimeout):
		t.Fatal("missing initial dial")
	}
	require.Equal(t, peer, a.exchange(t, "healthy.test:53", healthy))
	a.exchange(t, "retry.test:53", retry)
	require.Equal(t, int32(2), attempts.Load())
}

func TestUDPAssociationPendingDialAndCapacity(t *testing.T) {
	receiver := udpSocket(t)
	started, stopped := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	h := &socks5Handler{}
	h.options.Router = udpTestRouter{dial: func(ctx context.Context, dst string) (net.Conn, error) {
		calls.Add(1)
		if dst == "slow.test:53" {
			close(started)
			<-ctx.Done()
			close(stopped)
			return nil, ctx.Err()
		}
		if dst != "[2001:db8::1]:443" {
			t.Errorf("unexpected destination %q", dst)
		}
		return net.DialUDP("udp4", nil, receiver.LocalAddr().(*net.UDPAddr))
	}}
	a := startAssociation(t, h, map[string]any{"udp": true, "udp.routeByDestination": true, "udp.maxDestinations": 2}, gosocks5.Succeeded)
	a.send(t, "slow.test:53", "first")
	select {
	case <-started:
	case <-time.After(udpTestTimeout):
		t.Fatal("missing slow dial")
	}
	for range 32 {
		a.send(t, "slow.test:53", "more")
	}
	peer := a.exchange(t, "[2001:db8::1]:443", receiver)
	a.send(t, "other.test:53", "at capacity")
	require.Equal(t, peer, a.exchange(t, "[2001:db8::1]:443", receiver))
	a.close(t)
	require.Equal(t, int32(2), calls.Load())
	select {
	case <-stopped:
	default:
		t.Fatal("association returned before canceling pending dial")
	}
}

func TestUDPAssociationExpiryAndClose(t *testing.T) {
	receiver := udpSocket(t)
	opened := make(chan *net.UDPConn, 2)
	h := &socks5Handler{}
	h.options.Router = udpTestRouter{dial: func(ctx context.Context, dst string) (net.Conn, error) {
		c, err := net.DialUDP("udp4", nil, receiver.LocalAddr().(*net.UDPAddr))
		opened <- c
		return c, err
	}}
	a := startAssociation(t, h, map[string]any{"udp": true, "udp.routeByDestination": true, "udp.maxDestinations": 1, "udp.idleTimeout": "100ms"}, gosocks5.Succeeded)
	a.exchange(t, "one.test:53", receiver)
	first := <-opened
	require.Eventually(t, func() bool { return first.SetDeadline(time.Time{}) != nil }, udpTestTimeout, 10*time.Millisecond)
	a.exchange(t, "two.test:53", receiver)
	second := <-opened
	a.close(t)
	require.ErrorIs(t, second.SetDeadline(time.Time{}), net.ErrClosed)
}

type udpTestLimiter struct {
	in, out atomic.Int32
}

func (l *udpTestLimiter) In(context.Context, string, ...limiter.Option) traffic.Limiter {
	if l.in.Add(1) == 1 {
		return l
	}
	return nil
}

func (*udpTestLimiter) Limit() int                    { return 1 }
func (*udpTestLimiter) Set(int)                       {}
func (*udpTestLimiter) Wait(context.Context, int) int { return 0 }

func (l *udpTestLimiter) Out(context.Context, string, ...limiter.Option) traffic.Limiter {
	l.out.Add(1)
	return nil
}

func TestUDPAssociationPolicyAndAccounting(t *testing.T) {
	receiver := udpSocket(t)
	lim := &udpTestLimiter{}
	h := &socks5Handler{limiter: lim}
	h.options.Bypass = xbypass.NewBypass(xbypass.MatchersOption([]string{"deny.test"}), xbypass.LoggerOption(testLogger()))
	defer h.options.Bypass.(io.Closer).Close()
	var calls atomic.Int32
	h.options.Router = udpTestRouter{dial: func(ctx context.Context, dst string) (net.Conn, error) {
		calls.Add(1)
		return net.DialUDP("udp4", nil, receiver.LocalAddr().(*net.UDPAddr))
	}}
	a := startAssociation(t, h, map[string]any{"udp": true, "udp.routeByDestination": true}, gosocks5.Succeeded)
	dropped := a.send(t, "limited.test:53", "rate limited")
	dropped += a.send(t, "deny.test:53", "blocked")
	addr := receiver.LocalAddr().String()
	a.exchange(t, addr, receiver)
	a.close(t)
	require.Equal(t, int32(1), calls.Load())
	require.Equal(t, int32(3), lim.in.Load())
	require.Equal(t, int32(1), lim.out.Load())
	const ipv4Header = 10
	require.EqualValues(t, dropped+ipv4Header+len(addr), a.stats.Get(stats.KindInputBytes))
	require.EqualValues(t, ipv4Header+len(addr), a.stats.Get(stats.KindOutputBytes))
}
