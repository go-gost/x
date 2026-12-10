package tungo

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/handler"
	dissector "github.com/go-gost/tls-dissector"
	ictx "github.com/go-gost/x/internal/ctx"
	xlogger "github.com/go-gost/x/logger"
	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

var errTungoDial = errors.New("dial failed")

type tungoDialCall struct{ addr, routeHost string }

type tungoRouteHostRouter struct{ calls []tungoDialCall }

func (r *tungoRouteHostRouter) Options() *chain.RouterOptions { return nil }
func (r *tungoRouteHostRouter) Dial(ctx context.Context, _ string, addr string, _ ...chain.DialOption) (net.Conn, error) {
	r.calls = append(r.calls, tungoDialCall{addr: addr, routeHost: ictx.RouteHostFromContext(ctx)})
	return nil, errTungoDial
}
func (r *tungoRouteHostRouter) Bind(context.Context, string, string, ...chain.BindOption) (net.Listener, error) {
	return nil, errors.New("bind failed")
}

// fakeTCPConn is a tun2socks endpoint backed by a pipe.
type fakeTCPConn struct {
	net.Conn
	id *stack.TransportEndpointID
}

func (c *fakeTCPConn) ID() *stack.TransportEndpointID { return c.id }

var _ adapter.TCPConn = (*fakeTCPConn)(nil)

// tlsClientHello builds a TLS ClientHello carrying SNI name.
func tlsClientHello(t *testing.T, name string) []byte {
	t.Helper()
	msg := &dissector.ClientHelloMsg{
		Version:            dissector.VersionTLS12,
		CipherSuites:       []uint16{0x002f},
		CompressionMethods: []uint8{0},
		Extensions: []dissector.Extension{
			&dissector.ServerNameExtension{NameType: 0, Name: name},
		},
	}
	handshake, err := msg.Encode()
	if err != nil {
		t.Fatal(err)
	}
	rec := &dissector.Record{
		Type:    dissector.Handshake,
		Version: dissector.VersionTLS12,
		Opaque:  handshake,
	}
	var buf bytes.Buffer
	if _, err := rec.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// The tun entrypoint sniffs the same way the redirect handler does: a fallback
// dial that targets the destination IP must still be routed by the sniffed
// host, or a hostname rule turns into a direct connection.
func TestHandleTCPConnFallbackKeepsRouteHost(t *testing.T) {
	router := &tungoRouteHostRouter{}
	h := &transportHandler{
		sniffing:         true,
		sniffingTimeout:  time.Second,
		sniffingFallback: true,
		opts: &handler.Options{
			Router:  router,
			Logger:  xlogger.Nop(),
			Service: "test",
		},
	}

	device, client := net.Pipe()
	defer client.Close()
	conn := &fakeTCPConn{
		Conn: device,
		id: &stack.TransportEndpointID{
			LocalAddress:  tcpip.AddrFromSlice(net.IPv4(10, 0, 0, 2).To4()),
			LocalPort:     443,
			RemoteAddress: tcpip.AddrFromSlice(net.IPv4(10, 0, 0, 3).To4()),
			RemotePort:    51234,
		},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		h.handleTCPConn(conn)
	}()

	if _, err := client.Write(tlsClientHello(t, "example.com")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handleTCPConn did not return")
	}

	calls := router.calls
	if len(calls) != 2 {
		t.Fatalf("got %d dials %v, want 2: sniffed host and its fallback", len(calls), calls)
	}
	if host, _, _ := net.SplitHostPort(calls[0].addr); host != "example.com" {
		t.Fatalf("first dial went to %q, want the sniffed host", calls[0].addr)
	}
	if host, _, _ := net.SplitHostPort(calls[1].addr); host != "10.0.0.2" {
		t.Fatalf("fallback dial went to %q, want the destination IP", calls[1].addr)
	}
	if host, _, _ := net.SplitHostPort(calls[1].routeHost); host != "example.com" {
		t.Fatalf("fallback dial routed by %q, want example.com", calls[1].routeHost)
	}
}
