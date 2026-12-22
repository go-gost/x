package redirect

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/handler"
	ictx "github.com/go-gost/x/internal/ctx"
	xlogger "github.com/go-gost/x/logger"
	mdata "github.com/go-gost/x/metadata"
)

var errStubDial = errors.New("dial failed")

type stubAddr struct {
	network string
	addr    string
}

func (a stubAddr) Network() string { return a.network }
func (a stubAddr) String() string  { return a.addr }

type stubConn struct {
	local  net.Addr
	remote net.Addr
	dgrams [][]byte
}

func (c *stubConn) Read(b []byte) (int, error) {
	if len(c.dgrams) == 0 {
		return 0, io.EOF
	}
	d := c.dgrams[0]
	c.dgrams = c.dgrams[1:]
	return copy(b, d), nil
}

func (c *stubConn) Write(b []byte) (int, error)      { return len(b), nil }
func (c *stubConn) Close() error                     { return nil }
func (c *stubConn) LocalAddr() net.Addr              { return c.local }
func (c *stubConn) RemoteAddr() net.Addr             { return c.remote }
func (c *stubConn) SetDeadline(time.Time) error      { return nil }
func (c *stubConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stubConn) SetWriteDeadline(time.Time) error { return nil }

type recordingRouter struct {
	addrs      []string
	routeHosts []string
}

func (r *recordingRouter) Options() *chain.RouterOptions { return nil }

func (r *recordingRouter) Dial(ctx context.Context, _ string, addr string, _ ...chain.DialOption) (net.Conn, error) {
	r.addrs = append(r.addrs, addr)
	r.routeHosts = append(r.routeHosts, ictx.RouteHostFromContext(ctx))
	return nil, errStubDial
}

func (r *recordingRouter) Bind(context.Context, string, string, ...chain.BindOption) (net.Listener, error) {
	return nil, errors.New("bind failed")
}

// A QUIC Initial names the host the flow must be routed by. The dial still
// targets the original destination IP, but the chain must see the sniffed
// host or a hostname whitelist cannot select the hop for UDP/QUIC.
func TestHandler_QUICSniffedHostIsRouteHost(t *testing.T) {
	// QUIC v1 Initial carrying a TLS ClientHello with SNI example.com.
	const packetHex = "cc00000001086f936b8de781045e0854deaa48651772be00407155a616bd1cd5c03b4dad3b8faf43694eb65083a311d645bfeac41cdf76fe5235c1ff5abee625d4008250be6ecf190fc486c522e94c1a28377e1e328a5ac8dccdaa3ac55d6af33f4480efa9e91b3663f396a1cba3a73382612009ba1774d9f64db73830fb8238dc1b272ab5adc7a175117b"
	dgram, err := hex.DecodeString(packetHex)
	if err != nil {
		t.Fatal(err)
	}

	router := &recordingRouter{}
	h := NewHandler(
		handler.RouterOption(router),
		handler.LoggerOption(xlogger.NewLogger()),
	)
	if err := h.Init(mdata.NewMetadata(map[string]any{
		"sniffing":         true,
		"sniffing.timeout": "1s",
	})); err != nil {
		t.Fatal(err)
	}

	conn := &stubConn{
		local:  stubAddr{network: "udp", addr: "203.0.113.9:443"},
		remote: stubAddr{network: "udp", addr: "192.0.2.10:50000"},
		dgrams: [][]byte{dgram},
	}
	if err := h.Handle(context.Background(), conn); !errors.Is(err, errStubDial) {
		t.Fatalf("Handle() error = %v, want %v", err, errStubDial)
	}
	if len(router.addrs) != 1 || router.addrs[0] != "203.0.113.9:443" {
		t.Fatalf("dial addresses = %v, want [203.0.113.9:443]", router.addrs)
	}
	if len(router.routeHosts) != 1 || router.routeHosts[0] != "example.com:443" {
		t.Fatalf("route hosts = %v, want [example.com:443]", router.routeHosts)
	}
}

// A datagram that yields no host leaves the dial address in charge, exactly as
// before: IP and CIDR rules still decide, and nothing is invented.
func TestHandler_NoSniffedHostLeavesRouteHostEmpty(t *testing.T) {
	router := &recordingRouter{}
	h := NewHandler(
		handler.RouterOption(router),
		handler.LoggerOption(xlogger.NewLogger()),
	)
	if err := h.Init(mdata.NewMetadata(map[string]any{
		"sniffing":         true,
		"sniffing.timeout": "1s",
	})); err != nil {
		t.Fatal(err)
	}

	conn := &stubConn{
		local:  stubAddr{network: "udp", addr: "203.0.113.9:443"},
		remote: stubAddr{network: "udp", addr: "192.0.2.10:50000"},
		dgrams: [][]byte{[]byte("not a quic initial")},
	}
	if err := h.Handle(context.Background(), conn); !errors.Is(err, errStubDial) {
		t.Fatalf("Handle() error = %v, want %v", err, errStubDial)
	}
	if len(router.routeHosts) != 1 || router.routeHosts[0] != "" {
		t.Fatalf("route hosts = %v, want [\"\"]", router.routeHosts)
	}
}
