package redirect

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"sync"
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
	conn       net.Conn
}

func (r *recordingRouter) Options() *chain.RouterOptions { return nil }

func (r *recordingRouter) Dial(ctx context.Context, _ string, addr string, _ ...chain.DialOption) (net.Conn, error) {
	r.addrs = append(r.addrs, addr)
	r.routeHosts = append(r.routeHosts, ictx.RouteHostFromContext(ctx))
	if r.conn != nil {
		return r.conn, nil
	}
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

type capturedConn struct {
	mu               sync.Mutex
	written          [][]byte
	readDeadlineSets int
	closed           bool
}

func (c *capturedConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *capturedConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.written = append(c.written, append([]byte(nil), b...))
	return len(b), nil
}
func (c *capturedConn) Close() error        { c.closed = true; return nil }
func (c *capturedConn) LocalAddr() net.Addr { return stubAddr{network: "udp", addr: "192.0.2.1:40000"} }
func (c *capturedConn) RemoteAddr() net.Addr {
	return stubAddr{network: "udp", addr: "203.0.113.9:443"}
}
func (c *capturedConn) SetDeadline(time.Time) error { return nil }
func (c *capturedConn) SetReadDeadline(time.Time) error {
	c.mu.Lock()
	c.readDeadlineSets++
	c.mu.Unlock()
	return nil
}
func (c *capturedConn) SetWriteDeadline(time.Time) error { return nil }

// A ClientHello may span multiple QUIC Initial datagrams. The handler must
// reassemble them for sniffing, route by the host, and replay every datagram
// upstream byte-for-byte: the dissector decrypts headers in place.
func TestHandler_QUICMultiDatagramSniffAndReplay(t *testing.T) {
	const packet1Hex = "c200000001081122334455667788042233445500404077dea2ddaf1ddff2ddf14bc601845c562444729bf2a362c082c2ef3aed22732913a0edd29db8aaa163beea62de383eb7c012366e5de8114d107d195e60d2c2cb"
	const packet2Hex = "cb00000001081122334455667788042233445500404124de8edc81d177a6def2245003564c562a44729097db03adf2ae8a148e4d1e2938a0e8d69ebca9a263aeea67d8fb171fa35394f610a24f811d857a8bb4f8e5fafa"
	p1, err := hex.DecodeString(packet1Hex)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := hex.DecodeString(packet2Hex)
	if err != nil {
		t.Fatal(err)
	}

	upstream := &capturedConn{}
	router := &recordingRouter{conn: upstream}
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
		dgrams: [][]byte{p1, p2},
	}
	if err := h.Handle(context.Background(), conn); err != nil {
		t.Fatalf("Handle() error = %v", err)
	}
	if len(router.routeHosts) != 1 || router.routeHosts[0] != "example.com:443" {
		t.Fatalf("route hosts = %v, want [example.com:443]", router.routeHosts)
	}
	if len(upstream.written) != 2 {
		t.Fatalf("upstream received %d datagrams, want 2", len(upstream.written))
	}
	if !bytes.Equal(upstream.written[0], p1) || !bytes.Equal(upstream.written[1], p2) {
		t.Fatalf("upstream datagrams were modified or reordered: got lens (%d, %d), want (%d, %d)",
			len(upstream.written[0]), len(upstream.written[1]), len(p1), len(p2))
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

// Non-QUIC UDP traffic must not enter the QUIC ServerHello sniffing block
// (which would set a read deadline and stall waiting for an upstream reply
// before piping).
func TestHandler_NonQUICSkipsServerHelloSniff(t *testing.T) {
	upstream := &capturedConn{}
	router := &recordingRouter{conn: upstream}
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

	payload := []byte("not a quic initial")
	conn := &stubConn{
		local:  stubAddr{network: "udp", addr: "203.0.113.9:53"},
		remote: stubAddr{network: "udp", addr: "192.0.2.10:50000"},
		dgrams: [][]byte{payload},
	}
	if err := h.Handle(context.Background(), conn); err != nil {
		t.Fatalf("Handle() error = %v", err)
	}
	if upstream.readDeadlineSets != 0 {
		t.Fatalf("SetReadDeadline called %d times on upstream for non-QUIC UDP, want 0", upstream.readDeadlineSets)
	}
	if len(upstream.written) != 1 || !bytes.Equal(upstream.written[0], payload) {
		t.Fatalf("upstream datagrams = %q, want [%q]", upstream.written, payload)
	}
}

// A non-Initial QUIC long-header packet (or any parse failure that is not a
// truncated ClientHello) has no second datagram to wait for. The handler must
// stop sniffing at once instead of blocking for the sniff timeout.
type delayedSecondReadConn struct {
	stubConn
	first       []byte
	secondDelay time.Duration
	secondReads int
	firstServed bool
}

func (c *delayedSecondReadConn) Read(b []byte) (int, error) {
	if !c.firstServed {
		c.firstServed = true
		return copy(b, c.first), nil
	}
	c.secondReads++
	time.Sleep(c.secondDelay)
	return 0, io.EOF
}

func TestHandler_StopsWaitingWhenDatagramIsNotAnIncompleteQUICInitial(t *testing.T) {
	// QUIC v1 long header with type Handshake (bits 5-4 = 2): not an Initial.
	handshake := []byte{0xe0, 0x00, 0x00, 0x00, 0x01, 0x04, 0x11, 0x22, 0x33, 0x44}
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

	conn := &delayedSecondReadConn{
		stubConn: stubConn{
			local:  stubAddr{network: "udp", addr: "203.0.113.9:443"},
			remote: stubAddr{network: "udp", addr: "192.0.2.10:50000"},
		},
		first:       handshake,
		secondDelay: 300 * time.Millisecond,
	}
	start := time.Now()
	if err := h.Handle(context.Background(), conn); !errors.Is(err, errStubDial) {
		t.Fatalf("Handle() error = %v, want %v", err, errStubDial)
	}
	if elapsed := time.Since(start); elapsed > 150*time.Millisecond {
		t.Fatalf("Handle() waited %v for another datagram after a non-Initial packet", elapsed)
	}
	if conn.secondReads != 0 {
		t.Fatalf("handler read %d more datagrams after a non-Initial packet, want 0", conn.secondReads)
	}
}
