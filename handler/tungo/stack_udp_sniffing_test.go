package tungo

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
	"github.com/miekg/dns"
	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type fakeUDPConn struct {
	id *stack.TransportEndpointID

	mu               sync.Mutex
	incoming         [][]byte
	written          [][]byte
	readDeadlineSets int
	readDeadline     time.Time
	blockOnEmpty     bool
	closeOnce        sync.Once
	closed           chan struct{}
}

var _ adapter.UDPConn = (*fakeUDPConn)(nil)

func (c *fakeUDPConn) ID() *stack.TransportEndpointID { return c.id }

func (c *fakeUDPConn) Read(b []byte) (int, error) {
	for {
		c.mu.Lock()
		if len(c.incoming) > 0 {
			d := c.incoming[0]
			c.incoming = c.incoming[1:]
			c.mu.Unlock()
			return copy(b, d), nil
		}
		if !c.blockOnEmpty {
			c.mu.Unlock()
			return 0, io.EOF
		}
		deadline := c.readDeadline
		c.mu.Unlock()

		if deadline.IsZero() {
			select {
			case <-c.closed:
				return 0, io.EOF
			case <-time.After(10 * time.Millisecond):
				continue
			}
		}
		timer := time.NewTimer(time.Until(deadline))
		select {
		case <-c.closed:
			timer.Stop()
			return 0, io.EOF
		case <-timer.C:
			return 0, timeoutError{}
		}
	}
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func (c *fakeUDPConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.written = append(c.written, append([]byte(nil), b...))
	return len(b), nil
}

func (c *fakeUDPConn) Close() error {
	c.closeOnce.Do(func() {
		if c.closed != nil {
			close(c.closed)
		}
	})
	return nil
}
func (c *fakeUDPConn) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 443} }
func (c *fakeUDPConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(10, 0, 0, 3), Port: 51234}
}
func (c *fakeUDPConn) SetDeadline(time.Time) error      { return nil }
func (c *fakeUDPConn) SetWriteDeadline(time.Time) error { return nil }
func (c *fakeUDPConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadlineSets++
	c.readDeadline = t
	c.mu.Unlock()
	return nil
}
func (c *fakeUDPConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, io.EOF }
func (c *fakeUDPConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	return c.Write(b)
}

type udpCapturedConn struct {
	mu        sync.Mutex
	written   [][]byte
	deadlines []time.Time
	incoming  [][]byte
}

func (c *udpCapturedConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.incoming) == 0 {
		return 0, io.EOF
	}
	d := c.incoming[0]
	c.incoming = c.incoming[1:]
	return copy(b, d), nil
}
func (c *udpCapturedConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.written = append(c.written, append([]byte(nil), b...))
	return len(b), nil
}
func (c *udpCapturedConn) Close() error { return nil }
func (c *udpCapturedConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 40000}
}
func (c *udpCapturedConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 443}
}
func (c *udpCapturedConn) SetDeadline(time.Time) error      { return nil }
func (c *udpCapturedConn) SetWriteDeadline(time.Time) error { return nil }
func (c *udpCapturedConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadlines = append(c.deadlines, t)
	c.mu.Unlock()
	return nil
}

type udpTestRouter struct {
	calls     []tungoDialCall
	conn      net.Conn
	failFirst bool
}

func (r *udpTestRouter) Options() *chain.RouterOptions { return nil }
func (r *udpTestRouter) Dial(ctx context.Context, _ string, addr string, _ ...chain.DialOption) (net.Conn, error) {
	r.calls = append(r.calls, tungoDialCall{addr: addr, routeHost: ictx.RouteHostFromContext(ctx)})
	if r.failFirst && len(r.calls) == 1 {
		return nil, errTungoDial
	}
	if r.conn != nil {
		return r.conn, nil
	}
	return nil, errTungoDial
}
func (r *udpTestRouter) Bind(context.Context, string, string, ...chain.BindOption) (net.Listener, error) {
	return nil, errors.New("bind failed")
}

func udpTestID() *stack.TransportEndpointID {
	return &stack.TransportEndpointID{
		LocalAddress:  tcpip.AddrFromSlice(net.IPv4(10, 0, 0, 2).To4()),
		LocalPort:     443,
		RemoteAddress: tcpip.AddrFromSlice(net.IPv4(10, 0, 0, 3).To4()),
		RemotePort:    51234,
	}
}

// A QUIC Initial names the host a UDP flow must be routed by. The dial uses
// the sniffed host so a relay-backed chain can decide by name at its far end
// too, not only by the destination IP the packet happened to carry.
func TestHandleUDPConnQUICSniffedHostIsRouteHost(t *testing.T) {
	// QUIC v1 Initial carrying a TLS ClientHello with SNI example.com.
	const packetHex = "cc00000001086f936b8de781045e0854deaa48651772be00407155a616bd1cd5c03b4dad3b8faf43694eb65083a311d645bfeac41cdf76fe5235c1ff5abee625d4008250be6ecf190fc486c522e94c1a28377e1e328a5ac8dccdaa3ac55d6af33f4480efa9e91b3663f396a1cba3a73382612009ba1774d9f64db73830fb8238dc1b272ab5adc7a175117b"
	dgram, err := hex.DecodeString(packetHex)
	if err != nil {
		t.Fatal(err)
	}

	router := &udpTestRouter{}
	h := &transportHandler{
		sniffingUDP:     true,
		sniffingTimeout: time.Second,
		opts:            &handler.Options{Router: router, Logger: xlogger.Nop(), Service: "test"},
	}
	conn := &fakeUDPConn{id: udpTestID(), incoming: [][]byte{dgram}}
	h.handleUDPConn(conn)

	if len(router.calls) != 1 {
		t.Fatalf("got %d dials %v, want 1", len(router.calls), router.calls)
	}
	if router.calls[0].addr != "example.com:443" {
		t.Fatalf("dial went to %q, want the sniffed host", router.calls[0].addr)
	}
	if router.calls[0].routeHost != "example.com:443" {
		t.Fatalf("dial routed by %q, want example.com:443", router.calls[0].routeHost)
	}
}

// When dialing the sniffed host fails and sniffing.fallback is on, the handler
// must retry the destination IP while still routing by the sniffed host.
func TestHandleUDPConnQUICHostDialFallbackKeepsRouteHost(t *testing.T) {
	// QUIC v1 Initial carrying a TLS ClientHello with SNI example.com.
	const packetHex = "cc00000001086f936b8de781045e0854deaa48651772be00407155a616bd1cd5c03b4dad3b8faf43694eb65083a311d645bfeac41cdf76fe5235c1ff5abee625d4008250be6ecf190fc486c522e94c1a28377e1e328a5ac8dccdaa3ac55d6af33f4480efa9e91b3663f396a1cba3a73382612009ba1774d9f64db73830fb8238dc1b272ab5adc7a175117b"
	dgram, err := hex.DecodeString(packetHex)
	if err != nil {
		t.Fatal(err)
	}

	upstream := &udpCapturedConn{}
	router := &udpTestRouter{conn: upstream, failFirst: true}
	h := &transportHandler{
		sniffing:         true,
		sniffingUDP:      true,
		sniffingTimeout:  time.Second,
		sniffingFallback: true,
		udpTimeout:       100 * time.Millisecond,
		opts:             &handler.Options{Router: router, Logger: xlogger.Nop(), Service: "test"},
	}
	conn := &fakeUDPConn{id: udpTestID(), incoming: [][]byte{dgram}}
	h.handleUDPConn(conn)

	if len(router.calls) != 2 {
		t.Fatalf("got %d dials %v, want host then fallback IP", len(router.calls), router.calls)
	}
	if router.calls[0].addr != "example.com:443" {
		t.Fatalf("first dial went to %q, want the sniffed host", router.calls[0].addr)
	}
	if router.calls[1].addr != "10.0.0.2:443" {
		t.Fatalf("fallback dial went to %q, want the destination IP", router.calls[1].addr)
	}
	if router.calls[1].routeHost != "example.com:443" {
		t.Fatalf("fallback dial routed by %q, want example.com:443", router.calls[1].routeHost)
	}
}

// A ClientHello may span multiple QUIC Initial datagrams. The handler must
// reassemble them for sniffing, route by the host, and replay every datagram
// upstream byte-for-byte: the dissector decrypts headers in place.
func TestHandleUDPConnQUICMultiDatagramSniffAndReplay(t *testing.T) {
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

	upstream := &udpCapturedConn{}
	router := &udpTestRouter{conn: upstream}
	h := &transportHandler{
		sniffing:        true,
		sniffingUDP:     true,
		sniffingTimeout: time.Second,
		udpTimeout:      100 * time.Millisecond,
		opts:            &handler.Options{Router: router, Logger: xlogger.Nop(), Service: "test"},
	}
	conn := &fakeUDPConn{id: udpTestID(), incoming: [][]byte{p1, p2}}
	h.handleUDPConn(conn)

	if len(router.calls) != 1 || router.calls[0].routeHost != "example.com:443" {
		t.Fatalf("dials = %v, want route host example.com:443", router.calls)
	}
	upstream.mu.Lock()
	written := upstream.written
	upstream.mu.Unlock()
	if len(written) != 2 {
		t.Fatalf("upstream received %d datagrams, want 2", len(written))
	}
	if !bytes.Equal(written[0], p1) || !bytes.Equal(written[1], p2) {
		t.Fatalf("upstream datagrams were modified or reordered: got lens (%d, %d), want (%d, %d)",
			len(written[0]), len(written[1]), len(p1), len(p2))
	}
}

// A datagram that yields no host leaves the dial address in charge: IP and
// CIDR rules still decide, and non-QUIC traffic is forwarded unchanged.
func TestHandleUDPConnNoSniffedHostLeavesRouteHostEmpty(t *testing.T) {
	upstream := &udpCapturedConn{}
	router := &udpTestRouter{conn: upstream}
	h := &transportHandler{
		sniffing:        true,
		sniffingUDP:     true,
		sniffingTimeout: time.Hour,
		udpTimeout:      100 * time.Millisecond,
		opts:            &handler.Options{Router: router, Logger: xlogger.Nop(), Service: "test"},
	}
	payload := []byte("not a quic initial")
	conn := &fakeUDPConn{id: udpTestID(), incoming: [][]byte{payload}}
	h.handleUDPConn(conn)

	if len(router.calls) != 1 {
		t.Fatalf("got %d dials %v, want 1", len(router.calls), router.calls)
	}
	if router.calls[0].routeHost != "" {
		t.Fatalf("dial routed by %q, want empty", router.calls[0].routeHost)
	}
	upstream.mu.Lock()
	written := upstream.written
	deadlines := append([]time.Time(nil), upstream.deadlines...)
	upstream.mu.Unlock()
	if len(written) != 1 || !bytes.Equal(written[0], payload) {
		t.Fatalf("upstream datagrams = %q, want [%q]", written, payload)
	}
	// The pipe sets its own short read deadlines; a ServerHello sniff would set
	// a deadline of sniffingTimeout (an hour) on the upstream.
	for _, d := range deadlines {
		if time.Until(d) > time.Minute {
			t.Fatalf("upstream got a sniffing deadline %v for non-QUIC UDP", time.Until(d))
		}
	}
}

// UDP sniffing is opt-in through sniffing.udp: sniffing alone drives the TCP
// HTTP/TLS sniffer and must not start reading UDP datagrams before dialing.
func TestHandleUDPConnSniffingAloneDoesNotSniffUDP(t *testing.T) {
	// QUIC v1 Initial carrying a TLS ClientHello with SNI example.com.
	const packetHex = "cc00000001086f936b8de781045e0854deaa48651772be00407155a616bd1cd5c03b4dad3b8faf43694eb65083a311d645bfeac41cdf76fe5235c1ff5abee625d4008250be6ecf190fc486c522e94c1a28377e1e328a5ac8dccdaa3ac55d6af33f4480efa9e91b3663f396a1cba3a73382612009ba1774d9f64db73830fb8238dc1b272ab5adc7a175117b"
	dgram, err := hex.DecodeString(packetHex)
	if err != nil {
		t.Fatal(err)
	}

	upstream := &udpCapturedConn{}
	router := &udpTestRouter{conn: upstream}
	h := &transportHandler{
		sniffing:        true,
		sniffingTimeout: time.Second,
		udpTimeout:      100 * time.Millisecond,
		opts:            &handler.Options{Router: router, Logger: xlogger.Nop(), Service: "test"},
	}
	conn := &fakeUDPConn{id: udpTestID(), incoming: [][]byte{dgram}}
	h.handleUDPConn(conn)

	if len(router.calls) != 1 {
		t.Fatalf("got %d dials %v, want 1", len(router.calls), router.calls)
	}
	if router.calls[0].routeHost != "" {
		t.Fatalf("dial routed by %q, want empty when sniffing.udp is off", router.calls[0].routeHost)
	}
	upstream.mu.Lock()
	written := upstream.written
	upstream.mu.Unlock()
	if len(written) != 1 || !bytes.Equal(written[0], dgram) {
		t.Fatalf("upstream datagrams = %q, want the original datagram", written)
	}
}

// The first upstream response read for QUIC ServerHello sniffing must reach
// the client byte-for-byte, not be consumed by the sniffer.
func TestHandleUDPConnQUICServerHelloDatagramIsDelivered(t *testing.T) {
	// QUIC v1 Initial carrying a TLS ClientHello with SNI example.com.
	const packetHex = "cc00000001086f936b8de781045e0854deaa48651772be00407155a616bd1cd5c03b4dad3b8faf43694eb65083a311d645bfeac41cdf76fe5235c1ff5abee625d4008250be6ecf190fc486c522e94c1a28377e1e328a5ac8dccdaa3ac55d6af33f4480efa9e91b3663f396a1cba3a73382612009ba1774d9f64db73830fb8238dc1b272ab5adc7a175117b"
	clientDgram, err := hex.DecodeString(packetHex)
	if err != nil {
		t.Fatal(err)
	}
	serverDgram := []byte("opaque server datagram")

	upstream := &udpCapturedConn{incoming: [][]byte{serverDgram}}
	router := &udpTestRouter{conn: upstream}
	h := &transportHandler{
		sniffing:        true,
		sniffingUDP:     true,
		sniffingTimeout: 100 * time.Millisecond,
		udpTimeout:      100 * time.Millisecond,
		opts:            &handler.Options{Router: router, Logger: xlogger.Nop(), Service: "test"},
	}
	conn := &fakeUDPConn{id: udpTestID(), incoming: [][]byte{clientDgram}}
	h.handleUDPConn(conn)

	conn.mu.Lock()
	written := conn.written
	conn.mu.Unlock()
	if len(written) != 1 || !bytes.Equal(written[0], serverDgram) {
		t.Fatalf("client datagrams = %q, want [%q]", written, serverDgram)
	}
}

// A DNS query consumed for sniffing must still complete as a single DNS
// exchange: the request goes upstream, one response comes back to the client,
// and the session ends without waiting out the UDP session timeout.
func TestHandleUDPConnDNSDoesNotWaitForSessionTimeout(t *testing.T) {
	query := new(dns.Msg)
	query.SetQuestion("example.com.", dns.TypeA)
	query.Id = 0x1234
	req, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	reply := new(dns.Msg)
	reply.SetReply(query)
	reply.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(203, 0, 113, 10),
		},
	}
	resp, err := reply.Pack()
	if err != nil {
		t.Fatal(err)
	}

	upstream := &udpCapturedConn{incoming: [][]byte{resp}}
	router := &udpTestRouter{conn: upstream}
	h := &transportHandler{
		sniffing:        true,
		sniffingUDP:     true,
		sniffingTimeout: time.Second,
		udpTimeout:      2 * time.Second,
		opts:            &handler.Options{Router: router, Logger: xlogger.Nop(), Service: "test"},
	}
	conn := &fakeUDPConn{
		id:           udpTestID(),
		incoming:     [][]byte{req},
		blockOnEmpty: true,
		closed:       make(chan struct{}),
	}
	start := time.Now()
	h.handleUDPConn(conn)
	elapsed := time.Since(start)

	if elapsed > time.Second {
		t.Fatalf("handleUDPConn took %v, want a single DNS response, not the UDP session timeout", elapsed)
	}
	upstream.mu.Lock()
	written := upstream.written
	upstream.mu.Unlock()
	if len(written) != 1 || !bytes.Equal(written[0], req) {
		t.Fatalf("upstream datagrams = %q, want the DNS query", written)
	}
	conn.mu.Lock()
	connWritten := conn.written
	conn.mu.Unlock()
	if len(connWritten) != 1 || !bytes.Equal(connWritten[0], resp) {
		t.Fatalf("client datagrams = %q, want the DNS response", connWritten)
	}
}
