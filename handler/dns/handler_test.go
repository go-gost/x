package dns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-gost/core/bypass"
	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/handler"
	"github.com/go-gost/core/hop"
	"github.com/go-gost/core/hosts"
	"github.com/go-gost/core/limiter/rate"
	"github.com/go-gost/core/logger"
	resolver_util "github.com/go-gost/x/internal/util/resolver"
	xlogger "github.com/go-gost/x/logger"
	xmd "github.com/go-gost/x/metadata"
	xrecorder "github.com/go-gost/x/recorder"
	"github.com/go-gost/x/resolver/exchanger"
	"github.com/miekg/dns"
)

// ---------------------------------------------------------------------------
// Mocks
// ---------------------------------------------------------------------------

type mockExchanger struct {
	exchangeFn func(ctx context.Context, msg []byte) ([]byte, error)
	addr       string
}

func (m *mockExchanger) Exchange(ctx context.Context, msg []byte) ([]byte, error) {
	if m.exchangeFn != nil {
		return m.exchangeFn(ctx, msg)
	}
	return nil, nil
}

func (m *mockExchanger) String() string { return m.addr }

// mockHop implements hop.Hop and hop.NodeList.
type mockHop struct {
	selectFn func(ctx context.Context, opts ...hop.SelectOption) *chain.Node
	nodes    []*chain.Node
}

func (m *mockHop) Select(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
	if m.selectFn != nil {
		return m.selectFn(ctx, opts...)
	}
	return nil
}

func (m *mockHop) Nodes() []*chain.Node { return m.nodes }

type mockHostMapper struct {
	lookupFn func(ctx context.Context, network, host string) ([]net.IP, bool)
}

func (m *mockHostMapper) Lookup(ctx context.Context, network, host string, opts ...hosts.Option) ([]net.IP, bool) {
	if m.lookupFn != nil {
		return m.lookupFn(ctx, network, host)
	}
	return nil, false
}

type mockBypass struct {
	containsFn func(ctx context.Context, network, addr string) bool
	whitelist  bool
}

func (m *mockBypass) IsWhitelist() bool { return m.whitelist }

func (m *mockBypass) Contains(ctx context.Context, network, addr string, opts ...bypass.Option) bool {
	if m.containsFn != nil {
		return m.containsFn(ctx, network, addr)
	}
	return false
}

type mockRateLimiter struct {
	limiterFn func(key string) rate.Limiter
}

func (m *mockRateLimiter) Limiter(key string) rate.Limiter {
	if m.limiterFn != nil {
		return m.limiterFn(key)
	}
	return nil
}

type mockLimiter struct {
	allowFn func(n int) bool
	limit   float64
}

func (m *mockLimiter) Allow(n int) bool {
	if m.allowFn != nil {
		return m.allowFn(n)
	}
	return true
}

func (m *mockLimiter) Limit() float64 { return m.limit }

// mockRouter implements chain.Router.
type mockRouter struct {
	opts *chain.RouterOptions
}

func (m *mockRouter) Options() *chain.RouterOptions { return m.opts }
func (m *mockRouter) Dial(ctx context.Context, network, address string, opts ...chain.DialOption) (net.Conn, error) {
	return nil, nil
}
func (m *mockRouter) Bind(ctx context.Context, network, address string, opts ...chain.BindOption) (net.Listener, error) {
	return nil, nil
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func nopLog() logger.Logger { return xlogger.Nop() }

func newRecObj() *xrecorder.HandlerRecorderObject {
	return &xrecorder.HandlerRecorderObject{Time: time.Now()}
}

func newTestHandler(opts ...handler.Option) *dnsHandler {
	options := handler.Options{
		Logger: nopLog(),
		Router: &mockRouter{opts: &chain.RouterOptions{}},
	}
	for _, opt := range opts {
		opt(&options)
	}
	return &dnsHandler{
		options:    options,
		exchangers: make(map[string]exchanger.Exchanger),
	}
}

func newInitdHandler(opts ...handler.Option) *dnsHandler {
	h := newTestHandler(opts...)
	_ = h.Init(xmd.NewMetadata(nil))
	return h
}

// packDNSQuery creates a raw DNS query for the given name/type.
func packDNSQuery(name string, qtype uint16) []byte {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	b, _ := m.Pack()
	return b
}

func mustNewRR(s string) dns.RR {
	rr, err := dns.NewRR(s)
	if err != nil {
		panic(err)
	}
	return rr
}

// stringConn is a net.Conn backed by bytes.Buffers for testing.
type stringConn struct {
	readBuf  *bytes.Buffer
	writeBuf *bytes.Buffer
	local    net.Addr
	remote   net.Addr
}

func newStringConn(data []byte) *stringConn {
	return &stringConn{
		readBuf:  bytes.NewBuffer(data),
		writeBuf: &bytes.Buffer{},
		local:    &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53},
		remote:   &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 12345},
	}
}

func (c *stringConn) Read(b []byte) (int, error)         { return c.readBuf.Read(b) }
func (c *stringConn) Write(b []byte) (int, error)        { return c.writeBuf.Write(b) }
func (c *stringConn) Close() error                       { return nil }
func (c *stringConn) LocalAddr() net.Addr                { return c.local }
func (c *stringConn) RemoteAddr() net.Addr               { return c.remote }
func (c *stringConn) SetDeadline(t time.Time) error      { return nil }
func (c *stringConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *stringConn) SetWriteDeadline(t time.Time) error { return nil }

// slowConn blocks on Read for the given duration.
type slowConn struct{ readDelay time.Duration }

func (c *slowConn) Read(b []byte) (int, error) {
	time.Sleep(c.readDelay)
	return 0, errors.New("timeout")
}
func (c *slowConn) Write(b []byte) (int, error) { return len(b), nil }
func (c *slowConn) Close() error                { return nil }
func (c *slowConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53}
}
func (c *slowConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 12345}
}
func (c *slowConn) SetDeadline(t time.Time) error      { return nil }
func (c *slowConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *slowConn) SetWriteDeadline(t time.Time) error { return nil }

// ---------------------------------------------------------------------------
// Tests: parseMetadata
// ---------------------------------------------------------------------------

func TestParseMetadata_Defaults(t *testing.T) {
	h := newTestHandler()
	if err := h.parseMetadata(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("parseMetadata: %v", err)
	}
	if h.md.timeout != defaultTimeout {
		t.Errorf("timeout = %v, want %v", h.md.timeout, defaultTimeout)
	}
	if h.md.bufferSize != defaultBufferSize {
		t.Errorf("bufferSize = %d, want %d", h.md.bufferSize, defaultBufferSize)
	}
	if h.md.async {
		t.Error("async should be false by default")
	}
	if h.md.readTimeout != 0 {
		t.Errorf("readTimeout = %v, want 0", h.md.readTimeout)
	}
	if h.md.ttl != 0 {
		t.Errorf("ttl = %v, want 0", h.md.ttl)
	}
}

func TestParseMetadata_AllFields(t *testing.T) {
	h := newTestHandler()
	err := h.parseMetadata(xmd.NewMetadata(map[string]any{
		"readTimeout": "10s",
		"ttl":         "30s",
		"timeout":     "3s",
		"clientIP":    "1.2.3.4",
		"dns":         "udp://8.8.8.8:53, tcp://1.1.1.1:53",
		"bufferSize":  2048,
		"async":       true,
	}))
	if err != nil {
		t.Fatalf("parseMetadata: %v", err)
	}
	if h.md.readTimeout != 10*time.Second {
		t.Errorf("readTimeout = %v, want 10s", h.md.readTimeout)
	}
	if h.md.ttl != 30*time.Second {
		t.Errorf("ttl = %v, want 30s", h.md.ttl)
	}
	if h.md.timeout != 3*time.Second {
		t.Errorf("timeout = %v, want 3s", h.md.timeout)
	}
	if !h.md.clientIP.Equal(net.ParseIP("1.2.3.4")) {
		t.Errorf("clientIP = %v, want 1.2.3.4", h.md.clientIP)
	}
	if h.md.bufferSize != 2048 {
		t.Errorf("bufferSize = %d, want 2048", h.md.bufferSize)
	}
	if !h.md.async {
		t.Error("async should be true")
	}
	if len(h.md.dns) != 2 {
		t.Fatalf("len(dns) = %d, want 2", len(h.md.dns))
	}
	if h.md.dns[0] != "udp://8.8.8.8:53" {
		t.Errorf("dns[0] = %q, want %q", h.md.dns[0], "udp://8.8.8.8:53")
	}
	if h.md.dns[1] != "tcp://1.1.1.1:53" {
		t.Errorf("dns[1] = %q, want %q", h.md.dns[1], "tcp://1.1.1.1:53")
	}
}

func TestParseMetadata_EmptyDNS(t *testing.T) {
	h := newTestHandler()
	if err := h.parseMetadata(xmd.NewMetadata(map[string]any{"dns": ""})); err != nil {
		t.Fatalf("parseMetadata: %v", err)
	}
	if len(h.md.dns) != 0 {
		t.Errorf("len(dns) = %d, want 0", len(h.md.dns))
	}
}

func TestParseMetadata_TimeoutAsInt(t *testing.T) {
	h := newTestHandler()
	if err := h.parseMetadata(xmd.NewMetadata(map[string]any{"timeout": 10})); err != nil {
		t.Fatalf("parseMetadata: %v", err)
	}
	if h.md.timeout != 10*time.Second {
		t.Errorf("timeout = %v, want 10s", h.md.timeout)
	}
}

// ---------------------------------------------------------------------------
// Tests: NewHandler
// ---------------------------------------------------------------------------

func TestNewHandler(t *testing.T) {
	h := NewHandler(handler.LoggerOption(nopLog()))
	if _, ok := h.(*dnsHandler); !ok {
		t.Error("NewHandler should return *dnsHandler")
	}
}

// ---------------------------------------------------------------------------
// Tests: Init
// ---------------------------------------------------------------------------

func TestInit_DefaultExchanger(t *testing.T) {
	// Redirect the system config to a nonexistent path: a resolv.conf on
	// the host (or CI runner) would otherwise preempt this fallback with
	// "system-N" exchangers and the default would never be reached.
	restore := resolvConfPath
	resolvConfPath = filepath.Join(t.TempDir(), "resolv.conf")
	t.Cleanup(func() { resolvConfPath = restore })

	h := newTestHandler()
	if err := h.Init(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if len(h.exchangers) != 1 {
		t.Fatalf("len(exchangers) = %d, want 1", len(h.exchangers))
	}
	if _, ok := h.exchangers["default"]; !ok {
		t.Error("expected 'default' exchanger")
	}
}

func TestInit_WithHopNodes(t *testing.T) {
	h := newTestHandler()
	h.hop = &mockHop{nodes: []*chain.Node{
		chain.NewNode("ns1", "udp://8.8.8.8:53"),
		chain.NewNode("ns2", "tcp://1.1.1.1:53"),
	}}
	if err := h.Init(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if len(h.exchangers) != 2 {
		t.Errorf("len(exchangers) = %d, want 2", len(h.exchangers))
	}
	if _, ok := h.exchangers["ns1"]; !ok {
		t.Error("expected 'ns1' exchanger")
	}
	if _, ok := h.exchangers["ns2"]; !ok {
		t.Error("expected 'ns2' exchanger")
	}
}

func TestInit_SkipsEmptyAddr(t *testing.T) {
	h := newTestHandler()
	h.hop = &mockHop{nodes: []*chain.Node{
		chain.NewNode("empty", ""),
		chain.NewNode("spaces", "  "),
		chain.NewNode("valid", "udp://8.8.8.8:53"),
	}}
	if err := h.Init(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if len(h.exchangers) != 1 {
		t.Errorf("len(exchangers) = %d, want 1", len(h.exchangers))
	}
	if _, ok := h.exchangers["valid"]; !ok {
		t.Error("expected 'valid' exchanger")
	}
}

func TestInit_MetadataDNS(t *testing.T) {
	h := newTestHandler()
	if err := h.Init(xmd.NewMetadata(map[string]any{"dns": "udp://8.8.8.8:53"})); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if len(h.exchangers) != 1 {
		t.Errorf("len(exchangers) = %d, want 1", len(h.exchangers))
	}
	if _, ok := h.exchangers["target-0"]; !ok {
		t.Error("expected 'target-0' exchanger")
	}
}

func TestInit_HostMapper(t *testing.T) {
	mapper := &mockHostMapper{}
	h := newTestHandler()
	h.options.Router = &mockRouter{
		opts: &chain.RouterOptions{HostMapper: mapper},
	}
	if err := h.Init(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if h.hostMapper != hosts.HostMapper(mapper) {
		t.Error("hostMapper not set from router options")
	}
}

// ---------------------------------------------------------------------------
// Tests: Forward
// ---------------------------------------------------------------------------

func TestForward(t *testing.T) {
	h := newInitdHandler()
	newHop := &mockHop{}
	h.Forward(newHop)
	if h.hop != hop.Hop(newHop) {
		t.Error("Forward did not set hop")
	}
}

// ---------------------------------------------------------------------------
// Tests: checkRateLimit
// ---------------------------------------------------------------------------

func TestCheckRateLimit_NilLimiter(t *testing.T) {
	h := newInitdHandler()
	addr := &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 12345}
	if !h.checkRateLimit(addr) {
		t.Error("should allow when no rate limiter configured")
	}
}

func TestCheckRateLimit_Allowed(t *testing.T) {
	h := newInitdHandler()
	h.options.RateLimiter = &mockRateLimiter{
		limiterFn: func(key string) rate.Limiter {
			return &mockLimiter{allowFn: func(n int) bool { return true }}
		},
	}
	addr := &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 12345}
	if !h.checkRateLimit(addr) {
		t.Error("should allow when limiter permits")
	}
}

func TestCheckRateLimit_Blocked(t *testing.T) {
	h := newInitdHandler()
	h.options.RateLimiter = &mockRateLimiter{
		limiterFn: func(key string) rate.Limiter {
			return &mockLimiter{allowFn: func(n int) bool { return false }}
		},
	}
	addr := &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 12345}
	if h.checkRateLimit(addr) {
		t.Error("should block when limiter denies")
	}
}

func TestCheckRateLimit_NoLimiterForKey(t *testing.T) {
	h := newInitdHandler()
	h.options.RateLimiter = &mockRateLimiter{
		limiterFn: func(key string) rate.Limiter { return nil },
	}
	addr := &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 12345}
	if !h.checkRateLimit(addr) {
		t.Error("should allow when no limiter for key")
	}
}

// ---------------------------------------------------------------------------
// Tests: candidates (selection edge cases)
// ---------------------------------------------------------------------------

func TestCandidates_NilHop(t *testing.T) {
	h := newInitdHandler()
	h.hop = nil
	if got := h.candidates(context.Background(), "example.com"); len(got) != 0 {
		t.Errorf("candidates = %v, want empty for nil hop", got)
	}
}

func TestCandidates_NoNodeSelected(t *testing.T) {
	h := newInitdHandler()
	h.hop = &mockHop{}
	if got := h.candidates(context.Background(), "example.com"); len(got) != 0 {
		t.Errorf("candidates = %v, want empty when hop selects nothing", got)
	}
}

func TestCandidates_SelectedWithoutExchangerExcluded(t *testing.T) {
	h := newInitdHandler()
	h.hop = &mockHop{
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
			return chain.NewNode("unknown", "udp://8.8.8.8:53")
		},
	}
	if got := h.candidates(context.Background(), "example.com"); len(got) != 0 {
		t.Errorf("candidates = %v, want empty for selected node without exchanger", got)
	}
}

func TestCandidates_DedupByName(t *testing.T) {
	// Two distinct node objects sharing a name (hop-group copies) must
	// yield one candidate: exchangers are keyed by name.
	a1 := chain.NewNode("a", "udp://1.1.1.1:53")
	a2 := chain.NewNode("a", "udp://1.1.1.1:53")
	h := newInitdHandler()
	h.hop = &mockHop{
		nodes: []*chain.Node{a1, a2},
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
			return a1
		},
	}
	h.exchangers["a"] = &mockExchanger{addr: a1.Addr}
	if got := h.candidates(context.Background(), "example.com"); len(got) != 1 {
		t.Errorf("candidates = %v, want exactly one (dedup by name)", got)
	}
}

// ---------------------------------------------------------------------------
// Tests: lookupHosts
// ---------------------------------------------------------------------------

func TestLookupHosts_NilMapper(t *testing.T) {
	h := newInitdHandler()
	h.hostMapper = nil
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	if mr := h.lookupHosts(context.Background(), q, nopLog()); mr != nil {
		t.Error("expected nil for nil mapper")
	}
}

func TestLookupHosts_NonINETClass(t *testing.T) {
	h := newInitdHandler()
	h.hostMapper = &mockHostMapper{}
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	q.Question[0].Qclass = dns.ClassCHAOS
	if mr := h.lookupHosts(context.Background(), q, nopLog()); mr != nil {
		t.Error("expected nil for non-INET class")
	}
}

func TestLookupHosts_UnsupportedType(t *testing.T) {
	h := newInitdHandler()
	h.hostMapper = &mockHostMapper{}
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeMX)
	if mr := h.lookupHosts(context.Background(), q, nopLog()); mr != nil {
		t.Error("expected nil for unsupported type")
	}
}

func TestLookupHosts_ARecord(t *testing.T) {
	h := newInitdHandler()
	h.hostMapper = &mockHostMapper{
		lookupFn: func(ctx context.Context, network, host string) ([]net.IP, bool) {
			if network != "ip4" {
				t.Errorf("network = %q, want %q", network, "ip4")
			}
			if host != "example.com" {
				t.Errorf("host = %q, want %q", host, "example.com")
			}
			return []net.IP{net.ParseIP("1.2.3.4"), net.ParseIP("5.6.7.8")}, true
		},
	}
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	mr := h.lookupHosts(context.Background(), q, nopLog())
	if mr == nil {
		t.Fatal("expected non-nil response")
	}
	if len(mr.Answer) != 2 {
		t.Fatalf("len(Answer) = %d, want 2", len(mr.Answer))
	}
	for _, rr := range mr.Answer {
		a, ok := rr.(*dns.A)
		if !ok {
			t.Fatal("expected A record")
		}
		if a.Hdr.Name != "example.com." {
			t.Errorf("Name = %q, want %q", a.Hdr.Name, "example.com.")
		}
	}
}

func TestLookupHosts_AAAARecord(t *testing.T) {
	h := newInitdHandler()
	h.hostMapper = &mockHostMapper{
		lookupFn: func(ctx context.Context, network, host string) ([]net.IP, bool) {
			if network != "ip6" {
				t.Errorf("network = %q, want %q", network, "ip6")
			}
			return []net.IP{net.ParseIP("::1")}, true
		},
	}
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeAAAA)
	mr := h.lookupHosts(context.Background(), q, nopLog())
	if mr == nil {
		t.Fatal("expected non-nil response")
	}
	if len(mr.Answer) != 1 {
		t.Fatalf("len(Answer) = %d, want 1", len(mr.Answer))
	}
	aaaa, ok := mr.Answer[0].(*dns.AAAA)
	if !ok {
		t.Fatal("expected AAAA record")
	}
	if aaaa.Hdr.Name != "example.com." {
		t.Errorf("Name = %q, want %q", aaaa.Hdr.Name, "example.com.")
	}
}

func TestLookupHosts_EmptyResult(t *testing.T) {
	h := newInitdHandler()
	h.hostMapper = &mockHostMapper{
		lookupFn: func(ctx context.Context, network, host string) ([]net.IP, bool) {
			return nil, false
		},
	}
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	if mr := h.lookupHosts(context.Background(), q, nopLog()); mr != nil {
		t.Error("expected nil for empty result")
	}
}

// ---------------------------------------------------------------------------
// Tests: exchange
// ---------------------------------------------------------------------------

func TestExchange_StoresInCache(t *testing.T) {
	query := new(dns.Msg)
	query.SetQuestion("cached.example.com.", dns.TypeA)
	query.Id = 42

	respMsg := query.Copy()
	respMsg.Answer = []dns.RR{mustNewRR("cached.example.com. 300 IN A 9.8.7.6")}
	respBytes, _ := respMsg.Pack()

	mockEx := &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			return respBytes, nil
		},
		addr: "udp://8.8.8.8:53",
	}

	h := newInitdHandler()
	h.md.bufferSize = defaultBufferSize
	h.md.ttl = 30 * time.Second

	mr, err := h.exchange(context.Background(), mockEx, query)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if mr == nil {
		t.Fatal("expected non-nil response")
	}
	if len(mr.Answer) != 1 {
		t.Errorf("len(Answer) = %d, want 1", len(mr.Answer))
	}
}

func TestExchange_UpstreamError(t *testing.T) {
	query := new(dns.Msg)
	query.SetQuestion("fail.example.com.", dns.TypeA)

	mockEx := &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			return nil, errors.New("upstream unreachable")
		},
	}

	h := newInitdHandler()
	mr, err := h.exchange(context.Background(), mockEx, query)
	if err == nil {
		t.Fatal("expected error")
	}
	if mr != nil {
		t.Error("expected nil response on error")
	}
}

func TestExchange_InvalidResponse(t *testing.T) {
	query := new(dns.Msg)
	query.SetQuestion("bad.example.com.", dns.TypeA)

	mockEx := &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			return []byte("not a dns message"), nil
		},
	}

	h := newInitdHandler()
	mr, err := h.exchange(context.Background(), mockEx, query)
	if err == nil {
		t.Fatal("expected error for invalid DNS response")
	}
	if mr != nil {
		t.Error("expected nil response on error")
	}
}

// ---------------------------------------------------------------------------
// Tests: request
// ---------------------------------------------------------------------------

func TestRequest_EmptyQuestion(t *testing.T) {
	h := newInitdHandler()
	msg := new(dns.Msg)
	raw, _ := msg.Pack()
	_, err := h.request(context.Background(), raw, newRecObj(), nopLog())
	if err == nil {
		t.Fatal("expected error for empty question")
	}
	if got := err.Error(); got != "msg: empty question" {
		t.Errorf("error = %q, want %q", got, "msg: empty question")
	}
}

func TestRequest_InvalidMessage(t *testing.T) {
	h := newInitdHandler()
	_, err := h.request(context.Background(), []byte{0xFF, 0xFF, 0xFF}, newRecObj(), nopLog())
	if err == nil {
		t.Fatal("expected error for invalid DNS message")
	}
}

func TestRequest_Bypass(t *testing.T) {
	h := newInitdHandler()
	h.options.Bypass = &mockBypass{
		containsFn: func(ctx context.Context, network, addr string) bool {
			if network != "udp" {
				t.Errorf("network = %q, want %q", network, "udp")
			}
			if addr != "blocked.example.com" {
				t.Errorf("addr = %q, want %q", addr, "blocked.example.com")
			}
			return true
		},
	}

	reply, err := h.request(context.Background(), packDNSQuery("blocked.example.com.", dns.TypeA), newRecObj(), nopLog())
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if len(reply) == 0 {
		t.Fatal("expected non-empty reply")
	}
	mr := new(dns.Msg)
	if err := mr.Unpack(reply); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if len(mr.Answer) != 0 {
		t.Errorf("len(Answer) = %d, want 0 (bypassed)", len(mr.Answer))
	}
}

func TestRequest_HostMapperHit(t *testing.T) {
	h := newInitdHandler()
	h.hostMapper = &mockHostMapper{
		lookupFn: func(ctx context.Context, network, host string) ([]net.IP, bool) {
			return []net.IP{net.ParseIP("1.2.3.4")}, true
		},
	}

	reply, err := h.request(context.Background(), packDNSQuery("mapped.example.com.", dns.TypeA), newRecObj(), nopLog())
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	mr := new(dns.Msg)
	if err := mr.Unpack(reply); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if len(mr.Answer) != 1 {
		t.Errorf("len(Answer) = %d, want 1", len(mr.Answer))
	}
}

func TestRequest_NoExchanger(t *testing.T) {
	h := newInitdHandler()
	h.hop = nil
	h.exchangers = make(map[string]exchanger.Exchanger)

	_, err := h.request(context.Background(), packDNSQuery("none.example.com.", dns.TypeA), newRecObj(), nopLog())
	if err == nil {
		t.Fatal("expected error when no exchanger")
	}
	if got := err.Error(); got != "exchange not found for none.example.com." {
		t.Errorf("error = %q, want to contain 'exchange not found'", got)
	}
}

func TestRequest_CacheHit(t *testing.T) {
	h := newInitdHandler()

	q := new(dns.Msg)
	q.SetQuestion("cached.example.com.", dns.TypeA)
	respMsg := q.Copy()
	respMsg.Answer = []dns.RR{mustNewRR("cached.example.com. 300 IN A 9.8.7.6")}
	key := resolver_util.NewCacheKey(&q.Question[0])
	h.cache.Store(context.Background(), key, respMsg, 30*time.Second)

	reply, err := h.request(context.Background(), packDNSQuery("cached.example.com.", dns.TypeA), newRecObj(), nopLog())
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	mr := new(dns.Msg)
	if err := mr.Unpack(reply); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if len(mr.Answer) != 1 {
		t.Errorf("len(Answer) = %d, want 1 (cached)", len(mr.Answer))
	}
}

func TestRequest_ExchangeSuccess(t *testing.T) {
	query := new(dns.Msg)
	query.SetQuestion("test.example.com.", dns.TypeA)
	respMsg := query.Copy()
	respMsg.Answer = []dns.RR{mustNewRR("test.example.com. 60 IN A 10.0.0.1")}
	respBytes, _ := respMsg.Pack()

	mockEx := &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			return respBytes, nil
		},
		addr: "udp://8.8.8.8:53",
	}

	h := newInitdHandler()
	h.hop = &mockHop{
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
			return chain.NewNode("ns1", "udp://8.8.8.8:53")
		},
	}
	h.exchangers["ns1"] = mockEx

	reply, err := h.request(context.Background(), packDNSQuery("test.example.com.", dns.TypeA), newRecObj(), nopLog())
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	mr := new(dns.Msg)
	if err := mr.Unpack(reply); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if len(mr.Answer) != 1 {
		t.Errorf("len(Answer) = %d, want 1", len(mr.Answer))
	}
}

// ---------------------------------------------------------------------------
// Tests: Handle (integration)
// ---------------------------------------------------------------------------

// answerBytes packs a minimal A-record reply. It must stay goroutine-safe:
// mock exchangers invoke it from background refresh goroutines, where
// t.Fatalf (FailNow) is invalid — a pack failure panics via mustNewRR
// instead, which still fails the test loudly.
func answerBytes(t *testing.T, name, ip string) []byte {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	resp := q.Copy()
	resp.Answer = []dns.RR{mustNewRR(name + " 60 IN A " + ip)}
	b, err := resp.Pack()
	if err != nil {
		panic(err)
	}
	return b
}

func TestCandidates_SelectedFirstThenRest(t *testing.T) {
	nodes := []*chain.Node{
		chain.NewNode("a", "udp://1.1.1.1:53"),
		chain.NewNode("b", "udp://2.2.2.2:53"),
		chain.NewNode("c", "udp://3.3.3.3:53"),
	}
	h := newInitdHandler()
	h.hop = &mockHop{
		nodes: nodes,
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
			return nodes[1]
		},
	}
	for _, n := range nodes {
		h.exchangers[n.Name] = &mockExchanger{addr: n.Addr}
	}
	got := h.candidates(context.Background(), "example.com")
	if len(got) != 3 {
		t.Fatalf("len(candidates) = %d, want 3", len(got))
	}
	want := []string{"b", "a", "c"}
	for i, n := range got {
		if n.Name != want[i] {
			t.Errorf("candidates[%d] = %q, want %q", i, n.Name, want[i])
		}
	}
}

func TestCandidates_SkipsNodesWithoutExchanger(t *testing.T) {
	nodes := []*chain.Node{
		chain.NewNode("a", "udp://1.1.1.1:53"),
		chain.NewNode("b", "udp://2.2.2.2:53"),
	}
	h := newInitdHandler()
	h.hop = &mockHop{
		nodes: nodes,
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
			return nodes[0]
		},
	}
	h.exchangers["a"] = &mockExchanger{addr: nodes[0].Addr}
	// "b" deliberately has no exchanger.
	got := h.candidates(context.Background(), "example.com")
	if len(got) != 1 || got[0].Name != "a" {
		t.Fatalf("candidates = %v, want only [a]", got)
	}
}

func TestExchangeAll_TriesInOrderAndMarksFailures(t *testing.T) {
	bad := chain.NewNode("bad", "udp://8.8.4.4:53")
	good := chain.NewNode("good", "udp://8.8.8.8:53")
	query := new(dns.Msg)
	query.SetQuestion("failover.example.com.", dns.TypeA)

	h := newInitdHandler()
	h.exchangers["bad"] = &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			return nil, errors.New("upstream unreachable")
		},
		addr: "udp://8.8.4.4:53",
	}
	h.exchangers["good"] = &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			return answerBytes(t, "failover.example.com.", "10.0.0.1"), nil
		},
		addr: "udp://8.8.8.8:53",
	}

	mr, err := h.exchangeAll(context.Background(), []*chain.Node{bad, good}, query, nopLog())
	if err != nil {
		t.Fatalf("exchangeAll: %v", err)
	}
	if len(mr.Answer) != 1 {
		t.Fatalf("len(Answer) = %d, want 1", len(mr.Answer))
	}
	if bad.Marker().Count() < 1 {
		t.Errorf("bad marker count = %d, want >= 1", bad.Marker().Count())
	}
	if good.Marker().Count() != 0 {
		t.Errorf("good marker count = %d, want 0", good.Marker().Count())
	}
}

func TestExchangeAll_AllFailMarksEveryNode(t *testing.T) {
	a := chain.NewNode("a", "udp://1.1.1.1:53")
	b := chain.NewNode("b", "udp://2.2.2.2:53")
	query := new(dns.Msg)
	query.SetQuestion("allfail.example.com.", dns.TypeA)

	h := newInitdHandler()
	for _, n := range []*chain.Node{a, b} {
		h.exchangers[n.Name] = &mockExchanger{
			exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
				return nil, errors.New("upstream unreachable")
			},
			addr: n.Addr,
		}
	}

	mr, err := h.exchangeAll(context.Background(), []*chain.Node{a, b}, query, nopLog())
	if err == nil {
		t.Fatal("expected error when all upstreams fail")
	}
	if mr != nil {
		t.Error("expected nil response when all upstreams fail")
	}
	if a.Marker().Count() < 1 || b.Marker().Count() < 1 {
		t.Errorf("markers a=%d b=%d, want both >= 1", a.Marker().Count(), b.Marker().Count())
	}
}

func TestRequest_SyncFailoverToNextUpstream(t *testing.T) {
	bad := chain.NewNode("bad", "udp://8.8.4.4:53")
	good := chain.NewNode("good", "udp://8.8.8.8:53")

	h := newInitdHandler()
	h.hop = &mockHop{
		nodes: []*chain.Node{bad, good},
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
			return bad
		},
	}
	h.exchangers["bad"] = &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			return nil, errors.New("upstream unreachable")
		},
		addr: "udp://8.8.4.4:53",
	}
	h.exchangers["good"] = &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			return answerBytes(t, "failover.example.com.", "10.0.0.1"), nil
		},
		addr: "udp://8.8.8.8:53",
	}

	reply, err := h.request(context.Background(), packDNSQuery("failover.example.com.", dns.TypeA), newRecObj(), nopLog())
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	mr := new(dns.Msg)
	if err := mr.Unpack(reply); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if len(mr.Answer) != 1 {
		t.Errorf("len(Answer) = %d, want 1 (failover)", len(mr.Answer))
	}
	if bad.Marker().Count() < 1 {
		t.Errorf("bad marker count = %d, want >= 1", bad.Marker().Count())
	}
}

func TestRequest_AsyncRefreshFailureDoesNotRenew(t *testing.T) {
	const name = "async-norenew.example.com."

	h := newInitdHandler()
	h.md.async = true
	h.md.ttl = 30 * time.Second

	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	respMsg := q.Copy()
	respMsg.Answer = []dns.RR{mustNewRR(name + " 300 IN A 10.0.0.1")}
	key := resolver_util.NewCacheKey(&q.Question[0])
	h.cache.Store(context.Background(), key, respMsg, time.Nanosecond)
	time.Sleep(5 * time.Millisecond) // entry expired

	done := make(chan struct{}, 16)
	var mu sync.Mutex
	fail := true
	calls := 0
	mockEx := &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			mu.Lock()
			f := fail
			calls++
			mu.Unlock()
			if f {
				select {
				case done <- struct{}{}:
				default:
				}
				return nil, errors.New("upstream unreachable")
			}
			select {
			case done <- struct{}{}:
			default:
			}
			return answerBytes(t, name, "10.0.0.2"), nil
		},
		addr: "udp://8.8.8.8:53",
	}

	h.hop = &mockHop{
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
			return chain.NewNode("ns1", "udp://8.8.8.8:53")
		},
	}
	h.exchangers["ns1"] = mockEx

	// First request: stale served immediately, background refresh fails.
	reply, err := h.request(context.Background(), packDNSQuery(name, dns.TypeA), newRecObj(), nopLog())
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	mr := new(dns.Msg)
	if err := mr.Unpack(reply); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if len(mr.Answer) != 1 {
		t.Fatalf("len(Answer) = %d, want 1 (stale)", len(mr.Answer))
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("async exchange did not run within timeout")
	}
	// Give the goroutine a moment to finish its error path.
	time.Sleep(20 * time.Millisecond)

	// Upstream recovers with a NEW answer. The entry stayed expired, so
	// the next request must trigger another background exchange that
	// succeeds and stores 10.0.0.2; the request after that returns the
	// fresh cached value. If the failed refresh had renewed the entry,
	// the second request would take the fresh-cache path, no exchange
	// would run, and 10.0.0.2 would never appear.
	mu.Lock()
	fail = false
	mu.Unlock()

	reply, err = h.request(context.Background(), packDNSQuery(name, dns.TypeA), newRecObj(), nopLog())
	if err != nil {
		t.Fatalf("second request: %v", err)
	}
	// Second request may still return the stale answer immediately
	// (async semantics); what matters is that a background exchange ran.
	// Poll the call counter: the exchanger is invoked by the background
	// goroutine, possibly after this request returned.
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		c := calls
		mu.Unlock()
		if c >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no background exchange after failed refresh (calls=%d): entry was renewed despite failure", c)
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // let Store land

	reply, err = h.request(context.Background(), packDNSQuery(name, dns.TypeA), newRecObj(), nopLog())
	if err != nil {
		t.Fatalf("third request: %v", err)
	}
	mr = new(dns.Msg)
	if err := mr.Unpack(reply); err != nil {
		t.Fatalf("unpack third: %v", err)
	}
	if len(mr.Answer) != 1 {
		t.Fatalf("len(Answer) = %d, want 1", len(mr.Answer))
	}
	a, ok := mr.Answer[0].(*dns.A)
	if !ok {
		t.Fatal("expected A record")
	}
	if !a.A.Equal(net.ParseIP("10.0.0.2")) {
		t.Errorf("third answer IP = %v, want 10.0.0.2 (entry must not have been renewed by the failed refresh)", a.A)
	}
}

func TestRequest_AllUpstreamsFailReturnsSERVFAIL(t *testing.T) {
	a := chain.NewNode("a", "udp://1.1.1.1:53")
	b := chain.NewNode("b", "udp://2.2.2.2:53")

	h := newInitdHandler()
	h.hop = &mockHop{
		nodes: []*chain.Node{a, b},
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
			return a
		},
	}
	for _, n := range []*chain.Node{a, b} {
		h.exchangers[n.Name] = &mockExchanger{
			exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
				return nil, errors.New("upstream unreachable")
			},
			addr: n.Addr,
		}
	}

	reply, err := h.request(context.Background(), packDNSQuery("servfail.example.com.", dns.TypeA), newRecObj(), nopLog())
	if err != nil {
		t.Fatalf("request: %v (all-upstream failure must return a SERVFAIL reply, not an error)", err)
	}
	mr := new(dns.Msg)
	if err := mr.Unpack(reply); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if mr.Rcode != dns.RcodeServerFailure {
		t.Errorf("Rcode = %d, want SERVFAIL (%d)", mr.Rcode, dns.RcodeServerFailure)
	}
	if len(mr.Question) != 1 || mr.Question[0].Name != "servfail.example.com." {
		t.Errorf("Question = %v, want servfail.example.com.", mr.Question)
	}
	if a.Marker().Count() < 1 || b.Marker().Count() < 1 {
		t.Errorf("markers a=%d b=%d, want both >= 1", a.Marker().Count(), b.Marker().Count())
	}
}

func TestHandle_AllUpstreamsFailWritesSERVFAIL(t *testing.T) {
	mockEx := &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			return nil, errors.New("upstream unreachable")
		},
		addr: "udp://8.8.8.8:53",
	}

	h := newInitdHandler()
	h.hop = &mockHop{
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
			return chain.NewNode("ns1", "udp://8.8.8.8:53")
		},
	}
	h.exchangers["ns1"] = mockEx

	conn := newStringConn(packDNSQuery("dead.example.com.", dns.TypeA))
	if err := h.Handle(context.Background(), conn); err != nil {
		t.Fatalf("Handle: %v (SERVFAIL must be written, not an error)", err)
	}
	written := conn.writeBuf.Bytes()
	if len(written) == 0 {
		t.Fatal("expected SERVFAIL response written to conn")
	}
	mr := new(dns.Msg)
	if err := mr.Unpack(written); err != nil {
		t.Fatalf("unpack response: %v", err)
	}
	if mr.Rcode != dns.RcodeServerFailure {
		t.Errorf("Rcode = %d, want SERVFAIL", mr.Rcode)
	}
}

func TestExchangeAll_ServfailReplyFailsOver(t *testing.T) {
	bad := chain.NewNode("bad", "udp://8.8.4.4:53")
	good := chain.NewNode("good", "udp://8.8.8.8:53")
	query := new(dns.Msg)
	query.SetQuestion("servfailover.example.com.", dns.TypeA)

	h := newInitdHandler()
	h.exchangers["bad"] = &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			m := new(dns.Msg)
			m.SetReply(query)
			m.Rcode = dns.RcodeServerFailure
			return m.Pack()
		},
		addr: "udp://8.8.4.4:53",
	}
	h.exchangers["good"] = &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			return answerBytes(t, "servfailover.example.com.", "10.0.0.1"), nil
		},
		addr: "udp://8.8.8.8:53",
	}

	mr, err := h.exchangeAll(context.Background(), []*chain.Node{bad, good}, query, nopLog())
	if err != nil {
		t.Fatalf("exchangeAll: %v", err)
	}
	if len(mr.Answer) != 1 {
		t.Fatalf("len(Answer) = %d, want 1 (failover past SERVFAIL upstream)", len(mr.Answer))
	}
	if bad.Marker().Count() < 1 {
		t.Errorf("bad marker count = %d, want >= 1 (SERVFAIL upstream must be marked)", bad.Marker().Count())
	}
	// The SERVFAIL reply must not have poisoned the cache: a fresh load
	// must not return an empty-answer SERVFAIL entry for this name.
	q := new(dns.Msg)
	q.SetQuestion("servfailover.example.com.", dns.TypeA)
	if cached, _ := h.cache.Load(context.Background(), resolver_util.NewCacheKey(&q.Question[0])); cached != nil && len(cached.Answer) == 0 {
		t.Error("SERVFAIL upstream reply was cached (empty answer)")
	}
}

func TestExchangeAll_NXDOMAINIsSuccess(t *testing.T) {
	only := chain.NewNode("only", "udp://8.8.8.8:53")
	query := new(dns.Msg)
	query.SetQuestion("nx.example.com.", dns.TypeA)

	h := newInitdHandler()
	h.exchangers["only"] = &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			m := new(dns.Msg)
			m.SetReply(query)
			m.Rcode = dns.RcodeNameError
			return m.Pack()
		},
		addr: "udp://8.8.8.8:53",
	}

	mr, err := h.exchangeAll(context.Background(), []*chain.Node{only}, query, nopLog())
	if err != nil {
		t.Fatalf("exchangeAll: %v (NXDOMAIN is a legitimate success)", err)
	}
	if mr.Rcode != dns.RcodeNameError {
		t.Errorf("Rcode = %d, want NXDOMAIN", mr.Rcode)
	}
	if only.Marker().Count() != 0 {
		t.Errorf("marker count = %d, want 0 (NXDOMAIN must not mark)", only.Marker().Count())
	}
}

func TestCandidates_RespectsHopExclusions(t *testing.T) {
	// Hop-level bypass excludes the whole hop: Select returns nil and the
	// candidate list must not resurrect bypassed nodes.
	bypassed := &mockHop{
		nodes: []*chain.Node{
			chain.NewNode("a", "udp://1.1.1.1:53"),
			chain.NewNode("b", "udp://2.2.2.2:53"),
		},
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node { return nil },
	}
	h := newInitdHandler()
	h.hop = bypassed
	for _, n := range bypassed.nodes {
		h.exchangers[n.Name] = &mockExchanger{addr: n.Addr}
	}
	if got := h.candidates(context.Background(), "x.example.com"); len(got) != 0 {
		t.Errorf("hop-bypassed candidates = %v, want empty", got)
	}

	// Node-level bypass: Select returns the allowed node only; the
	// bypassed node (unmarked!) must not appear as a retry.
	allowed := chain.NewNode("ok", "udp://1.1.1.1:53")
	nodeBypassed := chain.NewNode("bypassed", "udp://2.2.2.2:53",
		chain.BypassNodeOption(&mockBypass{
			containsFn: func(ctx context.Context, network, addr string) bool {
				return addr == "x.example.com"
			},
		}),
	)
	failed := chain.NewNode("failed", "udp://3.3.3.3:53")
	failed.Marker().Mark()
	h.hop = &mockHop{
		nodes: []*chain.Node{nodeBypassed, failed, allowed},
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
			return allowed
		},
	}
	h.exchangers["ok"] = &mockExchanger{addr: allowed.Addr}
	h.exchangers["bypassed"] = &mockExchanger{addr: nodeBypassed.Addr}
	h.exchangers["failed"] = &mockExchanger{addr: failed.Addr}
	got := h.candidates(context.Background(), "x.example.com")
	if len(got) != 1 || got[0].Name != "ok" {
		t.Errorf("candidates = %v, want only [ok]", got)
	}
}

func TestCandidates_RespectsFailTimeoutAndMaxFails(t *testing.T) {
	selected := chain.NewNode("a", "udp://1.1.1.1:53")

	// Node with maxFails=2 marked once is NOT yet failed and must remain eligible.
	belowMax := chain.NewNode("b", "udp://2.2.2.2:53",
		chain.MetadataNodeOption(xmd.NewMetadata(map[string]any{"maxFails": 2})),
	)
	belowMax.Marker().Mark()

	// Node with short failTimeout recovers once the timeout elapses, even
	// though Marker().Count() is still > 0.
	expired := chain.NewNode("c", "udp://3.3.3.3:53",
		chain.MetadataNodeOption(xmd.NewMetadata(map[string]any{"failTimeout": "1ms"})),
	)
	expired.Marker().Mark()
	time.Sleep(5 * time.Millisecond)

	// Node still within failTimeout and at maxFails is skipped.
	stillFailed := chain.NewNode("d", "udp://4.4.4.4:53",
		chain.MetadataNodeOption(xmd.NewMetadata(map[string]any{"failTimeout": "1m"})),
	)
	stillFailed.Marker().Mark()

	nodes := []*chain.Node{selected, belowMax, expired, stillFailed}
	h := newInitdHandler()
	h.hop = &mockHop{
		nodes:    nodes,
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node { return selected },
	}
	for _, n := range nodes {
		h.exchangers[n.Name] = &mockExchanger{addr: n.Addr}
	}

	got := h.candidates(context.Background(), "example.com")
	want := []string{"a", "b", "c"}
	if len(got) != len(want) {
		t.Fatalf("len(candidates) = %d (%v), want %v", len(got), got, want)
	}
	for i, w := range want {
		if got[i].Name != w {
			t.Errorf("candidates[%d] = %q, want %q", i, got[i].Name, w)
		}
	}
}

func TestCandidates_AllFailedLastResortIncludesOtherNodes(t *testing.T) {
	a := chain.NewNode("a", "udp://1.1.1.1:53")
	b := chain.NewNode("b", "udp://2.2.2.2:53")
	a.Marker().Mark()
	b.Marker().Mark()

	h := newInitdHandler()
	h.hop = &mockHop{
		nodes:    []*chain.Node{a, b},
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node { return a },
	}
	h.exchangers["a"] = &mockExchanger{addr: a.Addr}
	h.exchangers["b"] = &mockExchanger{addr: b.Addr}

	got := h.candidates(context.Background(), "example.com")
	if len(got) != 2 || got[0].Name != "a" || got[1].Name != "b" {
		t.Fatalf("candidates = %v, want [a b] when hop falls back to a failed node", got)
	}
}

func TestExchangeAll_ContextCanceledDoesNotMarkNodes(t *testing.T) {
	a := chain.NewNode("a", "udp://1.1.1.1:53")
	b := chain.NewNode("b", "udp://2.2.2.2:53")
	query := new(dns.Msg)
	query.SetQuestion("cancel.example.com.", dns.TypeA)

	ctx, cancel := context.WithCancel(context.Background())
	var bCalls atomic.Int32

	h := newInitdHandler()
	h.exchangers["a"] = &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			cancel()
			return nil, ctx.Err()
		},
		addr: a.Addr,
	}
	h.exchangers["b"] = &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			bCalls.Add(1)
			return answerBytes(t, "cancel.example.com.", "10.0.0.1"), nil
		},
		addr: b.Addr,
	}

	_, err := h.exchangeAll(ctx, []*chain.Node{a, b}, query, nopLog())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if a.Marker().Count() != 0 {
		t.Errorf("a marker count = %d, want 0 on caller cancellation", a.Marker().Count())
	}
	if b.Marker().Count() != 0 {
		t.Errorf("b marker count = %d, want 0", b.Marker().Count())
	}
	if bCalls.Load() != 0 {
		t.Errorf("b was called %d times after context cancellation, want 0", bCalls.Load())
	}
}

func TestRequest_AsyncRefreshCoalescesConcurrentRequests(t *testing.T) {
	const name = "coalesce.example.com."

	h := newInitdHandler()
	h.md.async = true
	h.md.ttl = 30 * time.Second

	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	stale := q.Copy()
	stale.Answer = []dns.RR{mustNewRR(name + " 300 IN A 10.0.0.1")}
	key := resolver_util.NewCacheKey(&q.Question[0])
	h.cache.Store(context.Background(), key, stale, time.Nanosecond)
	time.Sleep(5 * time.Millisecond)

	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var calls atomic.Int32

	h.hop = &mockHop{
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
			return chain.NewNode("ns1", "udp://8.8.8.8:53")
		},
	}
	h.exchangers["ns1"] = &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			calls.Add(1)
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			return answerBytes(t, name, "10.0.0.2"), nil
		},
		addr: "udp://8.8.8.8:53",
	}

	// Fire 5 concurrent requests while the first refresh is in flight.
	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := h.request(context.Background(), packDNSQuery(name, dns.TypeA), newRecObj(), nopLog()); err != nil {
				t.Errorf("request: %v", err)
			}
		}()
	}
	wg.Wait()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("async refresh did not start")
	}
	// Give any erroneously spawned goroutines time to enter exchangeFn.
	time.Sleep(20 * time.Millisecond)
	if got := calls.Load(); got != 1 {
		t.Errorf("in-flight refresh calls = %d, want 1 (coalesced)", got)
	}

	close(release)
	// Wait for the fresh answer to land in cache (slot also released).
	deadline := time.Now().Add(2 * time.Second)
	for {
		reply, err := h.request(context.Background(), packDNSQuery(name, dns.TypeA), newRecObj(), nopLog())
		if err != nil {
			t.Fatalf("post-refresh request: %v", err)
		}
		mr := new(dns.Msg)
		if err := mr.Unpack(reply); err != nil {
			t.Fatalf("unpack: %v", err)
		}
		if len(mr.Answer) == 1 {
			if a, ok := mr.Answer[0].(*dns.A); ok && a.A.Equal(net.ParseIP("10.0.0.2")) {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("fresh answer never landed after coalesced refresh")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRequest_AsyncRefreshViaLaterCandidate(t *testing.T) {
	const name = "async-failover.example.com."
	bad := chain.NewNode("bad", "udp://8.8.4.4:53")
	good := chain.NewNode("good", "udp://8.8.8.8:53")

	h := newInitdHandler()
	h.md.async = true
	h.md.ttl = 30 * time.Second

	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	stale := q.Copy()
	stale.Answer = []dns.RR{mustNewRR(name + " 300 IN A 10.0.0.1")}
	key := resolver_util.NewCacheKey(&q.Question[0])
	h.cache.Store(context.Background(), key, stale, time.Nanosecond)
	time.Sleep(5 * time.Millisecond)

	var goodCalls atomic.Int32
	h.hop = &mockHop{
		nodes:    []*chain.Node{bad, good},
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node { return bad },
	}
	h.exchangers["bad"] = &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			return nil, errors.New("upstream unreachable")
		},
		addr: "udp://8.8.4.4:53",
	}
	h.exchangers["good"] = &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			goodCalls.Add(1)
			return answerBytes(t, name, "10.0.0.2"), nil
		},
		addr: "udp://8.8.8.8:53",
	}

	reply, err := h.request(context.Background(), packDNSQuery(name, dns.TypeA), newRecObj(), nopLog())
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	mr := new(dns.Msg)
	if err := mr.Unpack(reply); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if len(mr.Answer) != 1 {
		t.Fatalf("len(Answer) = %d, want 1 (stale)", len(mr.Answer))
	}

	deadline := time.Now().Add(2 * time.Second)
	for goodCalls.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("async refresh never reached the good upstream")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if bad.Marker().Count() < 1 {
		t.Errorf("bad marker count = %d, want >= 1", bad.Marker().Count())
	}
	if good.Marker().Count() != 0 {
		t.Errorf("good marker count = %d, want 0", good.Marker().Count())
	}

	// Fresh value must now be served from cache.
	deadline = time.Now().Add(2 * time.Second)
	for {
		reply, err = h.request(context.Background(), packDNSQuery(name, dns.TypeA), newRecObj(), nopLog())
		if err != nil {
			t.Fatalf("follow-up request: %v", err)
		}
		mr = new(dns.Msg)
		if err := mr.Unpack(reply); err != nil {
			t.Fatalf("unpack follow-up: %v", err)
		}
		if len(mr.Answer) == 1 {
			if a, ok := mr.Answer[0].(*dns.A); ok && a.A.Equal(net.ParseIP("10.0.0.2")) {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("fresh async-refreshed answer never served")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestExchangeAll_ResetClearsPriorMark(t *testing.T) {
	good := chain.NewNode("good", "udp://8.8.8.8:53")
	good.Marker().Mark()
	good.Marker().Mark()
	query := new(dns.Msg)
	query.SetQuestion("reset.example.com.", dns.TypeA)

	h := newInitdHandler()
	h.exchangers["good"] = &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			return answerBytes(t, "reset.example.com.", "10.0.0.1"), nil
		},
		addr: "udp://8.8.8.8:53",
	}
	if _, err := h.exchangeAll(context.Background(), []*chain.Node{good}, query, nopLog()); err != nil {
		t.Fatalf("exchangeAll: %v", err)
	}
	if good.Marker().Count() != 0 {
		t.Errorf("marker count = %d, want 0 after success", good.Marker().Count())
	}
}

func TestRequest_FailoverRecordsWinningUpstreamHost(t *testing.T) {
	bad := chain.NewNode("bad", "udp://8.8.4.4:53")
	good := chain.NewNode("good", "udp://8.8.8.8:53")

	h := newInitdHandler()
	h.hop = &mockHop{
		nodes: []*chain.Node{bad, good},
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
			return bad
		},
	}
	h.exchangers["bad"] = &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			return nil, errors.New("upstream unreachable")
		},
		addr: "udp://8.8.4.4:53",
	}
	h.exchangers["good"] = &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			return answerBytes(t, "record.example.com.", "10.0.0.1"), nil
		},
		addr: "udp://8.8.8.8:53",
	}

	ro := newRecObj()
	if _, err := h.request(context.Background(), packDNSQuery("record.example.com.", dns.TypeA), ro, nopLog()); err != nil {
		t.Fatalf("request: %v", err)
	}
	if ro.Host != "udp://8.8.8.8:53" {
		t.Errorf("ro.Host = %q, want winning upstream %q", ro.Host, "udp://8.8.8.8:53")
	}
	if ro.DNS == nil || ro.DNS.ID == 0 && ro.DNS.Name == "" {
		t.Error("recorder DNS object not populated")
	}
}

func TestHandle_BasicQuery(t *testing.T) {
	answerRR := mustNewRR("test.example.com. 60 IN A 10.0.0.1")
	mockEx := &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			mq := new(dns.Msg)
			_ = mq.Unpack(msg)
			resp := mq.Copy()
			resp.Answer = []dns.RR{answerRR}
			return resp.Pack()
		},
		addr: "udp://8.8.8.8:53",
	}

	h := newInitdHandler()
	h.hop = &mockHop{
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
			return chain.NewNode("ns1", "udp://8.8.8.8:53")
		},
	}
	h.exchangers["ns1"] = mockEx

	conn := newStringConn(packDNSQuery("test.example.com.", dns.TypeA))
	if err := h.Handle(context.Background(), conn); err != nil {
		t.Fatalf("Handle: %v", err)
	}

	written := conn.writeBuf.Bytes()
	if len(written) == 0 {
		t.Fatal("expected response written to conn")
	}
	mr := new(dns.Msg)
	if err := mr.Unpack(written); err != nil {
		t.Fatalf("unpack response: %v", err)
	}
	if len(mr.Answer) != 1 {
		t.Errorf("len(Answer) = %d, want 1", len(mr.Answer))
	}
}

func TestHandle_RateLimited(t *testing.T) {
	h := newInitdHandler()
	h.options.RateLimiter = &mockRateLimiter{
		limiterFn: func(key string) rate.Limiter {
			return &mockLimiter{allowFn: func(n int) bool { return false }}
		},
	}
	conn := newStringConn(packDNSQuery("test.example.com.", dns.TypeA))
	if err := h.Handle(context.Background(), conn); err == nil {
		t.Fatal("expected error when rate limited")
	}
}

func TestHandle_InvalidData(t *testing.T) {
	h := newInitdHandler()
	conn := newStringConn([]byte{0xFF, 0xFF, 0xFF})
	if err := h.Handle(context.Background(), conn); err == nil {
		t.Fatal("expected error for invalid DNS data")
	}
}

func TestHandle_ReadTimeout(t *testing.T) {
	h := newTestHandler()
	h.md.readTimeout = 50 * time.Millisecond
	h.md.timeout = defaultTimeout
	h.md.bufferSize = defaultBufferSize
	h.cache = resolver_util.NewCache().WithLogger(nopLog())

	conn := &slowConn{readDelay: 200 * time.Millisecond}
	if err := h.Handle(context.Background(), conn); err == nil {
		t.Fatal("expected error from slow read")
	}
}

// ---------------------------------------------------------------------------
// Tests: async mode
// ---------------------------------------------------------------------------

func TestRequest_AsyncRefresh(t *testing.T) {
	var (
		answerRR = mustNewRR("async.example.com. 300 IN A 10.0.0.1")
		done     = make(chan struct{})
	)

	h := newInitdHandler()
	h.md.async = true
	h.md.ttl = 30 * time.Second

	// Pre-populate cache with a tiny TTL so it expires before the request.
	// The async path triggers when: cache hit but TTL <= 0.
	q := new(dns.Msg)
	q.SetQuestion("async.example.com.", dns.TypeA)
	respMsg := q.Copy()
	respMsg.Answer = []dns.RR{answerRR}
	key := resolver_util.NewCacheKey(&q.Question[0])
	h.cache.Store(context.Background(), key, respMsg, time.Nanosecond)
	time.Sleep(5 * time.Millisecond) // let entry expire

	// Set up exchanger for async refresh
	mockEx := &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			defer close(done)

			mq := new(dns.Msg)
			_ = mq.Unpack(msg)
			resp := mq.Copy()
			resp.Answer = []dns.RR{answerRR}
			return resp.Pack()
		},
		addr: "udp://8.8.8.8:53",
	}

	h.hop = &mockHop{
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
			return chain.NewNode("ns1", "udp://8.8.8.8:53")
		},
	}
	h.exchangers["ns1"] = mockEx

	reply, err := h.request(context.Background(), packDNSQuery("async.example.com.", dns.TypeA), newRecObj(), nopLog())
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	mr := new(dns.Msg)
	if err := mr.Unpack(reply); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if len(mr.Answer) != 1 {
		t.Errorf("len(Answer) = %d, want 1 (cached)", len(mr.Answer))
	}

	// Wait for async goroutine via channel synchronization.
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("async exchange did not occur within timeout")
	}
}

// ---------------------------------------------------------------------------
// Tests: Concurrent access
// ---------------------------------------------------------------------------

func TestHandle_ConcurrentRequests(t *testing.T) {
	mockEx := &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			mq := new(dns.Msg)
			_ = mq.Unpack(msg)
			resp := mq.Copy()
			rr := mustNewRR(fmt.Sprintf("%s 60 IN A 10.0.0.1", mq.Question[0].Name))
			resp.Answer = []dns.RR{rr}
			return resp.Pack()
		},
		addr: "udp://8.8.8.8:53",
	}

	h := newInitdHandler()
	h.hop = &mockHop{
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
			return chain.NewNode("ns1", "udp://8.8.8.8:53")
		},
	}
	h.exchangers["ns1"] = mockEx

	var wg sync.WaitGroup
	for i := range 10 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := fmt.Sprintf("test%d.example.com.", i)
			conn := newStringConn(packDNSQuery(name, dns.TypeA))
			if err := h.Handle(context.Background(), conn); err != nil {
				t.Errorf("Handle(%d): %v", i, err)
			}
		}(i)
	}
	wg.Wait()
}

// ---------------------------------------------------------------------------
// Tests: async error handling
// ---------------------------------------------------------------------------

func TestRequest_AsyncExchangeError(t *testing.T) {
	answerRR := mustNewRR("async-err.example.com. 300 IN A 10.0.0.1")

	h := newInitdHandler()
	h.md.async = true
	h.md.ttl = 30 * time.Second

	// Pre-populate cache with expired entry.
	q := new(dns.Msg)
	q.SetQuestion("async-err.example.com.", dns.TypeA)
	respMsg := q.Copy()
	respMsg.Answer = []dns.RR{answerRR}
	key := resolver_util.NewCacheKey(&q.Question[0])
	h.cache.Store(context.Background(), key, respMsg, time.Nanosecond)
	time.Sleep(5 * time.Millisecond)

	done := make(chan struct{})
	mockEx := &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			defer close(done)
			return nil, errors.New("upstream unreachable")
		},
		addr: "udp://8.8.8.8:53",
	}

	h.hop = &mockHop{
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
			return chain.NewNode("ns1", "udp://8.8.8.8:53")
		},
	}
	h.exchangers["ns1"] = mockEx

	// The stale response should still be returned despite async error.
	reply, err := h.request(context.Background(), packDNSQuery("async-err.example.com.", dns.TypeA), newRecObj(), nopLog())
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	mr := new(dns.Msg)
	if err := mr.Unpack(reply); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if len(mr.Answer) != 1 {
		t.Errorf("len(Answer) = %d, want 1 (stale cached)", len(mr.Answer))
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("async exchange did not complete within timeout")
	}
}

// ---------------------------------------------------------------------------
// Tests: write deadline
// ---------------------------------------------------------------------------

func TestHandle_WriteDeadline(t *testing.T) {
	answerRR := mustNewRR("timeout.example.com. 60 IN A 10.0.0.1")
	mockEx := &mockExchanger{
		exchangeFn: func(ctx context.Context, msg []byte) ([]byte, error) {
			mq := new(dns.Msg)
			_ = mq.Unpack(msg)
			resp := mq.Copy()
			resp.Answer = []dns.RR{answerRR}
			return resp.Pack()
		},
		addr: "udp://8.8.8.8:53",
	}

	h := newTestHandler()
	h.md.readTimeout = 50 * time.Millisecond
	h.md.timeout = defaultTimeout
	h.md.bufferSize = defaultBufferSize
	h.cache = resolver_util.NewCache().WithLogger(nopLog())
	h.hop = &mockHop{
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
			return chain.NewNode("ns1", "udp://8.8.8.8:53")
		},
	}
	h.exchangers["ns1"] = mockEx

	conn := &blockingWriteConn{
		readBuf: bytes.NewBuffer(packDNSQuery("timeout.example.com.", dns.TypeA)),
	}
	if err := h.Handle(context.Background(), conn); err == nil {
		t.Fatal("expected error from blocked write")
	}
}

// blockingWriteConn is a net.Conn where Write blocks forever.
type blockingWriteConn struct {
	readBuf *bytes.Buffer
}

func (c *blockingWriteConn) Read(b []byte) (int, error) { return c.readBuf.Read(b) }
func (c *blockingWriteConn) Write(b []byte) (int, error) {
	time.Sleep(200 * time.Millisecond)
	return 0, errors.New("write deadline exceeded")
}
func (c *blockingWriteConn) Close() error { return nil }
func (c *blockingWriteConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53}
}
func (c *blockingWriteConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 12345}
}
func (c *blockingWriteConn) SetDeadline(t time.Time) error      { return nil }
func (c *blockingWriteConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *blockingWriteConn) SetWriteDeadline(t time.Time) error { return nil }
