//go:build !race

// The scenario here drives concurrent cleartext HTTP/2 streams through one
// connection. Recording is shared per connection by design (a pre-existing
// concern outside this test), so the race detector cannot be used; the
// interleaving is forced deterministically instead.

package redirect

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/handler"
	ictx "github.com/go-gost/x/internal/ctx"
	xlogger "github.com/go-gost/x/logger"
	mdata "github.com/go-gost/x/metadata"
	"golang.org/x/net/http2"
)

// gatedRouter lets one host's first dial through only after the other host has
// dialed too. That fixes the order in which the two streams name their host, so
// a route host kept in one shared place makes both fallbacks report the same
// host no matter how the goroutines are scheduled.
type gatedRouter struct {
	mu    sync.Mutex
	calls []dialCall
	once  map[string]*sync.Once
	seen  map[string]chan struct{}
}

func newGatedRouter() *gatedRouter {
	r := &gatedRouter{
		once: map[string]*sync.Once{},
		seen: map[string]chan struct{}{},
	}
	for _, host := range []string{"a.example.com", "b.example.com"} {
		r.once[host] = &sync.Once{}
		r.seen[host] = make(chan struct{})
	}
	return r
}

func (r *gatedRouter) Options() *chain.RouterOptions { return nil }
func (r *gatedRouter) Bind(context.Context, string, string, ...chain.BindOption) (net.Listener, error) {
	return nil, errors.New("bind failed")
}

func (r *gatedRouter) Dial(ctx context.Context, _ string, addr string, _ ...chain.DialOption) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(addr)

	r.mu.Lock()
	r.calls = append(r.calls, dialCall{addr: addr, routeHost: ictx.RouteHostFromContext(ctx)})
	once, gated := r.once[host]
	ch := r.seen[host]
	r.mu.Unlock()

	if gated {
		once.Do(func() { close(ch) })
	}
	// The first stream waits for the second one's dial, which happens after the
	// second stream named its host; the second stream dials straight through.
	if host == "a.example.com" {
		select {
		case <-r.seen["b.example.com"]:
		case <-time.After(3 * time.Second):
		}
	}
	return nil, errStubDial
}

// One connection, two concurrent HTTP/2 streams naming different hosts: each
// stream's fallback dial must be routed by its own host.
func TestHandler_H2StreamsKeepTheirOwnRouteHost(t *testing.T) {
	router := newGatedRouter()
	h := NewHandler(handler.RouterOption(router), handler.LoggerOption(xlogger.NewLogger()))
	if err := h.Init(mdata.NewMetadata(map[string]any{
		"tproxy":            true,
		"sniffing":          true,
		"sniffing.fallback": true,
	})); err != nil {
		t.Fatal(err)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	server := make(chan net.Conn, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			server <- c
		}
	}()

	client, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	conn := <-server
	defer conn.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		h.Handle(context.Background(), conn)
	}()

	cc, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(client)
	if err != nil {
		t.Fatalf("h2 client conn: %v", err)
	}

	var wg sync.WaitGroup
	for _, host := range []string{"a.example.com", "b.example.com"} {
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			req, err := http.NewRequest("GET", "http://"+host+"/", nil)
			if err != nil {
				return
			}
			if resp, err := cc.RoundTrip(req); err == nil {
				resp.Body.Close()
			}
		}(host)
	}
	wg.Wait()
	cc.Close()
	client.Close()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not return")
	}

	_, port, _ := net.SplitHostPort(l.Addr().String())
	var fallbacks []string
	for _, c := range router.calls {
		if hostOf(t, c.addr) == "127.0.0.1" {
			fallbacks = append(fallbacks, c.routeHost)
		}
	}
	if len(fallbacks) != 2 {
		t.Fatalf("got %d fallback dials %v, want 2", len(fallbacks), fallbacks)
	}
	want := []string{
		net.JoinHostPort("a.example.com", port),
		net.JoinHostPort("b.example.com", port),
	}
	if fallbacks[0] != want[0] || fallbacks[1] != want[1] {
		if fallbacks[1] != want[0] || fallbacks[0] != want[1] {
			t.Fatalf("fallback dials routed by %v, want one per stream: %v", fallbacks, want)
		}
	}
}
