package local

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/hop"
	xrecorder "github.com/go-gost/x/recorder"
)

// dialSequence returns a hop that yields nodes in order on each Select call
// and repeats the last node once the sequence is exhausted.
func dialSequence(nodes ...*chain.Node) *mockHop {
	var i int
	return &mockHop{
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
			if len(nodes) == 0 {
				return nil
			}
			if i >= len(nodes) {
				return nodes[len(nodes)-1]
			}
			n := nodes[i]
			i++
			return n
		},
	}
}

// countingRouter fails for addresses in fail, succeeds for the rest and
// records every dial attempt. Successful dials return the server half of a
// net.Pipe; tests close result.cc.
type countingRouter struct {
	attempts []string
	fail     map[string]bool
}

func (r *countingRouter) router() *mockRouter {
	return &mockRouter{
		opts: &chain.RouterOptions{},
		dialFn: func(ctx context.Context, network, address string) (net.Conn, error) {
			r.attempts = append(r.attempts, address)
			if r.fail[address] {
				return nil, errors.New("connection refused")
			}
			server, _ := net.Pipe()
			return server, nil
		},
	}
}

func TestDialTarget_RetryOnDialFailure(t *testing.T) {
	rt := &countingRouter{fail: map[string]bool{"10.0.0.1:80": true}}
	h := newInitdHandler(withRouter(rt.router()))
	h.md.maxTries = 3
	h.Forward(dialSequence(
		chain.NewNode("node-a", "10.0.0.1:80"),
		chain.NewNode("node-b", "10.0.0.2:80"),
	))
	ro := &xrecorder.HandlerRecorderObject{}

	res, err := h.dialTarget(context.Background(), newStringConn(nil), ro, nopLog(), "tcp", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer res.cc.Close()

	if len(rt.attempts) != 2 {
		t.Fatalf("expected 2 dial attempts, got %v", rt.attempts)
	}
	if rt.attempts[0] != "10.0.0.1:80" || rt.attempts[1] != "10.0.0.2:80" {
		t.Errorf("unexpected attempt order: %v", rt.attempts)
	}
	if res.target.Name != "node-b" {
		t.Errorf("expected node-b, got %s", res.target.Name)
	}
	if ro.Host != "10.0.0.2:80" {
		t.Errorf("expected recorder host 10.0.0.2:80, got %s", ro.Host)
	}
}

func TestDialTarget_DefaultNoRetry(t *testing.T) {
	rt := &countingRouter{fail: map[string]bool{"10.0.0.1:80": true}}
	h := newInitdHandler(withRouter(rt.router()))
	h.Forward(dialSequence(chain.NewNode("node-a", "10.0.0.1:80")))

	_, err := h.dialTarget(context.Background(), newStringConn(nil), &xrecorder.HandlerRecorderObject{}, nopLog(), "tcp", "")
	if err == nil {
		t.Fatal("expected error")
	}
	if len(rt.attempts) != 1 {
		t.Errorf("expected 1 dial attempt with default maxTries, got %v", rt.attempts)
	}
}

func TestDialTarget_SkipsAlreadyTriedTarget(t *testing.T) {
	rt := &countingRouter{fail: map[string]bool{"10.0.0.1:80": true}}
	h := newInitdHandler(withRouter(rt.router()))
	h.md.maxTries = 5
	// The hop keeps returning the same target, like the last-resort path when
	// every node is marked failed.
	h.Forward(dialSequence(chain.NewNode("node-a", "10.0.0.1:80")))

	_, err := h.dialTarget(context.Background(), newStringConn(nil), &xrecorder.HandlerRecorderObject{}, nopLog(), "tcp", "")
	if err == nil {
		t.Fatal("expected error")
	}
	if len(rt.attempts) != 1 {
		t.Errorf("expected 1 dial attempt for a repeated target, got %v", rt.attempts)
	}
}

func TestDialTarget_StopsOnContextCancel(t *testing.T) {
	rt := &countingRouter{fail: map[string]bool{"10.0.0.1:80": true}}
	h := newInitdHandler(withRouter(rt.router()))
	h.md.maxTries = 3
	h.Forward(dialSequence(chain.NewNode("node-a", "10.0.0.1:80")))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := h.dialTarget(ctx, newStringConn(nil), &xrecorder.HandlerRecorderObject{}, nopLog(), "tcp", "")
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got %v", err)
	}
	if len(rt.attempts) != 0 {
		t.Errorf("expected no dial attempts after cancel, got %v", rt.attempts)
	}
}
