package tungo

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/go-gost/core/handler"
	ictx "github.com/go-gost/x/internal/ctx"
	tun_util "github.com/go-gost/x/internal/util/tun"
	xlogger "github.com/go-gost/x/logger"
	xmetadata "github.com/go-gost/x/metadata"
)

// The handler is handed to services as a handler.Handler that is also an
// io.Closer; both halves of that shape must stay intact.
var _ io.Closer = (*tungoHandler)(nil)

func newTestHandler(t *testing.T) *tungoHandler {
	t.Helper()

	got := NewHandler(handler.LoggerOption(xlogger.Nop()))
	h, ok := got.(*tungoHandler)
	if !ok {
		t.Fatalf("NewHandler returned %T, want *tungoHandler", got)
	}
	if err := h.Init(xmetadata.NewMetadata(nil)); err != nil {
		t.Fatalf("Init: %v", err)
	}
	return h
}

func tunContext() context.Context {
	md := xmetadata.NewMetadata(map[string]any{
		"config": &tun_util.Config{MTU: 1400},
	})
	return ictx.ContextWithMetadata(context.Background(), md)
}

// waitForStack polls the handler through its own lock until Handle has
// published the stack, and fails the test if that does not happen within
// timeout. Polling instead of sleeping is what makes the race test below
// deterministic: with a fixed sleep a loaded machine can reach Close before the
// publish, both Closes then see a nil stack, and the test would pass through
// the "already closed" branch without ever exercising the pointer pair it
// exists to guard.
func waitForStack(t *testing.T, h *tungoHandler, timeout time.Duration) {
	t.Helper()

	deadline := time.Now().Add(timeout)
	for {
		h.mu.Lock()
		published := h.stack != nil
		h.mu.Unlock()
		if published {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("Handle did not publish the stack within %s", timeout)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestHandlerCloseRacesHandle closes the handler while Handle is bringing the
// stack up: the pointer writes/reads must be synchronized, Close must be
// idempotent, and Handle must return.
func TestHandlerCloseRacesHandle(t *testing.T) {
	// The net.Pipe pair is the tun device. Handle owns the device end and closes
	// it on return (defer conn.Close). The peer end is closed explicitly further
	// down -- not deferred -- because closing it is what makes the link
	// endpoint's read fail and lets Handle leave stack.Wait before this test
	// waits on it; a deferred close would only run afterwards.
	device, peer := net.Pipe()

	h := newTestHandler(t)

	done := make(chan error, 1)
	go func() {
		done <- h.Handle(tunContext(), device)
	}()

	waitForStack(t, h, 5*time.Second)

	// The poll above proves the stack was published, hence that Handle took the
	// publish branch rather than the "already closed" one. It must also still be
	// parked in stack.Wait: a returned Handle here would mean Close no longer
	// races with the pointer pair this test guards.
	select {
	case err := <-done:
		t.Fatalf("Handle returned before Close although the stack was published: %v", err)
	default:
	}

	// Both closes may land concurrently: exactly one must release the stack and
	// both must report success.
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = h.Close()
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("Close #%d: %v", i+1, err)
		}
	}

	// Close must take the stack away from the handler, which is what makes the
	// second Close a no-op instead of a second stack.Close.
	h.mu.Lock()
	left := h.stack
	h.mu.Unlock()
	if left != nil {
		t.Fatal("Close left the stack published on the handler")
	}

	// The link endpoint is still blocked reading the device; closing the peer
	// side releases it so Handle can return. A real device does the same when
	// the VPN goes away.
	peer.Close()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Handle: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Handle did not return after Close")
	}
}

// TestHandlerCloseBeforeHandle covers Close landing before Handle publishes the
// stack: the freshly created stack must be closed instead of waited on.
func TestHandlerCloseBeforeHandle(t *testing.T) {
	device, peer := net.Pipe()
	defer peer.Close()

	h := newTestHandler(t)
	if err := h.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- h.Handle(tunContext(), device)
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Handle: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Handle did not return after Close")
	}
}
