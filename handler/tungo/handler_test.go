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

// deviceConn is a net.Conn that reports the first read the stack performs.
// The link endpoint reads from the device as soon as it is attached, which is
// the only side effect of Handle that a test can observe without touching the
// stack pointer Handle publishes.
type deviceConn struct {
	net.Conn

	readOnce sync.Once
	read     chan struct{}
}

func newDeviceConn(c net.Conn) *deviceConn {
	return &deviceConn{Conn: c, read: make(chan struct{})}
}

func (c *deviceConn) Read(p []byte) (int, error) {
	c.readOnce.Do(func() { close(c.read) })
	return c.Conn.Read(p)
}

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

// TestHandlerCloseRacesHandle closes the handler while Handle is bringing the
// stack up: the pointer writes/reads must be synchronized, Close must be
// idempotent, and Handle must return.
func TestHandlerCloseRacesHandle(t *testing.T) {
	device, peer := net.Pipe()
	defer peer.Close()

	conn := newDeviceConn(device)
	h := newTestHandler(t)

	done := make(chan error, 1)
	go func() {
		done <- h.Handle(tunContext(), conn)
	}()

	select {
	case <-conn.read:
	case <-time.After(5 * time.Second):
		t.Fatal("the stack never started reading from the device")
	}

	// The read above happens while core.CreateStack is still running, so give
	// Handle a moment to publish the stack before closing.
	time.Sleep(100 * time.Millisecond)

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
		done <- h.Handle(tunContext(), newDeviceConn(device))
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
