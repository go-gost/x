package v5

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// A relay that ends must close the control connection, so the client sees the
// association end instead of sending into a relay that no longer exists.
func TestServeAssociation_RelayEndClosesControlConn(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()

	done := make(chan struct{})
	go func() {
		serveAssociation(context.Background(), func(context.Context) error {
			return errors.New("transport failed")
		}, server, testLogger())
		close(done)
	}()

	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("client read %v, want io.EOF from a closed control connection", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serveAssociation kept running after the relay ended")
	}
}

// A client that closes the control connection stops the relay, and the
// association is not over until the relay has returned.
func TestServeAssociation_ClientCloseStopsRelay(t *testing.T) {
	server, client := net.Pipe()

	started := make(chan struct{})
	var relayReturned atomic.Bool
	done := make(chan struct{})
	go func() {
		serveAssociation(context.Background(), func(ctx context.Context) error {
			close(started)
			<-ctx.Done()
			time.Sleep(50 * time.Millisecond) // the relay still closing its sockets
			relayReturned.Store(true)
			return ctx.Err()
		}, server, testLogger())
		close(done)
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("relay was never started")
	}
	client.Close()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serveAssociation kept running after the client closed")
	}
	if !relayReturned.Load() {
		t.Fatal("serveAssociation returned while the relay was still running")
	}
}
