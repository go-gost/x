package udp

import (
	"errors"
	"os"
	"testing"
	"time"
)

func TestConnReadDeadlineIsPerPeer(t *testing.T) {
	pc := newMockPacketConn()
	c := newConn(pc, pc.LocalAddr(), pc.RemoteAddr(), 1, true)
	defer c.Close()
	result := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 1))
		result <- err
	}()
	if err := c.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-pc.deadlineCh:
		t.Error("peer deadline applied to the shared listener")
	default:
	}
	select {
	case err := <-result:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("read error = %v, want deadline exceeded", err)
		}
	case <-time.After(time.Second):
		t.Fatal("peer read still blocked after deadline")
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := c.WriteQueue([]byte("x")); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if n, err := c.Read(b[:]); err != nil || n != 1 || b[0] != 'x' {
		t.Fatalf("read after clearing deadline = %q, %v", b, err)
	}
}
