package udp

import (
	"errors"
	"net"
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

// Use an already-expired deadline to exercise the state after Pipe's
// half-close timeout without sleeping for ten seconds.
func TestListenerPeerDeadlineIsolation(t *testing.T) {
	for _, mode := range []struct {
		name      string
		stateless bool
	}{{"stateful", false}, {"stateless", true}} {
		t.Run(mode.name, func(t *testing.T) {
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ln := NewListener(pc, &ListenConfig{
				Backlog: 4, ReadQueueSize: 4, ReadBufferSize: 64,
				TTL: time.Minute, Keepalive: true, Stateless: mode.stateless, Logger: &nopLogger{},
			})
			defer ln.Close()
			// Bound Accept even if the listener stops dispatching packets.
			defer time.AfterFunc(3*time.Second, func() { pc.Close() }).Stop()
			accept := func() (net.Conn, net.Conn) {
				t.Helper()
				client, err := net.Dial("udp4", ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { client.Close() })
				if _, err := client.Write([]byte("q")); err != nil {
					t.Fatal(err)
				}
				peer, err := ln.Accept()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { peer.Close() })
				return peer, client
			}
			reply := func(peer, client net.Conn) {
				t.Helper()
				if _, err := peer.Write([]byte("r")); err != nil {
					t.Fatal(err)
				}
				if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				var b [1]byte
				if n, err := client.Read(b[:]); err != nil || n != 1 || b[0] != 'r' {
					t.Fatalf("client got %q, %v", b, err)
				}
			}
			a, ca := accept()
			b, cb := accept()
			past := time.Unix(1, 0)
			if err := a.SetWriteDeadline(past); err != nil {
				t.Fatal(err)
			}
			if _, err := a.Write([]byte("x")); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("expired Write: %v", err)
			}
			reply(b, cb)
			if err := a.SetWriteDeadline(time.Time{}); err != nil {
				t.Fatal(err)
			}
			reply(a, ca)

			if err := a.SetDeadline(past); err != nil {
				t.Fatal(err)
			}
			packet := a.(net.PacketConn)
			if _, err := packet.WriteTo([]byte("x"), a.RemoteAddr()); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("expired WriteTo: %v", err)
			}
			var buf [1]byte
			if _, _, err := packet.ReadFrom(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("expired ReadFrom: %v", err)
			}
			reply(b, cb)
			reply(accept())
			if err := a.SetDeadline(time.Time{}); err != nil {
				t.Fatal(err)
			}
			if n, err := a.Read(buf[:]); err != nil || n != 1 || buf[0] != 'q' {
				t.Fatalf("read after reset: %q, %v", buf, err)
			}
			reply(a, ca)
		})
	}
}
