package udp

import (
	"errors"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-gost/core/common/bufpool"
)

func udpTestConn(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// The handler narrows the read deadline to bound QUIC sniffing. The TTL is the
// flow's idle timeout and must not replace a shorter deadline the caller set:
// a split ClientHello waiting for its second datagram should time out at the
// sniff deadline, not after the whole idle TTL.
func TestRedirConnReadKeepsShorterCallerDeadline(t *testing.T) {
	conn := udpTestConn(t)
	rc := &redirConn{Conn: conn, ttl: time.Second}

	if err := rc.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err := rc.Read(make([]byte, 64))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Read() = nil, want timeout")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("Read() error = %v, want timeout", err)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("Read() waited %v, want the 50ms caller deadline instead of the 1s TTL", elapsed)
	}
}

func TestRedirConnReadUsesTTLWithoutCallerDeadline(t *testing.T) {
	conn := udpTestConn(t)
	rc := &redirConn{Conn: conn, ttl: 80 * time.Millisecond}
	if err := rc.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err := rc.Read(make([]byte, 64))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Read() = nil, want timeout")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("Read() error = %v, want timeout", err)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("Read() waited %v, want roughly the 80ms TTL", elapsed)
	}
}

func TestRedirConnDeliversQueuedDatagramsInOrder(t *testing.T) {
	conn := udpTestConn(t)
	first := bufpool.Get(4096)
	copy(first, "first")
	first = first[:5]
	second := bufpool.Get(4096)
	copy(second, "second")
	second = second[:6]
	rc := &redirConn{Conn: conn, bufs: [][]byte{first, second}}

	buf := make([]byte, 64)
	for _, want := range []string{"first", "second"} {
		n, err := rc.Read(buf)
		if err != nil {
			t.Fatalf("Read() error = %v", err)
		}
		if got := string(buf[:n]); got != want {
			t.Fatalf("Read() = %q, want %q", got, want)
		}
	}
}

func TestRedirConnExpiredDeadlineKeepsQueuedData(t *testing.T) {
	data := bufpool.Get(1)
	data[0] = 'x'
	rc := &redirConn{Conn: udpTestConn(t), ttl: time.Second, bufs: [][]byte{data}}
	defer rc.Close()
	if err := rc.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	if _, err := rc.Read(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expired Read = %v, want deadline exceeded", err)
	}
	if err := rc.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if n, err := rc.Read(buf[:]); err != nil || n != 1 || buf[0] != 'x' {
		t.Fatalf("Read after reset = %q, %v", buf[:n], err)
	}
}

func TestRedirConnPendingReadDeadline(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		initial, update, want time.Duration
	}{
		{"shorten", 0, 2 * time.Second, 2 * time.Second},
		{"extend", 2 * time.Second, 4 * time.Second, 4 * time.Second},
		{"clear", 2 * time.Second, 0, 5 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, peer := net.Pipe()
				defer c.Close()
				defer peer.Close()
				rc := &redirConn{Conn: c, ttl: 5 * time.Second}
				start := time.Now()
				if tc.initial != 0 {
					if err := rc.SetReadDeadline(start.Add(tc.initial)); err != nil {
						t.Fatal(err)
					}
				}
				done := make(chan error, 1)
				go func() {
					_, err := rc.Read(make([]byte, 1))
					done <- err
				}()
				synctest.Wait() // The read is blocked inside net.Pipe.
				time.Sleep(time.Second)
				var deadline time.Time
				if tc.update != 0 {
					deadline = start.Add(tc.update)
				}
				if err := rc.SetReadDeadline(deadline); err != nil {
					t.Fatal(err)
				}
				if err := <-done; !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("Read = %v, want deadline exceeded", err)
				}
				if got := time.Since(start); got != tc.want {
					t.Fatalf("Read timed out after %v, want %v", got, tc.want)
				}
			})
		})
	}
}
