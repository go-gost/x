package udp

import (
	"errors"
	"net"
	"testing"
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
