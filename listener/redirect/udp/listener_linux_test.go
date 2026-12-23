//go:build linux

package udp

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func listenOriginalDstUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				if err := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1); err != nil {
					t.Errorf("set IP_RECVORIGDSTADDR: %v", err)
				}
			})
		},
	}
	pc, err := lc.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	conn := pc.(*net.UDPConn)
	t.Cleanup(func() { conn.Close() })
	return conn
}

func udpClient(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen client udp: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// Packets for a flow that arrive before its transparent socket exists are
// queued on the shared listener by TPROXY. A burst such as a split QUIC
// ClientHello must be moved into the same flow rather than becoming separate
// sessions, while the next flow's packet stays queued.
func TestDrainQueuedDatagramsForSameFlow(t *testing.T) {
	server := listenOriginalDstUDP(t)
	l := &redirectListener{ln: server, md: metadata{readBufferSize: 4096}}
	client1 := udpClient(t)
	client2 := udpClient(t)
	dst := server.LocalAddr().(*net.UDPAddr)

	for _, payload := range []string{"one", "two", "three"} {
		if _, err := client1.WriteToUDP([]byte(payload), dst); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := client2.WriteToUDP([]byte("other"), dst); err != nil {
		t.Fatal(err)
	}

	got := l.drainQueued(client1.LocalAddr().(*net.UDPAddr), dst)
	if len(got) != 3 {
		t.Fatalf("drainQueued() drained %d datagrams, want 3", len(got))
	}
	for i, want := range []string{"one", "two", "three"} {
		if string(got[i]) != want {
			t.Fatalf("drained datagram %d = %q, want %q", i, got[i], want)
		}
	}

	buf := make([]byte, 64)
	n, raddr, _, err := readFromUDP(server, buf)
	if err != nil {
		t.Fatalf("read next flow: %v", err)
	}
	if got := string(buf[:n]); got != "other" {
		t.Fatalf("next queued datagram = %q, want other", got)
	}
	if !sameUDPAddr(raddr, client2.LocalAddr().(*net.UDPAddr)) {
		t.Fatalf("next queued datagram source = %v, want %v", raddr, client2.LocalAddr())
	}
}

func TestDrainQueuedStopsAtOtherFlow(t *testing.T) {
	server := listenOriginalDstUDP(t)
	l := &redirectListener{ln: server, md: metadata{readBufferSize: 4096}}
	client1 := udpClient(t)
	client2 := udpClient(t)
	dst := server.LocalAddr().(*net.UDPAddr)

	if _, err := client2.WriteToUDP([]byte("other"), dst); err != nil {
		t.Fatal(err)
	}
	if _, err := client1.WriteToUDP([]byte("mine"), dst); err != nil {
		t.Fatal(err)
	}

	if got := l.drainQueued(client1.LocalAddr().(*net.UDPAddr), dst); len(got) != 0 {
		t.Fatalf("drainQueued() = %d datagrams, want none (head belongs to another flow)", len(got))
	}
	buf := make([]byte, 64)
	n, _, _, err := readFromUDP(server, buf)
	if err != nil {
		t.Fatalf("read other flow: %v", err)
	}
	if got := string(buf[:n]); got != "other" {
		t.Fatalf("queued datagram = %q, want other", got)
	}
}

func TestDrainQueuedReturnsWhenEmpty(t *testing.T) {
	server := listenOriginalDstUDP(t)
	l := &redirectListener{ln: server, md: metadata{readBufferSize: 4096}}
	dummy := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
	start := time.Now()
	if got := l.drainQueued(dummy, dummy); len(got) != 0 {
		t.Fatalf("drainQueued() = %d datagrams, want none", len(got))
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("drainQueued() blocked for %v on an empty socket", elapsed)
	}
}
