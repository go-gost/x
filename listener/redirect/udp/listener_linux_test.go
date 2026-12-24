//go:build linux

package udp

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/go-gost/core/common/bufpool"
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

	for _, b := range got {
		bufpool.Put(b)
	}
	if err := server.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	next, err := l.nextDatagram()
	if err != nil {
		t.Fatal(err)
	}
	defer bufpool.Put(next.data)
	if string(next.data) != "other" || !sameUDPAddr(next.src, client2.LocalAddr().(*net.UDPAddr)) || !sameUDPAddr(next.dst, dst) {
		t.Fatalf("next datagram = %+v, want other from %v to %v", next, client2.LocalAddr(), dst)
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

// Simulate Accept reading A1 before creating the connected socket.
// Packets already on the shared socket must stay ordered within each flow.
func TestDrainQueuedInterleaved(t *testing.T) {
	server := listenOriginalDstUDP(t)
	l := &redirectListener{ln: server, md: metadata{readBufferSize: 4096}}
	a, b := udpClient(t), udpClient(t)
	dst := server.LocalAddr().(*net.UDPAddr)
	for _, pkt := range []struct {
		src  *net.UDPConn
		data string
	}{{a, "A1"}, {b, "B1"}, {a, "A2"}, {b, "B2"}} {
		if _, err := pkt.src.WriteToUDP([]byte(pkt.data), dst); err != nil {
			t.Fatal(err)
		}
	}
	if err := server.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, src, err := server.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "A1" {
		t.Fatalf("first packet = %q, %v", buf[:n], err)
	}
	got := l.drainQueued(src, dst)
	if len(got) != 1 || string(got[0]) != "A2" {
		t.Fatalf("queued for A = %q, want [A2]", got)
	}
	bufpool.Put(got[0])
	got = l.drainQueued(b.LocalAddr().(*net.UDPAddr), dst)
	if len(got) != 2 || string(got[0]) != "B1" || string(got[1]) != "B2" {
		t.Fatalf("queued for B = %q, want [B1 B2]", got)
	}
	for _, d := range got {
		bufpool.Put(d)
	}
}
