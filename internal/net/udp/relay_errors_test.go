package udp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

var (
	failAddr = &net.UDPAddr{IP: net.IPv4zero, Port: 0}
	okAddr   = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
)

func sendError(network string, errno syscall.Errno) error {
	return &net.OpError{Op: "write", Net: network, Addr: failAddr, Err: os.NewSyscallError("sendto", errno)}
}

// relayPair wires two mock conns so that one side reads a datagram for
// failAddr and then one for okAddr, and the other side's write fails for
// failAddr with sendErr. Each side blocks in ReadFrom once its input is spent,
// until the relay closes it.
func relayPair(sendErr error) (src, dst *mockPacketConn, delivered chan net.Addr) {
	src, dst = newMockPacketConn(), newMockPacketConn()
	delivered = make(chan net.Addr, 2)

	queue := []net.Addr{failAddr, okAddr}
	src.readFn = func(b []byte) (int, net.Addr, error) {
		if len(queue) > 0 {
			addr := queue[0]
			queue = queue[1:]
			return copy(b, "datagram"), addr, nil
		}
		<-src.closedCh
		return 0, nil, net.ErrClosed
	}
	dst.readFn = func(b []byte) (int, net.Addr, error) {
		<-dst.closedCh
		return 0, nil, net.ErrClosed
	}
	dst.writeFn = func(b []byte, addr net.Addr) (int, error) {
		if addr.String() == failAddr.String() {
			return 0, sendErr
		}
		delivered <- addr
		return len(b), nil
	}
	return src, dst, delivered
}

func runRelay(t *testing.T, src, dst *mockPacketConn, reverse, recover bool) chan error {
	t.Helper()
	pc1, pc2 := src, dst
	if reverse {
		pc1, pc2 = dst, src
	}
	r := NewRelay(pc1, pc2).WithLogger(&nopLogger{})
	if recover {
		r = r.WithRecoverableSendErrors()
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	return done
}

func TestRelay_RecoverableSendErrorDropsDatagram(t *testing.T) {
	cases := map[string]error{
		"DNS lookup failure":     &net.DNSError{Err: "no such host", Name: "gone.invalid", IsNotFound: true},
		"unresolved destination": fmt.Errorf("udp: cannot resolve gone.invalid: %w", ErrUnresolved),
		"invalid address":        &net.AddrError{Err: "missing port in address", Addr: "gone.invalid"},
	}
	for name, errno := range recoverableErrnos {
		cases[name] = sendError("udp", errno)
	}
	for name, sendErr := range cases {
		for _, reverse := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reverse=%v", name, reverse), func(t *testing.T) {
				src, dst, delivered := relayPair(sendErr)
				done := runRelay(t, src, dst, reverse, true)

				select {
				case addr := <-delivered:
					if addr.String() != okAddr.String() {
						t.Fatalf("delivered to %v, want %v", addr, okAddr)
					}
				case err := <-done:
					t.Fatalf("relay ended on a recoverable send error: %v", err)
				case <-time.After(2 * time.Second):
					t.Fatal("datagram after the failed send was never delivered")
				}
				select {
				case err := <-done:
					t.Fatalf("relay ended after delivering: %v", err)
				default:
				}
			})
		}
	}
}

func TestRelay_TerminalSendErrorEndsRelay(t *testing.T) {
	cases := map[string]error{
		"closed conn": net.ErrClosed,
		"closed pipe": io.ErrClosedPipe,
		"EPIPE":       sendError("udp", syscall.EPIPE),
		"ECONNRESET":  sendError("udp", syscall.ECONNRESET),
		// A stream transport carrying the datagrams reports a dead peer
		// with the same errno a UDP socket uses for one destination.
		"unreachable over TCP": sendError("tcp", unreachableErrno),
		"unknown error":        errors.New("transport failed"),
	}
	for name, sendErr := range cases {
		for _, reverse := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reverse=%v", name, reverse), func(t *testing.T) {
				src, dst, _ := relayPair(sendErr)
				done := runRelay(t, src, dst, reverse, true)

				select {
				case err := <-done:
					if !errors.Is(err, sendErr) {
						t.Fatalf("relay ended with %v, want %v", err, sendErr)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("relay kept running after a terminal send error")
				}
				if !src.isClosed() || !dst.isClosed() {
					t.Fatal("relay ended without closing both conns")
				}
			})
		}
	}
}

// Relays that do not opt in keep ending on any send error.
func TestRelay_SendErrorEndsRelayByDefault(t *testing.T) {
	sendErr := sendError("udp", unreachableErrno)
	src, dst, _ := relayPair(sendErr)
	done := runRelay(t, src, dst, false, false)

	select {
	case err := <-done:
		if !errors.Is(err, sendErr) {
			t.Fatalf("relay ended with %v, want %v", err, sendErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("relay without WithRecoverableSendErrors survived a send error")
	}
}

// The kernel's own error for an unusable destination (EINVAL on Linux,
// EHOSTUNREACH on macOS) must drop that datagram and leave the socket working.
func TestRelay_RealSocketSurvivesUnusableDestination(t *testing.T) {
	target, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	remote, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}

	client := newMockPacketConn()
	queue := []net.Addr{failAddr, target.LocalAddr()}
	client.readFn = func(b []byte) (int, net.Addr, error) {
		if len(queue) > 0 {
			addr := queue[0]
			queue = queue[1:]
			return copy(b, "datagram"), addr, nil
		}
		<-client.closedCh
		return 0, nil, net.ErrClosed
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- NewRelay(client, remote).WithLogger(&nopLogger{}).WithRecoverableSendErrors().Run(ctx)
	}()

	target.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := target.ReadFrom(make([]byte, 64)); err != nil {
		select {
		case err := <-done:
			t.Fatalf("relay ended on the unusable destination: %v", err)
		default:
			t.Fatalf("datagram after the unusable destination never arrived: %v", err)
		}
	}
}
