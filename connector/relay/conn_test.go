package relay

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	relayproto "github.com/go-gost/relay"
	xio "github.com/go-gost/x/internal/io"
)

// plainConn is a net.Conn without the half-close interfaces.
type plainConn struct{}

func (c *plainConn) Read(b []byte) (int, error)         { return 0, io.EOF }
func (c *plainConn) Write(b []byte) (int, error)        { return len(b), nil }
func (c *plainConn) Close() error                       { return nil }
func (c *plainConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *plainConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *plainConn) SetDeadline(t time.Time) error      { return nil }
func (c *plainConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *plainConn) SetWriteDeadline(t time.Time) error { return nil }

// halfCloseConn is a net.Conn that also implements the xio half-close
// interfaces, like the QUIC conn does.
type halfCloseConn struct {
	plainConn
	readClosed  bool
	writeClosed bool
}

func (c *halfCloseConn) CloseRead() error  { c.readClosed = true; return nil }
func (c *halfCloseConn) CloseWrite() error { c.writeClosed = true; return nil }

// tcpConn embeds the net.Conn interface, so the half-close methods of the
// conn it wraps are not promoted. Pipe's halfClose then always falls back
// to dst.Close(), which tears down the whole connection instead of
// half-closing it.
func TestTCPConnExposesHalfClose(t *testing.T) {
	inner := &halfCloseConn{}
	tc := &tcpConn{Conn: inner}

	cr, ok := interface{}(tc).(xio.CloseRead)
	if !ok {
		t.Fatal("tcpConn does not implement xio.CloseRead")
	}
	cw, ok := interface{}(tc).(xio.CloseWrite)
	if !ok {
		t.Fatal("tcpConn does not implement xio.CloseWrite")
	}

	if err := cr.CloseRead(); err != nil {
		t.Fatal(err)
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if !inner.readClosed {
		t.Error("CloseRead was not forwarded to the wrapped conn")
	}
	if !inner.writeClosed {
		t.Error("CloseWrite was not forwarded to the wrapped conn")
	}
}

// When the wrapped conn does not support half-close, tcpConn must report
// ErrUnsupported so that halfClose falls back to a full close.
func TestTCPConnHalfCloseUnsupported(t *testing.T) {
	tc := &tcpConn{Conn: &plainConn{}}

	cr, ok := interface{}(tc).(xio.CloseRead)
	if !ok {
		t.Fatal("tcpConn does not implement xio.CloseRead")
	}
	if err := cr.CloseRead(); !errors.Is(err, xio.ErrUnsupported) {
		t.Fatalf("CloseRead = %v, want %v", err, xio.ErrUnsupported)
	}

	cw, ok := interface{}(tc).(xio.CloseWrite)
	if !ok {
		t.Fatal("tcpConn does not implement xio.CloseWrite")
	}
	if err := cw.CloseWrite(); !errors.Is(err, xio.ErrUnsupported) {
		t.Fatalf("CloseWrite = %v, want %v", err, xio.ErrUnsupported)
	}
}

// The wrapped conn is a net.Conn, so the rest of the interface must keep
// working.
func TestTCPConnStillAConn(t *testing.T) {
	tc := &tcpConn{Conn: &plainConn{}}
	var _ net.Conn = tc

	// A read deadline must reach the wrapped conn.
	if err := tc.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
}

// A UDP caller may read first (for example a handler sniffing the server
// response). udpConn buffers the request header until the first Write, so Read
// has to flush it before waiting for the response or the peer never answers.
func TestUDPConnReadSendsBufferedRequest(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	req := &relayproto.Request{
		Version: relayproto.Version1,
		Cmd:     relayproto.CmdConnect | relayproto.FUDP,
		Features: []relayproto.Feature{
			&relayproto.NetworkFeature{Network: relayproto.NetworkUDP},
		},
	}
	wbuf := &bytes.Buffer{}
	if _, err := req.WriteTo(wbuf); err != nil {
		t.Fatal(err)
	}
	cc := &udpConn{Conn: client, wbuf: wbuf}

	serverErr := make(chan error, 1)
	go func() {
		var got relayproto.Request
		if _, err := got.ReadFrom(server); err != nil {
			serverErr <- err
			return
		}
		resp := &relayproto.Response{Version: relayproto.Version1, Status: relayproto.StatusOK}
		if _, err := resp.WriteTo(server); err != nil {
			serverErr <- err
			return
		}
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], 5)
		if _, err := server.Write(append(hdr[:], "hello"...)); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	n, err := cc.Read(buf)
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if string(buf[:n]) != "hello" {
		t.Fatalf("Read() = %q, want %q", buf[:n], "hello")
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server: %v", err)
	}
}

// If Read times out before the relay response arrives, respRead must stay
// false so the next Read still parses the response header before reading
// datagram framing.
func TestUDPConnReadTimeoutRetry(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	req := &relayproto.Request{
		Version: relayproto.Version1,
		Cmd:     relayproto.CmdConnect | relayproto.FUDP,
		Features: []relayproto.Feature{
			&relayproto.NetworkFeature{Network: relayproto.NetworkUDP},
		},
	}
	wbuf := &bytes.Buffer{}
	if _, err := req.WriteTo(wbuf); err != nil {
		t.Fatal(err)
	}
	cc := &udpConn{Conn: client, wbuf: wbuf}

	sendResp := make(chan struct{})
	serverErr := make(chan error, 1)
	go func() {
		var got relayproto.Request
		if _, err := got.ReadFrom(server); err != nil {
			serverErr <- err
			return
		}
		<-sendResp
		resp := &relayproto.Response{Version: relayproto.Version1, Status: relayproto.StatusOK}
		if _, err := resp.WriteTo(server); err != nil {
			serverErr <- err
			return
		}
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], 5)
		if _, err := server.Write(append(hdr[:], "world"...)); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	if err := client.SetReadDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	if _, err := cc.Read(buf); err == nil {
		t.Fatal("first Read() unexpectedly succeeded before response was sent")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("first Read() error = %v, want timeout", err)
	}

	close(sendResp)
	if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, err := cc.Read(buf)
	if err != nil {
		t.Fatalf("second Read() error = %v", err)
	}
	if string(buf[:n]) != "world" {
		t.Fatalf("second Read() = %q, want %q", buf[:n], "world")
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server: %v", err)
	}
}
