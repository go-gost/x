package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func newTestSSHConnPair(t *testing.T) (clientConn net.Conn, client *ssh.Client, serverChans <-chan ssh.NewChannel) {
	t.Helper()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	srvCfg := &ssh.ServerConfig{NoClientAuth: true}
	srvCfg.AddHostKey(signer)

	type srvResult struct {
		sc    *ssh.ServerConn
		chans <-chan ssh.NewChannel
		err   error
	}
	srvDone := make(chan srvResult, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			srvDone <- srvResult{err: err}
			return
		}
		sc, chans, reqs, err := ssh.NewServerConn(raw, srvCfg)
		if err != nil {
			raw.Close()
			srvDone <- srvResult{err: err}
			return
		}
		go ssh.DiscardRequests(reqs)
		srvDone <- srvResult{sc: sc, chans: chans}
	}()

	rawClient, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	cliCfg := &ssh.ClientConfig{
		User:            "test",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	cc, chans, reqs, err := ssh.NewClientConn(rawClient, ln.Addr().String(), cliCfg)
	if err != nil {
		rawClient.Close()
		t.Fatalf("new ssh client conn: %v", err)
	}
	client = ssh.NewClient(cc, chans, reqs)
	t.Cleanup(func() {
		rawClient.Close()
		client.Close()
	})

	res := <-srvDone
	if res.err != nil {
		t.Fatalf("new ssh server conn: %v", res.err)
	}
	t.Cleanup(func() { res.sc.Close() })

	return rawClient, client, res.chans
}

func TestSSHConnDeadlineDoesNotAffectSharedConn(t *testing.T) {
	rawClient, client, serverChans := newTestSSHConnPair(t)

	openPair := func() (net.Conn, ssh.Channel) {
		t.Helper()
		type acceptRes struct {
			ch  ssh.Channel
			err error
		}
		accepted := make(chan acceptRes, 1)
		go func() {
			nc := <-serverChans
			if nc == nil {
				accepted <- acceptRes{err: errors.New("server channel stream closed")}
				return
			}
			srvCh, srvReqs, err := nc.Accept()
			if err != nil {
				accepted <- acceptRes{err: err}
				return
			}
			go ssh.DiscardRequests(srvReqs)
			accepted <- acceptRes{ch: srvCh}
		}()

		ch, reqs, err := client.OpenChannel(GostSSHTunnelRequest, nil)
		if err != nil {
			t.Fatalf("open channel: %v", err)
		}
		go ssh.DiscardRequests(reqs)

		ar := <-accepted
		if ar.err != nil {
			t.Fatalf("accept server channel: %v", ar.err)
		}

		c := NewConn(rawClient, ch)
		t.Cleanup(func() {
			c.Close()
			ar.ch.Close()
		})
		return c, ar.ch
	}

	a, srvA := openPair()
	b, srvB := openPair()

	past := time.Unix(1, 0)
	if err := a.SetWriteDeadline(past); err == nil {
		t.Errorf("SetWriteDeadline expected unsupported error, got nil")
	}
	if err := a.SetReadDeadline(past); err == nil {
		t.Errorf("SetReadDeadline expected unsupported error, got nil")
	}
	if err := a.SetDeadline(past); err == nil {
		t.Errorf("SetDeadline expected unsupported error, got nil")
	}

	assertDeliver := func(name string, src net.Conn, dst ssh.Channel) {
		t.Helper()
		payload := []byte("ping")
		errCh := make(chan error, 1)
		go func() {
			buf := make([]byte, len(payload))
			_, err := io.ReadFull(dst, buf)
			if err != nil {
				errCh <- err
				return
			}
			if string(buf) != string(payload) {
				errCh <- io.ErrUnexpectedEOF
				return
			}
			errCh <- nil
		}()

		if _, err := src.Write(payload); err != nil {
			t.Fatalf("%s write failed: %v", name, err)
		}
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("%s peer read failed: %v", name, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s peer did not receive data in time", name)
		}
	}

	for range 3 {
		assertDeliver("channel-B", b, srvB)
	}
	assertDeliver("channel-A", a, srvA)
}

func TestSSHConnDoesNotPromoteUnderlyingHalfClose(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		if c, err := ln.Accept(); err == nil {
			c.Close()
		}
	}()

	tcpConn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer tcpConn.Close()
	<-done

	c := NewConn(tcpConn, nil)
	if _, ok := c.(interface{ CloseRead() error }); ok {
		t.Fatalf("sshConn unexpectedly promotes CloseRead from underlying net.Conn")
	}
	if _, ok := c.(interface{ CloseWrite() error }); ok {
		t.Fatalf("sshConn unexpectedly promotes CloseWrite from underlying net.Conn")
	}
	if c.LocalAddr() == nil || c.RemoteAddr() == nil {
		t.Fatalf("expected non-nil local/remote addr, got local=%v remote=%v", c.LocalAddr(), c.RemoteAddr())
	}
}
