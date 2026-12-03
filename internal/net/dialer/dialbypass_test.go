package dialer

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/go-gost/core/bypass"
	ictx "github.com/go-gost/x/internal/ctx"
)

// cidrBypass is a minimal blacklist bypass: it refuses literal IPs inside nets
// and records every address it was asked about.
type cidrBypass struct {
	network string
	nets    []*net.IPNet
	seen    []string
}

func (b *cidrBypass) IsWhitelist() bool { return false }

func (b *cidrBypass) Contains(_ context.Context, network, addr string, _ ...bypass.Option) bool {
	if b.network != "" && network != b.network {
		return false
	}
	b.seen = append(b.seen, addr)
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false // hostnames never match a CIDR - the gap this feature closes
	}
	for _, n := range b.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func TestDialBypassUDPNetwork(t *testing.T) {
	bp := loopbackBypass()
	bp.network = "udp"
	ctx := ictx.ContextWithDialBypass(context.Background(), bp, "svc")
	d := &Dialer{Log: &nopLogger{}}
	conn, err := d.Dial(ctx, "udp4", "127.0.0.1:12345")
	if conn != nil {
		conn.Close()
	}
	if !errors.Is(err, ErrDialDenied) {
		t.Fatalf("err = %v, want ErrDialDenied", err)
	}
}

func loopbackBypass() *cidrBypass {
	_, v4, _ := net.ParseCIDR("127.0.0.0/8")
	_, v6, _ := net.ParseCIDR("::1/128")
	return &cidrBypass{nets: []*net.IPNet{v4, v6}}
}

func listenLoopback(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

// A hostname that resolves to a denied address must be refused at connect
// time: the handler-level check only sees "localhost:<port>".
func TestDialBypassResolvedHostnameDenied(t *testing.T) {
	port := listenLoopback(t)
	bp := loopbackBypass()
	ctx := ictx.ContextWithDialBypass(context.Background(), bp, "svc")

	d := &Dialer{Log: &nopLogger{}}
	conn, err := d.Dial(ctx, "tcp", net.JoinHostPort("localhost", port))
	if err == nil {
		conn.Close()
		t.Fatal("dial to localhost succeeded, want ErrDialDenied")
	}
	if !errors.Is(err, ErrDialDenied) {
		t.Fatalf("err = %v, want ErrDialDenied", err)
	}
	if len(bp.seen) == 0 {
		t.Fatal("bypass was never consulted")
	}
	for _, a := range bp.seen {
		host, _, _ := net.SplitHostPort(a)
		if net.ParseIP(host) == nil {
			t.Fatalf("bypass saw %q, want a resolved ip:port", a)
		}
	}
}

// Without the context value the dialer behaves exactly as before.
func TestDialBypassAbsentAllows(t *testing.T) {
	port := listenLoopback(t)
	d := &Dialer{Log: &nopLogger{}}
	conn, err := d.Dial(context.Background(), "tcp", net.JoinHostPort("localhost", port))
	if err != nil {
		t.Fatalf("dial without dial bypass: %v", err)
	}
	conn.Close()
}

// An address the bypass does not refuse still connects with the check on.
func TestDialBypassAllowedAddress(t *testing.T) {
	port := listenLoopback(t)
	_, other, _ := net.ParseCIDR("10.0.0.0/8")
	bp := &cidrBypass{nets: []*net.IPNet{other}}
	ctx := ictx.ContextWithDialBypass(context.Background(), bp, "svc")

	d := &Dialer{Log: &nopLogger{}}
	conn, err := d.Dial(ctx, "tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		t.Fatalf("dial allowed address: %v", err)
	}
	conn.Close()
}
