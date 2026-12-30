package none

import (
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/go-gost/go-shadowsocks2/core"
	"github.com/go-gost/go-shadowsocks2/socks"
)

// The peer is a bare connection, so these tests pin the exact bytes exchanged
// with other Shadowsocks implementations: [address][payload].

func TestTCPWireFormat(t *testing.T) {
	addr := socks.ParseAddr("example.com:80")
	wire := string(addr) + "ping"
	b := make([]byte, len(wire))

	local, peer := net.Pipe()
	client := core.NewTCPClient(core.ClientConfig{Cipher: Cipher})
	conn, _ := client.WrapConn(local, addr)
	go func() {
		conn.Write([]byte("ping"))
		conn.Close()
	}()
	if got, _ := io.ReadAll(peer); string(got) != wire {
		t.Fatalf("client sent %x, want %x", got, wire)
	}

	local, peer = net.Pipe()
	server := core.NewTCPServer(core.ServerConfig{Cipher: Cipher})
	conn, _ = server.WrapConn(local)
	go func() {
		peer.Write([]byte(wire))
		peer.Close()
	}()
	if got := conn.(interface{ Target() socks.Addr }).Target(); string(got) != string(addr) {
		t.Fatalf("server target = %x, want %x", got, addr)
	}
	if n, _ := conn.Read(b); string(b[:n]) != "ping" {
		t.Fatalf("server read %q, want ping", b[:n])
	}
}

func TestUDPWireFormat(t *testing.T) {
	addr := socks.ParseAddr("1.2.3.4:53")
	wire := string(addr) + "ping"
	peer := netip.MustParseAddrPort("127.0.0.1:1234")
	client := Cipher.NewUDPSessionManager(0, nil, 0, core.ROLE_CLIENT)
	server := Cipher.NewUDPSessionManager(0, nil, 0, core.ROLE_SERVER)

	cs, pkt, err := client.ClientHandleInbound([]byte("ping"), addr, peer)
	if err != nil || string(pkt) != wire {
		t.Fatalf("client sent %x, %v, want %x", pkt, err, wire)
	}
	ss, target, b, err := server.ServerHandleInbound([]byte(wire), peer)
	if err != nil || target.String() != addr.String() || string(b) != "ping" {
		t.Fatalf("server got %v, %q, %v", target, b, err)
	}
	pkt, err = server.ServerHandleOutbound([]byte("ping"), addr, ss)
	if err != nil || string(pkt) != wire {
		t.Fatalf("server sent %x, %v, want %x", pkt, err, wire)
	}
	if b, err = client.ClientHandleOutbound([]byte(wire), cs); err != nil || string(b) != "ping" {
		t.Fatalf("client got %q, %v", b, err)
	}
	if _, _, _, err := server.ServerHandleInbound([]byte{0xff}, peer); err == nil {
		t.Fatal("malformed packet accepted")
	}
}
