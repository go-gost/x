package local

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"net"
	"os"
	"slices"
	"testing"
	"time"

	ictx "github.com/go-gost/x/internal/ctx"
	"github.com/go-gost/x/internal/util/sniffing"
	xrecorder "github.com/go-gost/x/recorder"
)

// Keep packet boundaries and record whether the handler waited for a reply
// before sending all of the Initial datagrams.
type sniffConn struct {
	*packetConn
	incoming, written       [][]byte
	reads, writesBeforeRead int
	deadline                time.Time
	sniffed                 bool
}

func (c *sniffConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reads == 0 {
		c.writesBeforeRead = len(c.written)
		c.sniffed = !c.deadline.IsZero()
	}
	c.reads++
	if len(c.incoming) == 0 {
		if !c.deadline.IsZero() {
			return 0, os.ErrDeadlineExceeded
		}
		return 0, io.EOF
	}
	d := c.incoming[0]
	c.incoming = c.incoming[1:]
	return copy(p, d), nil
}

func (c *sniffConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.written = append(c.written, bytes.Clone(p))
	return len(p), nil
}

func (c *sniffConn) SetReadDeadline(d time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = d
	return nil
}

func TestHandleUDPSniffing(t *testing.T) {
	decode := func(s string) []byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// Matching QUIC v1 Initials from quic-dissector's ServerHello test.
	ch := decode("c40000000108b69c69f7ba0727ca08b0ca8d68fb181a1c00407481ba64470210d3433d0c8e35b3e00550a2b66b4d2d1b0b6c55a73fffdbb9f6b89520ad4a66da80bc399405e795875482726c8975ef5ad08c53b3ddbc744a18844e0c79abb70d11fe89673ab8bafe5d8a01899c5f1f9fefa3cee9384bb79e4c5f3346365a62e4c85e3bbe59ab1b69ce814d704dd0")
	sh := decode("cd00000001088288ac533112d8a408809e75f91c9ab9e30040522a6e5b4a7fc42a6bf8f6892a4ce0af4fde92615459f5ca93878cf0d5292345abd5ecd89a6733f82415b8b592a4beac2493d8046eba01959cd15a31db7afcec91b052e2182d699436e131cb5c8d7bd9ff9935")
	// Split ClientHello for example.com from handler/redirect/udp.
	p1 := decode("c200000001081122334455667788042233445500404077dea2ddaf1ddff2ddf14bc601845c562444729bf2a362c082c2ef3aed22732913a0edd29db8aaa163beea62de383eb7c012366e5de8114d107d195e60d2c2cb")
	p2 := decode("cb00000001081122334455667788042233445500404124de8edc81d177a6def2245003564c562a44729097db03adf2ae8a148e4d1e2938a0e8d69ebca9a263aeea67d8fb171fa35394f610a24f811d857a8bb4f8e5fafa")
	for _, tc := range []struct {
		name            string
		packets         [][]byte
		reply           []byte
		preReads        int
		quic, stateless bool
	}{
		{"single", [][]byte{ch}, sh, 1, true, false},
		{"split", [][]byte{p1, p2}, []byte("reply"), 2, true, false},
		{"incomplete", [][]byte{p1}, []byte("reply"), 2, false, false},
		{"short_followup", [][]byte{p1, []byte("data")}, []byte("reply"), 2, false, false},
		{"limit", [][]byte{p1, p1, p1, p1, p1, p1, p1, p1, p2}, []byte("reply"), 8, false, false},
		{"non_QUIC", [][]byte{[]byte("ordinary UDP query"), []byte("next")}, []byte("reply"), 1, false, false},
		{"stateless", [][]byte{ch}, sh, 1, true, true},
		{"stateless_fragment", [][]byte{p1}, []byte("reply"), 1, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &sniffConn{packetConn: &packetConn{newStringConn(nil)}, incoming: tc.packets}
			upstream := &sniffConn{packetConn: &packetConn{newStringConn(nil)}, incoming: [][]byte{tc.reply}}
			var ro *xrecorder.HandlerRecorderObject
			h := newInitdHandler(withRouter(&mockRouter{dialFn: func(ctx context.Context, network, address string) (net.Conn, error) {
				if client.reads != tc.preReads || !client.deadline.IsZero() {
					t.Errorf("at dial: reads = %d, want %d with deadline cleared, got %v", client.reads, tc.preReads, client.deadline)
				}
				ro = ictx.RecorderObjectFromContext(ctx)
				return upstream, nil
			}}))
			h.md.sniffing = true
			h.md.stateless = tc.stateless
			if err := h.Handle(context.Background(), client); err != nil {
				t.Fatal(err)
			}
			if !slices.EqualFunc(upstream.written, tc.packets, bytes.Equal) {
				t.Errorf("upstream datagrams = %x, want %x", upstream.written, tc.packets)
			}
			if len(client.written) != 1 || !bytes.Equal(client.written[0], tc.reply) {
				t.Error("response datagram lost or modified")
			}
			if tc.quic {
				if upstream.writesBeforeRead != len(tc.packets) {
					t.Errorf("sent %d of %d datagrams before reading a reply", upstream.writesBeforeRead, len(tc.packets))
				}
				if ro.Proto != sniffing.ProtoQUIC || ro.TLS == nil || ro.TLS.ServerName != "example.com" {
					t.Fatal("QUIC SNI not detected")
				}
				if ro.TLS.ClientHello != hex.EncodeToString(tc.packets[0]) {
					t.Error("recorded a modified Initial")
				}
				if bytes.Equal(tc.reply, sh) && ro.TLS.CipherSuite != "TLS_AES_128_GCM_SHA256" {
					t.Errorf("ServerHello not decoded, cipher = %q", ro.TLS.CipherSuite)
				}
			} else if ro.Proto != "" || ro.TLS != nil || (!tc.stateless && upstream.sniffed) {
				t.Error("unexpected QUIC metadata or ServerHello sniff")
			}
		})
	}
}
