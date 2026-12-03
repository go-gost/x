package tungo

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/handler"
	"github.com/go-gost/core/recorder"
	xchain "github.com/go-gost/x/chain"
	ictx "github.com/go-gost/x/internal/ctx"
	tun_util "github.com/go-gost/x/internal/util/tun"
	xlogger "github.com/go-gost/x/logger"
	mdx "github.com/go-gost/x/metadata"
	xstats "github.com/go-gost/x/observer/stats"
	stats_wrapper "github.com/go-gost/x/observer/stats/wrapper"
	xrecorder "github.com/go-gost/x/recorder"
	core "github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// sessionCapture keeps every record the handler writes. Records are written
// from the session sampler goroutine and from the flow goroutines, so the
// slice needs a lock even in a test.
type sessionCapture struct {
	mu      sync.Mutex
	records []xrecorder.SessionRecord
}

func (c *sessionCapture) Record(_ context.Context, data []byte, _ ...recorder.RecordOption) error {
	var rec xrecorder.SessionRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return err
	}
	c.mu.Lock()
	c.records = append(c.records, rec)
	c.mu.Unlock()
	return nil
}

func (c *sessionCapture) snapshot() []xrecorder.SessionRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]xrecorder.SessionRecord(nil), c.records...)
}

// wirePackets connects a client netstack's channel endpoint to a net.Conn the
// handler uses as its tun device: packets written by the handler are injected
// into the client stack and vice versa.
func wirePackets(t *testing.T, conn net.Conn, ep *channel.Endpoint, mtu int) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	go func() {
		buf := make([]byte, mtu)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			if n == 0 {
				continue
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(append([]byte(nil), buf[:n]...)),
			})
			switch header.IPVersion(buf[:n]) {
			case header.IPv4Version:
				ep.InjectInbound(header.IPv4ProtocolNumber, pkt)
			case header.IPv6Version:
				ep.InjectInbound(header.IPv6ProtocolNumber, pkt)
			}
			pkt.DecRef()
		}
	}()
	go func() {
		for {
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			buf := pkt.ToBuffer()
			_, _ = conn.Write(buf.Flatten())
			pkt.DecRef()
		}
	}()
}

type noopTransportHandler struct{}

func (noopTransportHandler) HandleTCP(adapter.TCPConn) {}
func (noopTransportHandler) HandleUDP(adapter.UDPConn) {}

// newClientWire returns the device end of a netstack wired to a client stack
// whose only address is 10.0.0.2/8. The returned stack can dial through the
// device with gonet.
func newClientWire(t *testing.T, mtu int) (net.Conn, *stack.Stack, func()) {
	t.Helper()

	dev, peer := net.Pipe()
	ep := channel.New(1024, uint32(mtu), "")
	client, err := core.CreateStack(&core.Config{
		LinkEndpoint:     ep,
		TransportHandler: noopTransportHandler{},
	})
	if err != nil {
		t.Fatalf("create client stack: %v", err)
	}
	closeWire := func() {
		peer.Close()
		client.Close()
	}

	local := netip.MustParseAddr("10.0.0.2")
	client.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4(local.As4()),
			PrefixLen: 8,
		},
	}, stack.AddressProperties{PEB: stack.CanBePrimaryEndpoint})

	wirePackets(t, peer, ep, mtu)
	return dev, client, closeWire
}

func newServerTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.test"},
		DNSNames:     []string{"example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// TestRecorderPeriodReportsAFlowWhileItRuns pins the live request list: with
// recorder.period set, an open flow is recorded before it ends, so a long
// TLS connection or HTTP download is visible while it is still moving bytes.
// The connection session covers TLS flows (sniffer_tls starts it after the
// handshake); HTTP is covered by the sniffer's per-request sessions.
func TestRecorderPeriodReportsAFlowWhileItRuns(t *testing.T) {
	const (
		mtu    = 1400
		chunk  = 512 << 10
		period = time.Second
	)

	for _, tc := range []struct {
		name string
		tls  bool
	}{
		{name: "http"},
		{name: "tls", tls: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			release := make(chan struct{})
			var releaseOnce sync.Once
			releaseServer := func() { releaseOnce.Do(func() { close(release) }) }
			t.Cleanup(releaseServer)
			ln, err := net.Listen("tcp4", "0.0.0.0:0")
			if err != nil {
				t.Fatal(err)
			}
			srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", fmt.Sprint(2*chunk))
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, strings.Repeat("a", chunk))
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				<-release
				_, _ = io.WriteString(w, strings.Repeat("b", chunk))
			})}
			if tc.tls {
				srv.TLSConfig = newServerTLSConfig(t)
				go srv.ServeTLS(ln, "", "")
			} else {
				go srv.Serve(ln)
			}
			t.Cleanup(func() { srv.Close() })

			hostIP, _, _ := net.SplitHostPort(ln.Addr().String())
			if hostIP == "0.0.0.0" {
				hostIP = localIPv4(t)
			}
			addr := net.JoinHostPort(hostIP, fmt.Sprint(ln.Addr().(*net.TCPAddr).Port))

			dev, client, closeWire := newClientWire(t, mtu)

			capture := &sessionCapture{}
			h := NewHandler(
				handler.RouterOption(xchain.NewRouter(chain.LoggerRouterOption(xlogger.Nop()))),
				handler.LoggerOption(xlogger.Nop()),
				handler.RecordersOption(recorder.RecorderObject{
					Record:   xrecorder.RecorderServiceHandler,
					Recorder: capture,
				}),
			)
			if err := h.Init(mdx.NewMetadata(map[string]any{
				"sniffing":          true,
				"sniffing.timeout":  time.Second,
				"sniffing.fallback": true,
				"recorder.period":   period.String(),
			})); err != nil {
				t.Fatal(err)
			}

			pStats := xstats.NewStats(false)
			dev = stats_wrapper.WrapConn(dev, pStats)
			ctx := ictx.ContextWithMetadata(context.Background(), mdx.NewMetadata(map[string]any{
				"config": &tun_util.Config{MTU: mtu},
			}))
			done := make(chan struct{})
			go func() {
				_ = h.Handle(ctx, dev)
				close(done)
			}()
			t.Cleanup(func() {
				closeWire()
				if c, ok := h.(io.Closer); ok {
					_ = c.Close()
				}
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Error("handler did not return after Close")
				}
			})

			raddr, _ := netip.ParseAddrPort(addr)
			conn, err := gonet.DialContextTCP(context.Background(), client, tcpip.FullAddress{
				NIC:  1,
				Addr: tcpip.AddrFrom4(raddr.Addr().As4()),
				Port: raddr.Port(),
			}, ipv4.ProtocolNumber)
			if err != nil {
				t.Fatalf("dial through the device: %v", err)
			}
			t.Cleanup(func() { conn.Close() })

			var rc net.Conn = conn
			if tc.tls {
				rc = tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: hostIP})
			}

			readDone := make(chan int64, 1)
			go func() {
				req := fmt.Sprintf("GET /live HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", hostIP)
				if _, err := io.WriteString(rc, req); err != nil {
					readDone <- -1
					return
				}
				resp, err := http.ReadResponse(bufio.NewReader(rc), nil)
				if err != nil {
					readDone <- -2
					return
				}
				defer resp.Body.Close()
				n, _ := io.Copy(io.Discard, resp.Body)
				readDone <- n
			}()

			// The server is parked after the first chunk. An interim record
			// for this flow must appear before the flow ends; without the
			// session recorder the list would stay empty until close.
			var interim *xrecorder.SessionRecord
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				for _, rec := range capture.snapshot() {
					if rec.Phase == xrecorder.PhaseInterim && rec.OutputBytes > 0 {
						interim = &rec
						break
					}
				}
				if interim != nil {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if interim == nil {
				t.Fatal("no interim record while the flow was still open")
			}
			if interim.OutputBytes >= 2*chunk {
				t.Errorf("interim output = %d, want the partial body before the flow ends", interim.OutputBytes)
			}
			if interim.SID == "" {
				t.Error("interim record has no SID, so the request ring cannot merge it")
			}

			releaseServer()
			select {
			case n := <-readDone:
				if n != 2*chunk {
					t.Fatalf("read %d bytes, want %d", n, 2*chunk)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("response did not finish")
			}

			// Close the client side so a piped TLS flow ends here too: the
			// final record of a non-MITM TLS connection is written when the
			// handler's pipe closes, not when the server finishes the body.
			_ = rc.Close()
			_ = conn.Close()

			var final uint64
			deadline = time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				for _, rec := range capture.snapshot() {
					if rec.Phase == xrecorder.PhaseFinal && rec.OutputBytes > final {
						final = rec.OutputBytes
					}
				}
				if final >= 2*chunk {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if final < 2*chunk {
				t.Errorf("final output = %d, want at least the %d-byte body", final, 2*chunk)
			}
		})
	}
}

func localIPv4(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() {
			return ipn.IP.String()
		}
	}
	t.Fatal("no local IPv4 address")
	return ""
}
