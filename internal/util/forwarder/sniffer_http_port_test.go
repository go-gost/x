package forwarder

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-gost/core/chain"
	xbypass "github.com/go-gost/x/bypass"
	xcache "github.com/go-gost/x/cache"
	"github.com/go-gost/x/internal/util/httpcache"
	"github.com/go-gost/x/internal/util/sniffing"
	xlogger "github.com/go-gost/x/logger"
	xrecorder "github.com/go-gost/x/recorder"
)

// Exercise both MITM entry points. The upstream is fixed, so changing the
// request Host cannot change where the test connects. The top-level host
// should describe the HTTP authority, http.host should retain the wire value.
func TestHTTP1PortPolicy(t *testing.T) {
	ca, key := newTestCA(t)
	const bare, https = "example.com", "example.com:443"
	for _, impl := range []string{"sniffing", "forwarder"} {
		for _, tc := range []struct {
			name                string
			hosts               []string
			authority           string
			plain, deny, cached bool
		}{
			{name: "default", hosts: []string{bare}, authority: https},
			{name: "explicit8443", hosts: []string{"example.com:8443"}, authority: "example.com:8443"},
			{name: "explicit80", hosts: []string{"example.com:80"}, authority: "example.com:80"},
			{name: "ipv6", hosts: []string{"[2001:db8::1]"}, authority: "[2001:db8::1]:443"},
			{name: "reuse", hosts: []string{bare, https, bare}, authority: https},
			{name: "block443", hosts: []string{bare}, authority: https, deny: true},
			{name: "block8443", hosts: []string{"example.com:8443"}, authority: "example.com:8443", deny: true},
			{name: "reload", hosts: []string{https, bare}, authority: https, deny: true},
			{name: "cacheReload", hosts: []string{bare, bare, bare}, authority: https, deny: true, cached: true},
			{name: "plain", hosts: []string{bare, "example.com:80"}, authority: "example.com:80", plain: true},
		} {
			t.Run(impl+"/"+tc.name, func(t *testing.T) {
				var calls atomic.Int32
				upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					w.Header().Set("Cache-Control", "max-age=600")
					io.WriteString(w, r.Host)
				}))
				if tc.plain {
					upstream.Start()
				} else {
					upstream.StartTLS()
				}
				defer upstream.Close()
				var cache *httpcache.Cache
				if tc.cached {
					cache = httpcache.New(xcache.NewMemoryCache(xcache.Options{DefaultTTL: time.Hour, MaxSize: 16}), httpcache.Policy{DefaultTTL: time.Hour})
				}
				// Use the real allowlist for positive cases. Negative cases switch
				// to a mutable rule so revocation happens between two requests.
				bp := xbypass.NewBypass(xbypass.MatchersOption([]string{tc.authority}), xbypass.WhitelistOption(true))
				if c, ok := bp.(io.Closer); ok {
					defer c.Close()
				}
				deny := newPolicyBypass()
				if tc.deny {
					bp = deny
				}
				rec := &captureRecorder{}
				dials := 0
				opts := []HandleOption{
					sniffing.WithDial(func(ctx context.Context, _, _ string) (net.Conn, error) {
						dials++
						return (&net.Dialer{}).DialContext(ctx, "tcp", upstream.Listener.Addr().String())
					}),
					sniffing.WithBypass(bp), sniffing.WithHTTPKeepalive(true),
					sniffing.WithRecorderObject(&xrecorder.HandlerRecorderObject{Host: bare}),
					sniffing.WithLog(xlogger.Nop()),
				}
				if !tc.plain {
					opts = append(opts, sniffing.WithNode(chain.NewNode("upstream", upstream.Listener.Addr().String())))
				}
				client, server := net.Pipe()
				defer client.Close()
				if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				done := make(chan error, 1)
				go func() {
					defer server.Close()
					ctx := context.Background()
					if impl == "sniffing" {
						h := &sniffing.Sniffer{Certificate: ca, PrivateKey: key, Recorder: rec, Cache: cache}
						if tc.plain {
							done <- h.HandleHTTP(ctx, "tcp", server, opts...)
						} else {
							done <- h.HandleTLS(ctx, "tcp", server, opts...)
						}
					} else {
						h := &Sniffer{Certificate: ca, PrivateKey: key, Recorder: rec, Cache: cache}
						if tc.plain {
							done <- h.HandleHTTP(ctx, server, opts...)
						} else {
							done <- h.HandleTLS(ctx, server, opts...)
						}
					}
				}()
				var conn net.Conn = client
				if !tc.plain {
					// No SNI, as in TestTerminateTLSHTTP1UsesPort443.
					conn = tls.Client(client, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
				}
				br := bufio.NewReader(conn)
				allowed := len(tc.hosts)
				if tc.deny {
					allowed--
				}
				for i, host := range tc.hosts {
					if i == allowed {
						deny.deny(tc.authority)
					}
					if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", host); err != nil {
						t.Fatal(err)
					}
					resp, err := http.ReadResponse(br, nil)
					if i == allowed {
						if err == nil {
							resp.Body.Close()
							t.Fatal("denied request received a response")
						}
						break
					}
					if err != nil {
						t.Fatalf("response %d (%s): %v", i, host, err)
					}
					body, err := io.ReadAll(resp.Body)
					resp.Body.Close()
					if err != nil || resp.StatusCode != 200 || string(body) != host {
						t.Fatalf("response %d: %d %q %v", i, resp.StatusCode, body, err)
					}
				}
				client.Close()
				select {
				case err := <-done:
					if tc.deny {
						if !errors.Is(err, xbypass.ErrBypass) {
							t.Fatalf("want ErrBypass, got %v", err)
						}
					} else if err != nil && !errors.Is(err, io.ErrClosedPipe) && !errors.Is(err, io.EOF) {
						t.Fatal(err)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("handler did not stop")
				}
				wantCalls := allowed
				if tc.cached {
					wantCalls = 1
				}
				if dials != 1 || int(calls.Load()) != wantCalls {
					t.Errorf("dials=%d requests=%d, want 1 and %d", dials, calls.Load(), wantCalls)
				}
				if len(rec.data) != allowed {
					t.Fatalf("got %d records, want %d", len(rec.data), allowed)
				}
				for i, data := range rec.data {
					var row xrecorder.HandlerRecorderObject
					if err := json.Unmarshal(data, &row); err != nil {
						t.Fatal(err)
					}
					if row.HTTP == nil || row.HTTP.Host != tc.hosts[i] || row.HTTP.Cached != (tc.cached && i > 0) {
						t.Fatalf("request %d: unexpected http record %+v", i, row.HTTP)
					}
					if row.Host != tc.authority {
						t.Errorf("request %d: host=%q, want %q (http.host=%q)", i, row.Host, tc.authority, row.HTTP.Host)
					}
				}
			})
		}
	}
}
