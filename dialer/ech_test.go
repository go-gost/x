package dialer_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-gost/core/dialer"
	"github.com/go-gost/x/dialer/grpc"
	"github.com/go-gost/x/dialer/http2/h2"
	"github.com/go-gost/x/dialer/http3"
	"github.com/go-gost/x/dialer/http3/masque"
	"github.com/go-gost/x/dialer/http3/wt"
	"github.com/go-gost/x/dialer/pht"
	"github.com/go-gost/x/internal/util/ech"
	"github.com/go-gost/x/internal/util/ech/echtest"
	"github.com/go-gost/x/logger"
	"github.com/go-gost/x/metadata"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type failDialer struct{}

func (failDialer) Dial(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("forced dial failure")
}

func TestECHRefresh(t *testing.T) {
	for _, tc := range []struct {
		name            string
		newDialer       func(...dialer.Option) dialer.Dialer
		sni, host, want string
	}{
		{"grpc-sni", grpc.NewDialer, "cdn.example", "app.example:8443", "cdn.example."},
		{"grpc-host", grpc.NewDialer, "", "app.example:8443", "app.example."},
		{"grpc-node", grpc.NewDialer, "", "", "node.example."},
		{"h2-sni", h2.NewTLSDialer, "cdn.example", "app.example:8443", "cdn.example."},
		{"h2-host", h2.NewTLSDialer, "", "app.example:8443", "app.example."},
		{"h2-node", h2.NewTLSDialer, "", "", "node.example."},
		{"http3", http3.NewDialer, "", "app.example", "app.example."},
		{"phts", pht.NewTLSDialer, "", "app.example", "app.example."},
		{"masque", masque.NewDialer, "", "app.example", "app.example."},
		{"wt", wt.NewDialer, "", "app.example", "app.example."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			list, _ := echtest.NewConfigList(t)
			var queries atomic.Int32
			doh := echtest.NewDoHServer(t, list, func(name string) {
				assert.Equal(t, tc.want, name)
				queries.Add(1)
			})
			base := &tls.Config{ServerName: tc.sni, MinVersion: tls.VersionTLS13}
			d := tc.newDialer(dialer.TLSConfigOption(base), dialer.LoggerOption(logger.Nop()))
			require.NoError(t, d.Init(metadata.NewMetadata(map[string]any{
				"ech": true, "ech.doh": doh.URL, "ech.dohInsecure": true, "host": tc.host,
			})))
			addr := "127.0.0.1:443"
			if tc.name == "http3" || tc.name == "phts" {
				// These clients dial asynchronously. Fail address resolution inside Dial.
				addr = "127.0.0.1:65536"
			}
			for i := 1; i <= 2; i++ {
				_, err := d.Dial(t.Context(), addr,
					dialer.HostDialOption("node.example:443"), dialer.NetDialerDialOption(failDialer{}))
				require.ErrorAs(t, err, &ech.RetryableError{})
				require.EqualValues(t, i, queries.Load(), "retry must refresh the original lookup")
			}
			require.Equal(t, tc.sni, base.ServerName)
		})
	}
}

type localDialer struct{ net.Dialer }

func (d localDialer) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.DialContext(ctx, network, addr)
}

func TestGRPCECHAuthority(t *testing.T) {
	list, key := echtest.NewConfigList(t)
	doh := echtest.NewDoHServer(t, list, func(name string) {
		assert.Equal(t, "cdn.example.com.", name)
	})
	seen := make(chan struct{}, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.True(t, r.TLS.ECHAccepted)
		assert.Equal(t, "cdn.example.com", r.TLS.ServerName)
		assert.Equal(t, "app.example.com", r.Host)
		seen <- struct{}{}
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{key}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	cfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	cfg.ServerName = "cdn.example.com"
	cfg.MinVersion = tls.VersionTLS13
	d := grpc.NewDialer(dialer.TLSConfigOption(cfg), dialer.LoggerOption(logger.Nop()))
	require.NoError(t, d.Init(metadata.NewMetadata(map[string]any{
		"ech": true, "ech.doh": doh.URL, "ech.dohInsecure": true,
		"grpc.authority": "app.example.com", "host": "ignored.example.com",
	})))
	conn, err := d.Dial(t.Context(), srv.Listener.Addr().String(), dialer.NetDialerDialOption(localDialer{}))
	require.NoError(t, err)
	defer conn.Close()
	select {
	case <-seen:
	case <-time.After(5 * time.Second):
		t.Fatal("no gRPC request")
	}
}
