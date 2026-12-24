package sniffing

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-gost/core/bypass"
	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/hop"
	"github.com/go-gost/core/logger"
	"github.com/go-gost/core/recorder"
	xbypass "github.com/go-gost/x/bypass"
	"github.com/go-gost/x/internal/util/httpcache"
	tls_util "github.com/go-gost/x/internal/util/tls"
	xrecorder "github.com/go-gost/x/recorder"
)

const (
	// DefaultReadTimeout is the default timeout for reading data from connections.
	DefaultReadTimeout = 30 * time.Second

	// DefaultBodySize is the default HTTP body or websocket frame size to record.
	DefaultBodySize = 64 * 1024 // 64KB
	// MaxBodySize is the maximum HTTP body or websocket frame size to record.
	MaxBodySize = 1024 * 1024 // 1MB
	// DefaultSampleRate is the default websocket sample rate (samples per second).
	DefaultSampleRate = 10.0
)

// DefaultCertPool is the default in-memory certificate pool used for TLS MITM.
var DefaultCertPool = tls_util.NewMemoryCertPool()

// HandleOptions holds configuration options for sniffing handlers.
// Fields are exported because forwarder's protocol handlers set them
// across the package boundary.
type HandleOptions struct {
	Service string
	Dial    func(ctx context.Context, network, address string) (net.Conn, error)
	DialTLS func(ctx context.Context, network, address string, cfg *tls.Config) (net.Conn, error)

	HTTPKeepalive bool
	ReadTimeout   time.Duration

	// DecryptedTLS marks HTTP read from a terminated TLS connection: a Host
	// without a port then means 443, not 80.
	DecryptedTLS bool

	// ClientID derives a stable client identity from the parsed request.
	// The HTTP sniffer stores it in the selection context so hash and sticky
	// selectors can keep a client on the same node.
	ClientID func(*http.Request) string

	Node *chain.Node
	Hop  hop.Hop

	Bypass         bypass.Bypass
	RecorderObject *xrecorder.HandlerRecorderObject
	Log            logger.Logger
}

// checkBypass reports whether the bypass in effect right now refuses host,
// returning xbypass.ErrBypass when it does.
//
// Call it once per request, never once per connection. A bypass can be
// reloaded while a connection is open, and one connection can carry a
// different host per request: HTTP/1.1 keep-alive sends a Host per request and
// HTTP/2 an :authority per stream. A check performed only at connection setup
// authorizes the first request and then nothing.
func (ho *HandleOptions) CheckBypass(ctx context.Context, network, host string, opts ...bypass.Option) error {
	// Nil-receiver safe: a handler that serves a connection without options
	// has no rules to apply, and a data path must not panic over it.
	if ho == nil || host == "" || ho.Bypass == nil {
		return nil
	}
	opts = append(opts, bypass.WithService(ho.Service))
	if ho.Bypass.Contains(ctx, network, host, opts...) {
		return xbypass.ErrBypass
	}
	return nil
}

// HandleOption configures HandleOptions for sniffing handlers.
type HandleOption func(opts *HandleOptions)

// WithService sets the service name for bypass and selection lookups.
func WithService(service string) HandleOption {
	return func(opts *HandleOptions) {
		opts.Service = service
	}
}

// WithDial sets the dial function used to establish upstream connections.
func WithDial(dial func(ctx context.Context, network, address string) (net.Conn, error)) HandleOption {
	return func(opts *HandleOptions) {
		opts.Dial = dial
	}
}

// WithDialTLS sets the dial function used for TLS-wrapped upstream connections.
func WithDialTLS(dialTLS func(ctx context.Context, network, address string, cfg *tls.Config) (net.Conn, error)) HandleOption {
	return func(opts *HandleOptions) {
		opts.DialTLS = dialTLS
	}
}

// WithHTTPKeepalive enables or disables HTTP keep-alive on the upstream connection.
func WithHTTPKeepalive(keepalive bool) HandleOption {
	return func(opts *HandleOptions) {
		opts.HTTPKeepalive = keepalive
	}
}

// WithDecryptedTLS marks the HTTP as read from a terminated TLS connection.
func WithDecryptedTLS(decrypted bool) HandleOption {
	return func(opts *HandleOptions) {
		opts.DecryptedTLS = decrypted
	}
}

// DefaultHTTPPort returns the port of a request whose Host names none.
func (ho *HandleOptions) DefaultHTTPPort() string {
	if ho != nil && ho.DecryptedTLS {
		return "443"
	}
	return "80"
}

// WithNode sets a pre-resolved chain node to connect to, bypassing hop selection.
func WithNode(node *chain.Node) HandleOption {
	return func(opts *HandleOptions) {
		opts.Node = node
	}
}

// WithHop sets the hop used for node selection when routing requests.
func WithHop(h hop.Hop) HandleOption {
	return func(opts *HandleOptions) {
		opts.Hop = h
	}
}

// WithBypass sets the bypass rules for filtering requests by host.
func WithBypass(bypass bypass.Bypass) HandleOption {
	return func(opts *HandleOptions) {
		opts.Bypass = bypass
	}
}

// WithRecorderObject sets the recorder object for capturing traffic metadata.
func WithRecorderObject(ro *xrecorder.HandlerRecorderObject) HandleOption {
	return func(opts *HandleOptions) {
		opts.RecorderObject = ro
	}
}

// WithLog sets the logger for the handler.
func WithLog(log logger.Logger) HandleOption {
	return func(opts *HandleOptions) {
		opts.Log = log
	}
}

// WithClientID sets the function that derives a stable client identity from
// the parsed HTTP request. The identity is stored in the selection context.
func WithClientID(fn func(*http.Request) string) HandleOption {
	return func(opts *HandleOptions) {
		opts.ClientID = fn
	}
}

// Sniffer handles HTTP and TLS traffic sniffing, recording, and MITM TLS
// termination for protocol-aware forwarding.
type Sniffer struct {
	Websocket           bool
	WebsocketSampleRate float64

	Recorder        recorder.Recorder
	RecorderOptions *recorder.Options
	SessionRecorder *xrecorder.SessionRecorder

	// MITM TLS termination
	Certificate        *x509.Certificate
	PrivateKey         crypto.PrivateKey
	NegotiatedProtocol string
	CertPool           tls_util.CertPool
	MitmBypass         bypass.Bypass

	// ReadTimeout is the deadline for reading the upstream response
	// headers during HTTP sniffing (http.ReadResponse) and the TLS
	// ServerHello during TLS sniffing. This timeout is applied once
	// per request/response pair in the HTTP keep-alive loop and cleared
	// after each response is received. It does NOT affect the client
	// connection or the response body transfer.
	// Default: DefaultReadTimeout (30s) if not set.
	ReadTimeout time.Duration

	// Cache, when non-nil, caches upstream HTTP responses. It is shared across
	// connections (built once per service), so all connections referencing the
	// same named cache share one store.
	Cache *httpcache.Cache
}

// ClampBodySize returns the effective body capture size from recorder options,
// bounded by [DefaultBodySize, MaxBodySize]. Returns 0 if body recording is
// disabled.
func ClampBodySize(opts *recorder.Options) int {
	if opts == nil || !opts.HTTPBody {
		return 0
	}
	size := opts.MaxBodySize
	if size <= 0 {
		size = DefaultBodySize
	}
	if size > MaxBodySize {
		size = MaxBodySize
	}
	return size
}

// normalizeHost ensures host contains a port component. If host is already
// in host:port form it is returned unchanged; otherwise defaultPort is appended.
func normalizeHost(host, defaultPort string) string {
	if host == "" {
		return host
	}
	if _, _, err := net.SplitHostPort(host); err != nil {
		return net.JoinHostPort(strings.Trim(host, "[]"), defaultPort)
	}
	return host
}

// effectiveReadTimeout returns the read timeout from the Sniffer's ReadTimeout,
// falling back to DefaultReadTimeout.
func (h *Sniffer) effectiveReadTimeout() time.Duration {
	if h.ReadTimeout > 0 {
		return h.ReadTimeout
	}
	return DefaultReadTimeout
}

func (h *Sniffer) sessionRecorder() *xrecorder.SessionRecorder {
	if h.SessionRecorder != nil {
		return h.SessionRecorder
	}
	return xrecorder.NewSessionRecorder(h.Recorder, xrecorder.SessionRecorderOptions{})
}
