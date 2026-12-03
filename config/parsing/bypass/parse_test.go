package bypass

import (
	"context"
	"io"
	"net"
	"testing"

	corebypass "github.com/go-gost/core/bypass"
	"github.com/go-gost/core/logger"
	"github.com/go-gost/core/resolver"
	"github.com/go-gost/x/config"
	xlogger "github.com/go-gost/x/logger"
	"github.com/go-gost/x/registry"
)

type staticResolver struct {
	ips []net.IP
}

type reentrantResolver struct {
	next  corebypass.Bypass
	calls int
}

func (r *reentrantResolver) Resolve(ctx context.Context, _, _ string, _ ...resolver.Option) ([]net.IP, error) {
	r.calls++
	if r.next != nil {
		r.next.Contains(ctx, "udp", "nameserver.example:53")
	}
	return []net.IP{net.ParseIP("8.8.8.8")}, nil
}

func (r *staticResolver) Resolve(context.Context, string, string, ...resolver.Option) ([]net.IP, error) {
	return r.ips, nil
}

func TestMain(m *testing.M) {
	logger.SetDefault(xlogger.NewLogger(xlogger.OutputOption(io.Discard)))
	m.Run()
}

func TestParseBypass_Nil(t *testing.T) {
	bp := ParseBypass(nil)
	if bp != nil {
		t.Fatal("expected nil for nil config")
	}
}

func TestParseBypass_PluginHTTP(t *testing.T) {
	bp := ParseBypass(&config.BypassConfig{
		Name: "http-bp",
		Plugin: &config.PluginConfig{
			Type: "http",
			Addr: "127.0.0.1:9000",
		},
	})
	if bp == nil {
		t.Fatal("expected non-nil bypass")
	}
}

func TestParseBypass_PluginGRPC(t *testing.T) {
	bp := ParseBypass(&config.BypassConfig{
		Name: "grpc-bp",
		Plugin: &config.PluginConfig{
			Type:  "grpc",
			Addr:  "127.0.0.1:9001",
			Token: "secret",
			TLS: &config.TLSConfig{
				Secure:     true,
				ServerName: "bypass.local",
			},
		},
	})
	if bp == nil {
		t.Fatal("expected non-nil bypass")
	}
}

func TestParseBypass_PluginDefaultType(t *testing.T) {
	bp := ParseBypass(&config.BypassConfig{
		Name: "default-bp",
		Plugin: &config.PluginConfig{
			Addr: "127.0.0.1:9002",
		},
	})
	if bp == nil {
		t.Fatal("expected non-nil bypass")
	}
}

func TestParseBypass_WithMatchers(t *testing.T) {
	bp := ParseBypass(&config.BypassConfig{
		Name:     "matcher-bp",
		Matchers: []string{"127.0.0.1", "10.0.0.0/8", "*.example.com"},
	})
	if bp == nil {
		t.Fatal("expected non-nil bypass")
	}
}

func TestParseBypass_WithResolver(t *testing.T) {
	const name = "bypass-parse-test-resolver"
	registry.ResolverRegistry().Unregister(name)
	t.Cleanup(func() { registry.ResolverRegistry().Unregister(name) })
	if err := registry.ResolverRegistry().Register(name, &staticResolver{
		ips: []net.IP{net.ParseIP("8.8.8.8")},
	}); err != nil {
		t.Fatal(err)
	}

	bp := ParseBypass(&config.BypassConfig{
		Name:     "resolver-bp",
		Resolver: name,
		Matchers: []string{"8.8.8.8"},
	})
	if !bp.Contains(context.Background(), "tcp", "dns.google:443") {
		t.Fatal("expected resolved IP to match bypass")
	}
}

func TestParseBypass_SharedRegistryResolverReentry(t *testing.T) {
	const name = "bypass-reentry-test-resolver"
	registry.ResolverRegistry().Unregister(name)
	t.Cleanup(func() { registry.ResolverRegistry().Unregister(name) })
	r := &reentrantResolver{}
	if err := registry.ResolverRegistry().Register(name, r); err != nil {
		t.Fatal(err)
	}

	b1 := ParseBypass(&config.BypassConfig{Resolver: name, Matchers: []string{"8.8.8.8"}})
	b2 := ParseBypass(&config.BypassConfig{Resolver: name, Matchers: []string{"8.8.8.8"}})
	r.next = b2
	if !b1.Contains(context.Background(), "tcp", "nameserver.example:53") {
		t.Fatal("expected resolved IP to match bypass")
	}
	if r.calls != 1 {
		t.Fatalf("resolver calls = %d, want 1", r.calls)
	}
}

func TestParseBypass_Whitelist(t *testing.T) {
	bp := ParseBypass(&config.BypassConfig{
		Name:      "whitelist-bp",
		Whitelist: true,
	})
	if bp == nil {
		t.Fatal("expected non-nil bypass")
	}
	if !bp.IsWhitelist() {
		t.Fatal("expected whitelist bypass")
	}
}

func TestParseBypass_PluginWhitelist(t *testing.T) {
	for _, typ := range []string{"http", "grpc"} {
		t.Run(typ, func(t *testing.T) {
			bp := ParseBypass(&config.BypassConfig{
				Name:      typ + "-whitelist-bp",
				Whitelist: true,
				Plugin: &config.PluginConfig{
					Type: typ,
				},
			})
			if !bp.IsWhitelist() {
				t.Fatal("expected plugin bypass to preserve whitelist setting")
			}
		})
	}
}

func TestParseBypass_Reverse(t *testing.T) {
	bp := ParseBypass(&config.BypassConfig{
		Name:    "reverse-bp",
		Reverse: true,
	})
	if bp == nil {
		t.Fatal("expected non-nil bypass")
	}
	if !bp.IsWhitelist() {
		t.Fatal("expected reverse bypass to operate as a whitelist")
	}
}

func TestParseBypass_FileLoader(t *testing.T) {
	bp := ParseBypass(&config.BypassConfig{
		Name: "file-bp",
		File: &config.FileLoader{Path: "/tmp/bypass.txt"},
	})
	if bp == nil {
		t.Fatal("expected non-nil bypass")
	}
}

func TestParseBypass_HTTPLoader(t *testing.T) {
	bp := ParseBypass(&config.BypassConfig{
		Name: "http-bp",
		HTTP: &config.HTTPLoader{URL: "http://localhost:8080/list"},
	})
	if bp == nil {
		t.Fatal("expected non-nil bypass")
	}
}

func TestParseBypass_RedisLoader(t *testing.T) {
	bp := ParseBypass(&config.BypassConfig{
		Name: "redis-bp",
		Redis: &config.RedisLoader{
			Addr: "127.0.0.1:6379",
			Key:  "bypass-set",
		},
	})
	if bp == nil {
		t.Fatal("expected non-nil bypass")
	}
}

func TestList_ReturnsEntries(t *testing.T) {
	// The registry returns a lazy wrapper for any non-empty name.
	got := List("test-bypass", "test-bypass-2")
	if len(got) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(got))
	}
}

func TestList_EmptyNameReturnsNothing(t *testing.T) {
	// Empty names are filtered by the registry Get.
	got := List("")
	if len(got) != 0 {
		t.Fatal("expected empty list for empty name")
	}
}
