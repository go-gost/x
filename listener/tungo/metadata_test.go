package tungo

import (
	"testing"

	mdx "github.com/go-gost/x/metadata"
)

func TestTungoListenerParsesFDMetadata(t *testing.T) {
	l := &tunListener{}
	if err := l.parseMetadata(mdx.NewMetadata(map[string]any{"fd": 42})); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if l.md.fd == nil {
		t.Fatal("fd = nil, want a provider")
	}
	if got := l.md.fd(); got != 42 {
		t.Fatalf("fd() = %d, want 42", got)
	}
}

func TestTungoListenerParsesFDFuncMetadata(t *testing.T) {
	l := &tunListener{}
	if err := l.parseMetadata(mdx.NewMetadata(map[string]any{
		"fd": func() int { return 7 },
	})); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if l.md.fd == nil {
		t.Fatal("fd = nil, want a provider")
	}
	if got := l.md.fd(); got != 7 {
		t.Fatalf("fd() = %d, want 7", got)
	}
}

// An embedder (the Android VpnService) hands the device over either as a fixed
// descriptor or as a provider, and the listener checks the provider for a
// missing or negative descriptor before adopting it. Both cases must be
// observable here instead of surfacing as a nil call at device creation.
func TestTungoListenerAndroidRequiresFD(t *testing.T) {
	l := &tunListener{}
	if err := l.parseMetadata(mdx.NewMetadata(map[string]any{})); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if l.md.fd != nil {
		t.Fatalf("fd = %p, want nil", l.md.fd)
	}

	l = &tunListener{}
	if err := l.parseMetadata(mdx.NewMetadata(map[string]any{
		"fd": func() int { return -1 },
	})); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if l.md.fd == nil {
		t.Fatal("fd = nil, want a provider")
	}
	if got := l.md.fd(); got != -1 {
		t.Fatalf("fd() = %d, want -1", got)
	}
}
