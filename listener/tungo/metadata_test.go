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

// deviceFD guards the descriptor of a device created outside gost. It runs on
// every platform so the guard is covered by the Linux CI host, not only by the
// Android build: a missing or negative descriptor must be an error before
// anything dereferences or duplicates it.
func TestTungoListenerDeviceFD(t *testing.T) {
	tests := []struct {
		name    string
		md      map[string]any
		wantFD  int
		wantErr string
	}{
		{
			name:    "missing fd",
			md:      map[string]any{},
			wantErr: "tungo: no host device fd",
		},
		{
			name:    "negative fd",
			md:      map[string]any{"fd": func() int { return -1 }},
			wantErr: "tungo: no device fd: is the host's VPN up?",
		},
		{
			name:   "adoptable fd",
			md:     map[string]any{"fd": 42},
			wantFD: 42,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := &tunListener{}
			if err := l.parseMetadata(mdx.NewMetadata(tt.md)); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			fd, err := l.deviceFD()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if fd != tt.wantFD {
					t.Fatalf("deviceFD() = %d, want %d", fd, tt.wantFD)
				}
				return
			}

			if err == nil {
				t.Fatalf("deviceFD() = %d, nil; want error %q", fd, tt.wantErr)
			}
			if got := err.Error(); got != tt.wantErr {
				t.Fatalf("deviceFD() error = %q, want %q", got, tt.wantErr)
			}
		})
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
