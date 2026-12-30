package loader

import (
	"path/filepath"
	"testing"

	"github.com/go-gost/x/config"
	"github.com/go-gost/x/config/parsing"
)

func TestLoadWithStatus(t *testing.T) {
	for _, tt := range []struct {
		name    string
		cfg     *config.Config
		applied bool
		fail    bool
	}{
		{"nil", nil, false, false},
		{"missing auther", &config.Config{API: &config.APIConfig{Auther: "missing"}}, false, true},
		{"invalid TLS", &config.Config{TLS: &config.TLSConfig{CertFile: filepath.Join(t.TempDir(), "missing.crt"), KeyFile: filepath.Join(t.TempDir(), "missing.key")}}, false, true},
		{"partial apply", &config.Config{Authers: []*config.AutherConfig{{Name: "duplicate"}, {Name: "duplicate"}}}, true, true},
		{"success", &config.Config{}, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			prevTLS := parsing.DefaultTLSConfig()
			applied, err := LoadWithStatus(tt.cfg)
			if applied != tt.applied || (err != nil) != tt.fail {
				t.Fatalf("LoadWithStatus = (%t, %v); expected applied=%t, error=%t", applied, err, tt.applied, tt.fail)
			}
			if !applied && prevTLS != parsing.DefaultTLSConfig() {
				t.Fatal("TLS state changed before apply")
			}
		})
	}
}
