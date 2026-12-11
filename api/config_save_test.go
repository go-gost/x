package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-gost/x/config"
	"github.com/go-gost/x/config/parsing/parser"
)

// TestSaveConfig_DoesNotOverwriteExpandedTemplate loads ./gost.yaml with
// environment variable expansion and checks that POST /config without a path
// leaves the template untouched, while an explicit path still saves.
func TestSaveConfig_DoesNotOverwriteExpandedTemplate(t *testing.T) {
	t.Setenv("GOST_TEST_SAVE_ADDR", "127.0.0.1:18081")
	dir := t.TempDir()
	t.Chdir(dir)

	template := []byte("services:\n- name: service-0\n  addr: ${GOST_TEST_SAVE_ADDR}\n")
	if err := os.WriteFile("gost.yaml", template, 0o600); err != nil {
		t.Fatal(err)
	}

	parser.Init(parser.Args{CfgFiles: []string{"gost.yaml"}, ExpandEnv: true})
	cfg, err := parser.Parse()
	if err != nil {
		t.Fatalf("Parse(): %v", err)
	}
	if got := cfg.Services[0].Addr; got != "127.0.0.1:18081" {
		t.Fatalf("service address = %q, want expanded value", got)
	}
	config.Set(cfg)

	r := newDashboardRouter(t, nil)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/config", nil))
	if w.Code != http.StatusConflict {
		t.Fatalf("implicit save: status = %d, want %d; body: %s", w.Code, http.StatusConflict, w.Body.String())
	}
	got, err := os.ReadFile("gost.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(template) {
		t.Fatalf("template was modified:\n%s", got)
	}

	// An explicit path still saves normally.
	out := filepath.Join(dir, "saved.yaml")
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/config?path="+out, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("explicit save: status = %d, want 200; body: %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("explicit save did not write %s: %v", out, err)
	}
}
