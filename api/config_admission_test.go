package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-gost/x/config"
	"github.com/go-gost/x/config/loader"
	"github.com/go-gost/x/dashboard"
	"github.com/go-gost/x/registry"
	"github.com/stretchr/testify/require"
)

func TestAdmissionCheckReload(t *testing.T) {
	old := config.Global()
	defer config.Set(old)
	defer dashboard.Enable(dashboard.Enabled())
	dashboard.Enable(true)

	// Each poll blocks until its owning rule is replaced.
	started := make(chan chan struct{}, 2)
	checks := registry.AdmissionCheckRegistry()
	require.NoError(t, checks.Register("test-check", func(ctx context.Context) error {
		stopped := make(chan struct{})
		started <- stopped
		<-ctx.Done()
		close(stopped)
		return ctx.Err()
	}))
	defer checks.Unregister("test-check")
	defer registry.AdmissionRegistry().Unregister("gate")
	cfg := &config.Config{Admissions: []*config.AdmissionConfig{
		{Name: "gate", Check: "test-check", Reload: time.Minute},
	}}
	config.Set(cfg)
	load := func() chan struct{} {
		t.Helper()
		require.NoError(t, loader.Load(cfg))
		select {
		case stopped := <-started:
			return stopped
		case <-time.After(3 * time.Second):
			t.Fatal("check did not start")
			return nil
		}
	}
	first := load()
	second := load()
	select {
	case <-first:
	default:
		t.Fatal("reload returned before the old check stopped")
	}

	router := newDashboardRouter(t, nil)
	put := func(body string, status int) {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/config/admissions/gate", strings.NewReader(body)))
		require.Equal(t, status, w.Code, w.Body.String())
	}
	put(`{"check":"unknown","reload":1000000000}`, http.StatusBadRequest)
	put(`{"check":{"command":["unknown"]}}`, http.StatusBadRequest)
	put(`{"check":"test-check","reload":0}`, http.StatusBadRequest)
	put(`{"check":"test-check","reload":1000000000,"plugin":{"type":"http","addr":"127.0.0.1:1"}}`, http.StatusBadRequest)
	require.Equal(t, "test-check", config.Global().Admissions[0].Check)
	select {
	case <-second:
		t.Fatal("invalid update retired the active check")
	default:
	}
	// Unknown executable/arguments/timeout fields cannot override the
	// locally registered function. The next rule must call that function.
	put(`{"check":"test-check","reload":60000000000,"command":["unknown"],"args":["wrong"],"timeout":1}`, http.StatusOK)
	select {
	case <-second:
	default:
		t.Fatal("API update returned before the old check stopped")
	}
	var third chan struct{}
	select {
	case third = <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("replacement did not call the registered check")
	}
	put(`{"whitelist":true}`, http.StatusOK)
	select {
	case <-third:
	default:
		t.Fatal("API replacement with an ordinary rule did not stop the check")
	}
}
