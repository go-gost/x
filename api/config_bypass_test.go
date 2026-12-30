package api

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/go-gost/core/logger"
	"github.com/go-gost/x/config"
	xlogger "github.com/go-gost/x/logger"
	"github.com/go-gost/x/registry"
	"github.com/stretchr/testify/require"
)

func TestBypassSyncInitialLoadAPI(t *testing.T) {
	logger.SetDefault(xlogger.NewLogger(xlogger.OutputOption(io.Discard)))
	const name = "sync-api"
	old := config.Global()
	reg := registry.BypassRegistry()
	config.Set(&config.Config{})
	t.Cleanup(func() {
		reg.Unregister(name)
		config.Set(old)
	})
	router := gin.New()
	Register(router, nil)
	path := filepath.Join(t.TempDir(), "domains.txt")
	body := fmt.Sprintf(`{"name":%q,"syncInitialLoad":true,"file":{"path":%q}}`, name, path)
	request := func(method, url string, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(method, "/config"+url, strings.NewReader(body)))
		require.Equal(t, want, w.Code, w.Body.String())
		require.NotContains(t, w.Body.String(), path)
	}
	protected := gin.New()
	Register(protected, &Options{Auther: stubAuther{}})
	for method, url := range map[string]string{
		http.MethodPost: "/config/bypasses",
		http.MethodPut:  "/config/bypasses/" + name,
	} {
		w := httptest.NewRecorder()
		protected.ServeHTTP(w, httptest.NewRequest(method, url, strings.NewReader(body)))
		require.Equal(t, http.StatusUnauthorized, w.Code)
		require.NotContains(t, w.Body.String(), path)
	}
	request(http.MethodPost, "/bypasses", http.StatusBadRequest)
	require.False(t, reg.IsRegistered(name))
	require.Empty(t, config.Global().Bypasses)

	require.NoError(t, os.WriteFile(path, []byte("first.test\n"), 0600))
	request(http.MethodPost, "/bypasses", http.StatusOK)
	bp := reg.Get(name)
	require.True(t, bp.Contains(t.Context(), "tcp", "first.test"))
	original := config.Global().Bypasses[0]

	// A malformed flag must not silently disable synchronous loading.
	valid := body
	body = strings.Replace(valid, "true", `"invalid"`, 1)
	request(http.MethodPut, "/bypasses/"+name, http.StatusBadRequest)
	require.Same(t, original, config.Global().Bypasses[0])
	body = valid

	require.NoError(t, os.Remove(path))
	request(http.MethodPut, "/bypasses/"+name, http.StatusBadRequest)
	require.True(t, bp.Contains(t.Context(), "tcp", "first.test"))
	require.Same(t, original, config.Global().Bypasses[0])

	require.NoError(t, os.WriteFile(path, []byte("next.test\n"), 0600))
	request(http.MethodPut, "/bypasses/"+name, http.StatusOK)
	require.True(t, bp.Contains(t.Context(), "tcp", "next.test"))
	require.False(t, bp.Contains(t.Context(), "tcp", "first.test"))
}
