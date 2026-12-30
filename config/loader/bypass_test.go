package loader

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-gost/core/routing"
	"github.com/go-gost/x/config"
	"github.com/go-gost/x/registry"
	xrouting "github.com/go-gost/x/routing"
	"github.com/stretchr/testify/require"
)

func TestBypassSyncInitialLoad(t *testing.T) {
	const name = "initial-file"
	path := filepath.Join(t.TempDir(), "domains.txt")
	var cfg config.Config
	require.NoError(t, cfg.Read(strings.NewReader(fmt.Sprintf(`bypasses:
  - name: %s
    whitelist: true
    syncInitialLoad: true
    matchers: [static.test]
    file:
      path: %q
`, name, path)), "yaml"))
	reg := registry.BypassRegistry()
	t.Cleanup(func() { reg.Unregister(name) })

	// A failed first read must abort registration, even with static entries.
	require.ErrorIs(t, register(&cfg), os.ErrNotExist)
	require.False(t, reg.IsRegistered(name))

	require.NoError(t, os.WriteFile(path, []byte("listed.test\n"), 0600))
	require.NoError(t, register(&cfg))
	m, err := xrouting.NewMatcher("Bypass(`" + name + "`)")
	require.NoError(t, err)
	hit := func(host string) bool {
		return m.Match(&routing.Request{Network: "tcp", Host: host})
	}
	// The very first match must see both sources, without a retry.
	require.True(t, hit("listed.test:443"))
	require.True(t, hit("static.test:80"))
	require.False(t, hit("other.test:443"))

	require.NoError(t, os.Remove(path))
	require.ErrorIs(t, register(&cfg), os.ErrNotExist)
	require.True(t, hit("listed.test:443"))
	require.False(t, hit("other.test:443"))

	// A successfully read empty file is valid.
	require.NoError(t, os.WriteFile(path, nil, 0600))
	require.NoError(t, register(&cfg))
	require.False(t, hit("listed.test:443"))
	require.True(t, hit("static.test:80"))
}
