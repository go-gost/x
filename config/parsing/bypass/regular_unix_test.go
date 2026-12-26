//go:build unix

package bypass

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-gost/x/config"
	"github.com/stretchr/testify/require"
)

func TestSyncInitialLoadRechecksSymlinkOnReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules")
	pointTo := func(t *testing.T, target string) {
		t.Helper()
		tmp := path + ".new"
		require.NoError(t, os.Symlink(target, tmp))
		require.NoError(t, os.Rename(tmp, path))
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "first"), []byte("one.test\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "second"), []byte("two.test\n"), 0600))
	cfg := &config.BypassConfig{
		File:            &config.FileLoader{Path: path},
		SyncInitialLoad: true,
		Reload:          time.Second,
	}
	pointTo(t, os.DevNull)
	bp, err := ParseBypassWithError(cfg)
	require.Error(t, err)
	require.Nil(t, bp)
	pointTo(t, "first")
	synctest.Test(t, func(t *testing.T) {
		bp, err := ParseBypassWithError(cfg)
		require.NoError(t, err)
		defer bp.(io.Closer).Close()
		hit := func(host string) bool { return bp.Contains(t.Context(), "tcp", host) }
		require.True(t, hit("one.test"))
		synctest.Wait()

		// Reading the device as an empty file would erase the last snapshot.
		pointTo(t, os.DevNull)
		time.Sleep(time.Second)
		synctest.Wait()
		require.True(t, hit("one.test"), "lost last good snapshot on non-regular replacement")

		pointTo(t, "second")
		time.Sleep(time.Second)
		synctest.Wait()
		require.True(t, hit("two.test"))
		require.False(t, hit("one.test"))
	})
}
