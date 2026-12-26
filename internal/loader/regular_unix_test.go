//go:build unix

package loader

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestRegularFileLoaderFIFOReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules")
	require.NoError(t, os.WriteFile(path, []byte("first\n"), 0600))
	l := RegularFileLoader(path)
	defer l.Close()
	ctx := t.Context()
	r, err := l.Load(ctx)
	require.NoError(t, err)
	data, err := io.ReadAll(r)
	require.NoError(t, err)
	require.Equal(t, "first\n", string(data))

	// Control the exact point of replacement without racing a background writer.
	before, err := os.Stat(path)
	require.NoError(t, err)
	require.NoError(t, os.Rename(path, path+".old"))
	require.NoError(t, os.WriteFile(path, []byte("other\n"), 0600))
	f, err := openRegularFile(path, before)
	if f != nil {
		f.Close()
	}
	require.Error(t, err)
	require.NoError(t, os.Remove(path))
	require.NoError(t, unix.Mkfifo(path, 0600))
	for _, method := range []string{"open after stat", "Load", "List"} {
		done := make(chan error, 1)
		go func() {
			var err error
			switch method {
			case "open after stat":
				var f *os.File
				f, err = openRegularFile(path, before)
				if f != nil {
					f.Close()
				}
			case "Load":
				_, err = l.Load(ctx)
			case "List":
				_, err = l.(Lister).List(ctx)
			}
			done <- err
		}()
		select {
		case err := <-done:
			require.Error(t, err, method)
		case <-time.After(2 * time.Second):
			// Release a regressed blocking open without blocking the test itself.
			if w, err := os.OpenFile(path, os.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
				w.Close()
			}
			t.Fatalf("%s waited for a FIFO writer", method)
		}
	}
}
