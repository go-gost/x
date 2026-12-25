package bypass

import (
	"context"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-gost/core/bypass"
	"github.com/stretchr/testify/require"
)

type initialLoadProbe struct {
	reads atomic.Int32
	gate  chan struct{}
}

func (l *initialLoadProbe) Load(ctx context.Context) (io.Reader, error) {
	switch l.reads.Add(1) {
	case 1:
		select {
		case <-l.gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return strings.NewReader("first.test\n"), nil
	case 2:
		return nil, io.ErrUnexpectedEOF
	default:
		return strings.NewReader("next.test\n"), nil
	}
}

func (*initialLoadProbe) Close() error { return nil }

func TestInitialLoadAndPeriodicRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &initialLoadProbe{gate: make(chan struct{})}
		var bp bypass.Bypass
		var err error
		done := make(chan struct{})
		go func() {
			defer close(done)
			bp, err = NewBypassWithInitialLoad(FileLoaderOption(l), ReloadPeriodOption(time.Second))
		}()
		synctest.Wait()
		require.Equal(t, 1, int(l.reads.Load()))
		select {
		case <-done:
			t.Error("constructor returned before the first read completed")
		default:
		}
		close(l.gate)
		<-done
		require.NoError(t, err)
		defer bp.(io.Closer).Close()
		hit := func(host string) bool { return bp.Contains(t.Context(), "tcp", host) }
		require.True(t, hit("first.test"))
		synctest.Wait()
		require.Equal(t, 1, int(l.reads.Load()), "no second immediate read")

		time.Sleep(time.Second)
		synctest.Wait()
		require.Equal(t, 2, int(l.reads.Load()))
		require.True(t, hit("first.test"), "keep the previous snapshot on error")

		time.Sleep(time.Second)
		synctest.Wait()
		require.Equal(t, 3, int(l.reads.Load()))
		require.True(t, hit("next.test"))
		require.False(t, hit("first.test"))
	})
}

func TestInitialLoadFailureClosesLoader(t *testing.T) {
	l := &mockLoader{loadErr: io.ErrUnexpectedEOF}
	bp, err := NewBypassWithInitialLoad(FileLoaderOption(l), ReloadPeriodOption(time.Second))
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.Nil(t, bp)
	require.True(t, l.closed)
}

func TestInitialLoadAsyncByDefault(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &initialLoadProbe{gate: make(chan struct{})}
		bp := NewBypass(FileLoaderOption(l))
		defer bp.(io.Closer).Close()
		synctest.Wait()
		require.Equal(t, 1, int(l.reads.Load()))
		require.False(t, bp.Contains(t.Context(), "tcp", "first.test"))
		close(l.gate)
		synctest.Wait()
		require.True(t, bp.Contains(t.Context(), "tcp", "first.test"))
	})
}
