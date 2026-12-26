package routing

import (
	"context"
	"io"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/go-gost/core/routing"
	xbypass "github.com/go-gost/x/bypass"
	"github.com/go-gost/x/registry"
	"github.com/stretchr/testify/require"
)

type gatedList struct{ gate chan struct{} }

func (l gatedList) Load(ctx context.Context) (io.Reader, error) {
	select {
	case <-l.gate:
		return strings.NewReader("a.test\n"), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (gatedList) Close() error { return nil }

func TestStrictBypassSnapshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const name = "strict-snapshot"
		reg := registry.BypassRegistry()
		defer reg.Unregister(name)
		pos, err := NewMatcher("Bypass(`strict-snapshot`)")
		require.NoError(t, err)
		neg, err := NewMatcher("!(Bypass(`strict-snapshot`) || Host(`b.test`))")
		require.NoError(t, err)
		req := &routing.Request{Host: "a.test:443", Network: "tcp"}
		check := func(e *BypassEvaluation, m routing.Matcher, want, fail bool) {
			t.Helper()
			got, err := e.Match(m, req)
			require.Equal(t, want, got)
			require.Equal(t, fail, err != nil)
		}
		check(new(BypassEvaluation), neg, false, true)
		l := gatedList{make(chan struct{})}
		require.NoError(t, reg.Register(name, xbypass.NewBypass(xbypass.WhitelistOption(true), xbypass.FileLoaderOption(l))))
		synctest.Wait()
		check(new(BypassEvaluation), neg, false, true)
		close(l.gate)
		synctest.Wait()
		e := new(BypassEvaluation)
		check(e, pos, true, false)
		reg.Unregister(name)
		require.NoError(t, reg.Register(name, xbypass.NewBypass(xbypass.WhitelistOption(true))))
		check(e, neg, false, false)                    // same selection, same result
		check(new(BypassEvaluation), neg, true, false) // empty snapshot, next dial
		reg.Unregister(name)
		check(new(BypassEvaluation), neg, false, true)
		// Non-strict matching continues to follow the ordinary matcher.
		var ordinary *BypassEvaluation
		got, err := ordinary.Match(neg, req)
		require.NoError(t, err)
		require.Equal(t, neg.Match(req), got)
	})
}
