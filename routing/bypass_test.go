package routing

import (
	"testing"

	"github.com/go-gost/core/routing"
	xbypass "github.com/go-gost/x/bypass"
	"github.com/go-gost/x/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBypassMatcherRegistrationLifecycle(t *testing.T) {
	const name = "routing-lifecycle"
	reg := registry.BypassRegistry()
	require.False(t, reg.IsRegistered(name))
	t.Cleanup(func() { reg.Unregister(name) })

	// Compile only once, before the referenced bypass exists.
	rule := "Bypass(`" + name + "`)"
	positive, err := NewMatcher(rule)
	require.NoError(t, err)
	negative, err := NewMatcher("!" + rule)
	require.NoError(t, err)

	check := func(stage, host string, want bool) {
		t.Helper()
		req := &routing.Request{Network: "tcp", Host: host}
		assert.Equal(t, want, positive.Match(req), "%s: %s", stage, host)
		assert.Equal(t, !want, negative.Match(req), "%s (negated): %s", stage, host)
	}
	const listed, other = "listed.test:443", "other.test:443"
	check("missing", other, false)

	patterns := xbypass.MatchersOption([]string{"listed.test"})
	require.NoError(t, reg.Register(name, xbypass.NewBypass(patterns, xbypass.WhitelistOption(true))))
	check("whitelist", listed, true)
	check("whitelist", other, false)

	reg.Unregister(name)
	require.NoError(t, reg.Register(name, xbypass.NewBypass(patterns)))
	check("blacklist", listed, false)
	check("blacklist", other, true)

	reg.Unregister(name)
	check("removed", other, false)
}
