package service

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/go-gost/core/chain"
	xbypass "github.com/go-gost/x/bypass"
	xchain "github.com/go-gost/x/chain"
	"github.com/go-gost/x/config"
	xlogger "github.com/go-gost/x/logger"
	"github.com/go-gost/x/registry"
	"github.com/stretchr/testify/require"
)

// Exercise real config decoding, lazy lookups, matching and the router's
// direct fallback. A listening target makes accidental direct dials succeed.
func TestStrictGroupDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	addr := ln.Addr().String()
	const name = "strict-939-list"
	reg := registry.BypassRegistry()
	require.NoError(t, reg.Register(name, xbypass.NewBypass(xbypass.WhitelistOption(true), xbypass.MatchersOption([]string{"127.0.0.1"}))))
	defer reg.Unregister(name)
	for _, test := range []struct {
		name, rule     string
		strict, remove bool
	}{
		{"legacy no match", "Host(\"never.test\")", false, false},
		{"strict no match", "Host(\"never.test\")", true, false},
		{"chain not registered", "Bypass(\"strict-939-list\")", true, false},
		{"negative after removal", "!Bypass(\"strict-939-list\")", true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var cfg config.Config
			y := fmt.Sprintf(`services:
- name: svc
  handler:
    chainGroup:
      strict: %t
      chains:
      - chain: absent-939
        matcher:
          rule: '%s'
`, test.strict, test.rule)
			require.NoError(t, cfg.Read(strings.NewReader(y), "yaml"))
			g := chainGroup("", cfg.Services[0].Handler.ChainGroup, xlogger.Nop())
			r := xchain.NewRouter(chain.LoggerRouterOption(xlogger.Nop()), chain.ChainRouterOption(g), chain.RetriesRouterOption(2))
			defer r.Close()
			if test.remove {
				reg.Unregister(name)
			}
			c, err := r.Dial(context.Background(), "tcp", addr)
			if c != nil {
				c.Close()
			}
			if test.strict {
				require.ErrorIs(t, err, xchain.ErrEmptyRoute)
				require.Nil(t, c)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestStrictInvalidConfig(t *testing.T) {
	g := &config.ChainGroupConfig{Strict: true}
	require.Error(t, validateStrictGroup("", g, false))
	entry := &config.ChainGroupEntry{Chain: "a"}
	g.Chains = []*config.ChainGroupEntry{entry}
	require.Error(t, validateStrictGroup("", g, false))
	entry.Matcher = &config.NodeMatcherConfig{Rule: "Bad("}
	require.Error(t, validateStrictGroup("", g, false))
	entry.Matcher.Rule = "Host(\"a.test\")"
	require.Error(t, validateStrictGroup("other", g, false))
	require.Error(t, validateStrictGroup("", g, true))
	require.NoError(t, validateStrictGroup("", g, false))
}
