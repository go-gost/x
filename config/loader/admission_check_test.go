package loader

import (
	"context"
	"testing"
	"time"

	"github.com/go-gost/x/config"
	"github.com/go-gost/x/config/parsing"
	"github.com/go-gost/x/registry"
	"github.com/stretchr/testify/require"
)

func TestLoadWithStatusRejectsInvalidAdmissionBeforeApply(t *testing.T) {
	const checkName = "loader-test-check"
	const ruleName = "loader-test-rule"
	calls := make(chan struct{}, 8)
	r := registry.AdmissionCheckRegistry()
	require.NoError(t, r.Register(checkName, func(context.Context) error {
		calls <- struct{}{}
		return nil
	}))
	t.Cleanup(func() { r.Unregister(checkName) })
	t.Cleanup(func() { registry.AdmissionRegistry().Unregister(ruleName) })
	t.Cleanup(func() { registry.LoggerRegistry().Unregister("active-logger") })

	valid := &config.AdmissionConfig{Name: ruleName, Check: checkName, Reload: time.Hour}
	active := &config.Config{
		Admissions: []*config.AdmissionConfig{valid},
		Loggers:    []*config.LoggerConfig{{Name: "active-logger", Log: &config.LogConfig{}}},
	}
	started, err := LoadWithStatus(active)
	require.True(t, started)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		return registry.AdmissionRegistry().Get(ruleName).Admit(t.Context(), "tcp", "127.0.0.1")
	}, time.Second, time.Millisecond)
	require.Len(t, calls, 1)
	oldTLS := parsing.DefaultTLSConfig()

	for _, tc := range []struct {
		name string
		bad  *config.AdmissionConfig
	}{
		{"unknown", &config.AdmissionConfig{Name: "bad", Check: "unknown", Reload: time.Second}},
		{"duplicate", valid},
		{"no period", &config.AdmissionConfig{Name: "bad", Check: checkName}},
		{"plugin", &config.AdmissionConfig{Name: "bad", Check: checkName, Reload: time.Second, Plugin: &config.PluginConfig{}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			started, err := LoadWithStatus(&config.Config{
				Admissions: []*config.AdmissionConfig{valid, tc.bad},
			})
			require.Error(t, err)
			require.False(t, started)
			require.Same(t, oldTLS, parsing.DefaultTLSConfig())
			require.True(t, registry.LoggerRegistry().IsRegistered("active-logger"))
			require.True(t, registry.AdmissionRegistry().Get(ruleName).Admit(t.Context(), "tcp", "127.0.0.1"))
			require.Len(t, calls, 1)
		})
	}
}
