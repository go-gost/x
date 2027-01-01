package admission

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"

	"github.com/go-gost/core/admission"
	"github.com/go-gost/core/logger"
	xadmission "github.com/go-gost/x/admission"
	admission_plugin "github.com/go-gost/x/admission/plugin"
	"github.com/go-gost/x/config"
	"github.com/go-gost/x/internal/loader"
	"github.com/go-gost/x/internal/plugin"
	xplugin "github.com/go-gost/x/plugin"
	"github.com/go-gost/x/registry"
)

// ParseAdmission converts an AdmissionConfig into an admission.Admission. It
// resolves plugin backends (HTTP or gRPC) when cfg.Plugin is set, or
// constructs an in-process admission controller with optional file, Redis, and
// HTTP hot-reload support. Invalid checks deny access. Use
// ParseAdmissionWithError to reject invalid configuration before a reload.
func ParseAdmission(cfg *config.AdmissionConfig) admission.Admission {
	a, err := ParseAdmissionWithError(cfg)
	if err != nil {
		if log := logger.Default(); log != nil {
			log.Errorf("admission %s: %v", cfg.Name, err)
		}
		return denyAll{}
	}
	return a
}

type denyAll struct{}

func (denyAll) Admit(context.Context, string, string, ...admission.Option) bool { return false }

// ValidateCheck validates the named local check without starting any pollers.
// Config reloads use this before changing any running registries.
func ValidateCheck(cfg *config.AdmissionConfig) error {
	_, err := resolveCheck(cfg)
	return err
}

func resolveCheck(cfg *config.AdmissionConfig) (xadmission.Check, error) {
	if cfg == nil || cfg.Check == "" {
		return nil, nil
	}
	if cfg.Plugin != nil {
		return nil, fmt.Errorf("admission check and plugin are mutually exclusive")
	}
	if cfg.Reload <= 0 {
		return nil, fmt.Errorf("admission check requires a positive reload period")
	}
	check := registry.AdmissionCheckRegistry().Get(cfg.Check)
	if check == nil {
		return nil, fmt.Errorf("unknown admission check %q", cfg.Check)
	}
	return check, nil
}

// ParseAdmissionWithError resolves named checks only from the local registry.
func ParseAdmissionWithError(cfg *config.AdmissionConfig) (admission.Admission, error) {
	if cfg == nil {
		return nil, nil
	}
	check, err := resolveCheck(cfg)
	if err != nil {
		return nil, err
	}

	if cfg.Plugin != nil {
		if err := xplugin.Spawn(cfg.Plugin.Command); err != nil {
			logger.Default().Errorf("spawn plugin %s: %v", cfg.Name, err)
		}
		var tlsCfg *tls.Config
		if cfg.Plugin.TLS != nil {
			tlsCfg = &tls.Config{
				ServerName:         cfg.Plugin.TLS.ServerName,
				InsecureSkipVerify: !cfg.Plugin.TLS.Secure,
			}
		}
		switch strings.ToLower(cfg.Plugin.Type) {
		case "http":
			return admission_plugin.NewHTTPPlugin(
				cfg.Name, cfg.Plugin.Addr,
				plugin.TokenOption(cfg.Plugin.Token),
				plugin.TLSConfigOption(tlsCfg),
				plugin.TimeoutOption(cfg.Plugin.Timeout),
			), nil
		default:
			return admission_plugin.NewGRPCPlugin(
				cfg.Name, cfg.Plugin.Addr,
				plugin.TokenOption(cfg.Plugin.Token),
				plugin.TLSConfigOption(tlsCfg),
			), nil
		}
	}

	opts := []xadmission.Option{
		xadmission.CheckOption(check),
		xadmission.MatchersOption(cfg.Matchers),
		xadmission.WhitelistOption(cfg.Reverse || cfg.Whitelist),
		xadmission.ReloadPeriodOption(cfg.Reload),
		xadmission.LoggerOption(logger.Default().WithFields(map[string]any{
			"kind":      "admission",
			"admission": cfg.Name,
		})),
	}
	if cfg.File != nil && cfg.File.Path != "" {
		opts = append(opts, xadmission.FileLoaderOption(loader.FileLoader(cfg.File.Path)))
	}
	if cfg.Redis != nil && cfg.Redis.Addr != "" {
		opts = append(opts, xadmission.RedisLoaderOption(loader.RedisSetLoader(
			cfg.Redis.Addr,
			loader.DBRedisLoaderOption(cfg.Redis.DB),
			loader.UsernameRedisLoaderOption(cfg.Redis.Username),
			loader.PasswordRedisLoaderOption(cfg.Redis.Password),
			loader.KeyRedisLoaderOption(cfg.Redis.Key),
		)))
	}
	if cfg.HTTP != nil && cfg.HTTP.URL != "" {
		opts = append(opts, xadmission.HTTPLoaderOption(loader.HTTPLoader(
			cfg.HTTP.URL,
			loader.TimeoutHTTPLoaderOption(cfg.HTTP.Timeout),
		)))
	}

	return xadmission.NewAdmission(opts...), nil
}

// List resolves one or more admission controller names from the registry. It
// returns only the controllers that were found, skipping any that are not
// registered.
func List(name string, names ...string) []admission.Admission {
	var admissions []admission.Admission
	if adm := registry.AdmissionRegistry().Get(name); adm != nil {
		admissions = append(admissions, adm)
	}
	for _, s := range names {
		if adm := registry.AdmissionRegistry().Get(s); adm != nil {
			admissions = append(admissions, adm)
		}
	}

	return admissions
}
