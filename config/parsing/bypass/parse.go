package bypass

import (
	"crypto/tls"
	"fmt"
	"os"
	"strings"

	"github.com/go-gost/core/bypass"
	"github.com/go-gost/core/logger"
	xbypass "github.com/go-gost/x/bypass"
	bypass_plugin "github.com/go-gost/x/bypass/plugin"
	"github.com/go-gost/x/config"
	"github.com/go-gost/x/internal/loader"
	"github.com/go-gost/x/internal/plugin"
	xplugin "github.com/go-gost/x/plugin"
	"github.com/go-gost/x/registry"
)

// ParseBypass converts a BypassConfig into a bypass.Bypass. It resolves plugin
// backends (HTTP or gRPC) when cfg.Plugin is set, or constructs an in-process
// bypass with optional file, Redis, and HTTP hot-reload support.
func ParseBypass(cfg *config.BypassConfig) bypass.Bypass {
	bp, err := ParseBypassWithError(cfg)
	if err != nil {
		logger.Default().Errorf("bypass %s: %v", cfg.Name, err)
	}
	return bp
}

// ParseBypassWithError reports configuration and synchronous first-read
// errors so callers can reject an update before replacing a working bypass.
func ParseBypassWithError(cfg *config.BypassConfig) (bypass.Bypass, error) {
	if cfg == nil {
		return nil, nil
	}
	if cfg.SyncInitialLoad {
		if cfg.File == nil || cfg.File.Path == "" || cfg.Plugin != nil || cfg.HTTP != nil || cfg.Redis != nil {
			return nil, fmt.Errorf("syncInitialLoad requires file.path and cannot be combined with plugin, http or redis")
		}
		// Avoid blocking service startup on a named pipe or device.
		info, err := os.Stat(cfg.File.Path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("syncInitialLoad requires a regular file: %s", cfg.File.Path)
		}
	}

	if cfg.Plugin != nil {
		whitelist := cfg.Reverse || cfg.Whitelist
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
			return bypass_plugin.NewHTTPPlugin(
				cfg.Name, cfg.Plugin.Addr,
				plugin.TokenOption(cfg.Plugin.Token),
				plugin.TLSConfigOption(tlsCfg),
				plugin.TimeoutOption(cfg.Plugin.Timeout),
				plugin.WhitelistOption(whitelist),
			), nil
		default:
			return bypass_plugin.NewGRPCPlugin(
				cfg.Name, cfg.Plugin.Addr,
				plugin.TokenOption(cfg.Plugin.Token),
				plugin.TLSConfigOption(tlsCfg),
				plugin.WhitelistOption(whitelist),
			), nil
		}
	}

	opts := []xbypass.Option{
		xbypass.MatchersOption(cfg.Matchers),
		xbypass.WhitelistOption(cfg.Reverse || cfg.Whitelist),
		xbypass.NetworkOption(cfg.Network),
		xbypass.ReloadPeriodOption(cfg.Reload),
		xbypass.LoggerOption(logger.Default().WithFields(map[string]any{
			"kind":   "bypass",
			"bypass": cfg.Name,
		})),
	}
	if cfg.File != nil && cfg.File.Path != "" {
		opts = append(opts, xbypass.FileLoaderOption(loader.FileLoader(cfg.File.Path)))
	}
	if cfg.Redis != nil && cfg.Redis.Addr != "" {
		opts = append(opts, xbypass.RedisLoaderOption(loader.RedisSetLoader(
			cfg.Redis.Addr,
			loader.DBRedisLoaderOption(cfg.Redis.DB),
			loader.UsernameRedisLoaderOption(cfg.Redis.Username),
			loader.PasswordRedisLoaderOption(cfg.Redis.Password),
			loader.KeyRedisLoaderOption(cfg.Redis.Key),
		)))
	}
	if cfg.HTTP != nil && cfg.HTTP.URL != "" {
		opts = append(opts, xbypass.HTTPLoaderOption(loader.HTTPLoader(
			cfg.HTTP.URL,
			loader.TimeoutHTTPLoaderOption(cfg.HTTP.Timeout),
		)))
	}

	if cfg.SyncInitialLoad {
		return xbypass.NewBypassWithInitialLoad(opts...)
	}
	return xbypass.NewBypass(opts...), nil
}

// List resolves one or more bypass names from the registry. It returns only
// the bypasses that were found, skipping any that are not registered.
func List(name string, names ...string) []bypass.Bypass {
	var bypasses []bypass.Bypass
	if bp := registry.BypassRegistry().Get(name); bp != nil {
		bypasses = append(bypasses, bp)
	}
	for _, s := range names {
		if bp := registry.BypassRegistry().Get(s); bp != nil {
			bypasses = append(bypasses, bp)
		}
	}
	return bypasses
}
