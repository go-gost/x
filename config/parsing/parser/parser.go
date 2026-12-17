package parser

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/go-gost/core/logger"
	"github.com/go-gost/x/config"
	"github.com/go-gost/x/config/cmd"
	xmd "github.com/go-gost/x/metadata"
	mdutil "github.com/go-gost/x/metadata/util"
)

var (
	defaultParser = &parser{}

	// findConfigFile locates an auto-discovered config file; replaced in
	// tests so they do not depend on files under /etc/gost or $HOME.
	findConfigFile = config.FindConfigFile
)

// Init stores the parsed CLI arguments so that subsequent calls to Parse can
// merge them with config-file and environment-variable sources.
func Init(args Args) {
	defaultParser = &parser{
		args: args,
	}
}

// Parse reads configuration from the sources specified during Init (config
// file, CLI services/nodes, and environment variables) and returns a merged
// Config ready for loading.
func Parse() (*config.Config, error) {
	return defaultParser.Parse()
}

// Args holds the raw CLI flags and positional arguments that Init will merge
// into the final configuration.
type Args struct {
	// CfgFiles is the list of YAML or JSON config sources: file paths,
	// HTTP(S) URLs, "-" for stdin, or an inline JSON string.
	// Multiple sources are merged left-to-right.
	CfgFiles []string

	// ExpandEnv substitutes ${NAME} references with environment variable
	// values in local configuration sources (files, stdin, inline JSON)
	// before they are decoded. See expandEnv for the exact rules. HTTP(S)
	// sources are never expanded. Expanded files are not recorded as the
	// config file and are marked as templates, so the API does not save
	// over them unless an explicit path is given.
	ExpandEnv bool

	// Services is the list of service definitions from -L flags.
	Services []string

	// Nodes is the list of chain-node definitions from -F flags.
	Nodes []string

	// Debug toggles debug-level logging.
	Debug bool

	// Trace toggles trace-level logging (supersedes Debug).
	Trace bool

	// ApiAddr is the address for the HTTP API server.
	ApiAddr string

	// MetricsAddr is the address for the Prometheus metrics endpoint.
	MetricsAddr string
}

type parser struct {
	args Args
}

func (p *parser) Parse() (*config.Config, error) {
	cfg := &config.Config{}

	for _, cfgFile := range p.args.CfgFiles {
		cfgFile = strings.TrimSpace(cfgFile)
		if cfgFile == "" {
			continue
		}
		fcfg, err := readConfig(cfgFile, p.args.ExpandEnv)
		if err != nil {
			return nil, err
		}
		cfg = mergeConfig(cfg, fcfg)
	}

	cmdCfg, err := cmd.BuildConfigFromCmd(p.args.Services, p.args.Nodes)
	if err != nil {
		return nil, err
	}
	cfg = mergeConfig(cfg, cmdCfg)

	if len(cfg.Services) == 0 && p.args.ApiAddr == "" && cfg.API == nil &&
		len(p.args.CfgFiles) == 0 {
		// With expansion on, an auto-discovered gost.<ext> gets the same
		// expansion and template protection as an explicit -C file. When
		// none is found, fall through to Load so the error is unchanged.
		if file, ok := findConfigFile(); ok && p.args.ExpandEnv {
			if err := readExpandedFile(file, cfg); err != nil {
				return nil, err
			}
		} else if err := cfg.Load(); err != nil {
			return nil, err
		}
	}

	if v := os.Getenv("GOST_LOGGER_LEVEL"); v != "" {
		if cfg.Log == nil {
			cfg.Log = &config.LogConfig{}
		}
		cfg.Log.Level = v
	}
	if v := os.Getenv("GOST_API"); v != "" {
		// GOST_API takes the same place as the -api flag: it replaces the
		// api section of the configuration file as a whole.
		cfg.API = &config.APIConfig{}
		applyAPIAddr(cfg.API, v)
	}
	if v := os.Getenv("GOST_METRICS"); v != "" {
		// GOST_METRICS takes the same place as the -metrics flag: it
		// replaces the metrics section of the configuration file as a
		// whole.
		cfg.Metrics = &config.MetricsConfig{}
		applyMetricsAddr(cfg.Metrics, v)
	}
	if v := os.Getenv("GOST_PROFILING"); v != "" {
		if cfg.Profiling == nil {
			cfg.Profiling = &config.ProfilingConfig{}
		}
		cfg.Profiling.Addr = v
	}

	if p.args.Debug || p.args.Trace {
		if cfg.Log == nil {
			cfg.Log = &config.LogConfig{}
		}

		cfg.Log.Level = string(logger.DebugLevel)
		if p.args.Trace {
			cfg.Log.Level = string(logger.TraceLevel)
		}
	}

	if p.args.ApiAddr != "" {
		// The -api flag replaces the api section of the configuration file
		// as a whole. Passing it on the command line is a deliberate
		// override, so the configured credentials must not leak into it.
		cfg.API = &config.APIConfig{}
		applyAPIAddr(cfg.API, p.args.ApiAddr)
	}
	if p.args.MetricsAddr != "" {
		cfg.Metrics = &config.MetricsConfig{}
		applyMetricsAddr(cfg.Metrics, p.args.MetricsAddr)
	}

	if err := cfg.ValidateAutherReferences(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// applyAPIAddr parses an API listen address and applies the settings it
// specifies to cfg. Settings that the address does not specify are left
// untouched; whether the caller replaces the whole api section or extends it
// is up to the caller.
//
// The address may carry inline credentials ("user:pass@host:port") and query
// options ("?pathPrefix=/api&accesslog=true"). A unix domain socket address
// ("unix:///var/run/gost.sock") keeps its scheme and path, as it carries the
// socket path in the URL path rather than in the host.
func applyAPIAddr(cfg *config.APIConfig, addr string) {
	u, err := cmd.Norm(addr)
	if err != nil || u == nil {
		cfg.Addr = addr
		return
	}

	switch {
	case u.Scheme == "unix":
		cfg.Addr = "unix://" + u.Host + u.Path
	case u.Host != "":
		cfg.Addr = u.Host
	default:
		// The address does not carry a host:port pair. Keep it as given so
		// that the failure surfaces at bind time instead of silently
		// turning into a wildcard listener.
		cfg.Addr = addr
	}

	if u.User != nil {
		username := u.User.Username()
		password, _ := u.User.Password()
		cfg.Auth = &config.AuthConfig{
			Username: username,
			Password: password,
		}
	}

	m := map[string]any{}
	for k, v := range u.Query() {
		if len(v) > 0 {
			m[k] = v[0]
		}
	}
	md := xmd.NewMetadata(m)
	if mdutil.IsExists(md, "pathPrefix") {
		cfg.PathPrefix = mdutil.GetString(md, "pathPrefix")
	}
	if mdutil.IsExists(md, "accesslog") {
		cfg.AccessLog = mdutil.GetBool(md, "accesslog")
	}
}

// applyMetricsAddr parses a metrics listen address and applies the settings
// it specifies to cfg. Settings that the address does not specify are left
// untouched; whether the caller replaces the whole metrics section or extends
// it is up to the caller.
//
// The address may carry inline credentials ("user:pass@host:port") and the
// path option ("?path=/metrics"). A unix domain socket address
// ("unix:///var/run/gost.sock") keeps its scheme and path, as it carries the
// socket path in the URL path rather than in the host.
func applyMetricsAddr(cfg *config.MetricsConfig, addr string) {
	u, err := cmd.Norm(addr)
	if err != nil || u == nil {
		cfg.Addr = addr
		return
	}

	switch {
	case u.Scheme == "unix":
		cfg.Addr = "unix://" + u.Host + u.Path
	case u.Host != "":
		cfg.Addr = u.Host
	default:
		// The address does not carry a host:port pair. Keep it as given so
		// that the failure surfaces at bind time instead of silently
		// turning into a wildcard listener.
		cfg.Addr = addr
	}

	if u.User != nil {
		username := u.User.Username()
		password, _ := u.User.Password()
		cfg.Auth = &config.AuthConfig{
			Username: username,
			Password: password,
		}
	}

	m := map[string]any{}
	for k, v := range u.Query() {
		if len(v) > 0 {
			m[k] = v[0]
		}
	}
	md := xmd.NewMetadata(m)
	if mdutil.IsExists(md, "path") {
		cfg.Path = mdutil.GetString(md, "path")
	}
}

// readConfig reads a single configuration source, which may be "-" (stdin),
// an HTTP(S) URL, an inline JSON string starting with "{", or a file path.
func readConfig(cfgFile string, expandEnv bool) (*config.Config, error) {
	cfg := &config.Config{}

	if cfgFile == "-" { // stdin
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			return nil, err
		}
		if len(data) == 0 {
			return nil, fmt.Errorf("read config from stdin: %w", io.EOF)
		}
		if expandEnv {
			data = []byte(expandEnvRefs(string(data)))
		}
		format := "yaml"
		if len(data) > 0 && data[0] == '{' {
			format = "json"
		}
		if err := cfg.Read(bytes.NewReader(data), format); err != nil {
			return nil, err
		}
	} else if strings.HasPrefix(cfgFile, "{") && strings.HasSuffix(cfgFile, "}") { // inline
		data := cfgFile
		if expandEnv {
			data = expandEnvRefs(data)
		}
		if err := json.Unmarshal([]byte(data), cfg); err != nil {
			return nil, err
		}
	} else if isHTTPURL(cfgFile) { // URL; never expanded, see Args.ExpandEnv
		if err := readConfigFromURL(cfgFile, cfg); err != nil {
			return nil, err
		}
	} else if expandEnv { // file, expanded
		if err := readExpandedFile(cfgFile, cfg); err != nil {
			return nil, err
		}
	} else {
		if err := cfg.ReadFile(cfgFile); err != nil { // file
			return nil, err
		}
	}

	return cfg, nil
}

// readExpandedFile reads file, expands ${NAME} references in it and decodes
// the result into cfg, with the format taken from the file extension.
//
// It reads the file itself rather than via cfg.ReadFile so the path is not
// recorded as config.ConfigFile(), and marks it as a template so POST /config
// does not overwrite it through its gost.yaml/gost.json fallback either.
func readExpandedFile(file string, cfg *config.Config) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	config.MarkTemplateFile(file)
	format := strings.TrimPrefix(filepath.Ext(file), ".") // force format from extension, as ReadFile does
	return cfg.Read(strings.NewReader(expandEnvRefs(string(data))), format)
}

// envRef matches ${NAME} and its escaped form $${NAME}.
var envRef = regexp.MustCompile(`\$(\$?)\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// expandEnvRefs replaces ${NAME} in s with the value of environment variable
// NAME. Unlike os.ExpandEnv it leaves everything else alone:
//   - unbraced forms such as $1, $name and $$ are not touched, so regex
//     replacement templates and passwords containing '$' survive;
//   - ${NAME} is left as-is when NAME is not set;
//   - $${NAME} is an escape and yields the literal ${NAME}.
//
// Substitution is textual and happens before decoding, so a value containing
// quotes or newlines can change the structure of the document.
func expandEnvRefs(s string) string {
	return envRef.ReplaceAllStringFunc(s, func(m string) string {
		sub := envRef.FindStringSubmatch(m)
		if sub[1] != "" { // $${NAME} -> literal ${NAME}
			return m[1:]
		}
		if v, ok := os.LookupEnv(sub[2]); ok {
			return v
		}
		return m
	})
}

// isHTTPURL reports whether s is an HTTP or HTTPS URL.
func isHTTPURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme != "" && u.Host != "" &&
		(u.Scheme == "http" || u.Scheme == "https")
}

// maxConfigSize is the maximum response body size for remote config files.
const maxConfigSize = 10 << 20 // 10 MiB

// sharedHTTPClient is reused across config URL fetches to benefit from
// connection pooling.
var sharedHTTPClient = &http.Client{
	Timeout: 30 * time.Second,
}

// readConfigFromURL fetches a configuration from an HTTP(S) URL and reads it
// into cfg. The format (yaml or json) is detected from the Content-Type header
// or the URL path extension.
func readConfigFromURL(urlStr string, cfg *config.Config) error {
	resp, err := sharedHTTPClient.Get(urlStr)
	if err != nil {
		return fmt.Errorf("fetch config from %s: %w", sanitizeURL(urlStr), err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body) // drain body for connection reuse; ignore error since we are already failing
		return fmt.Errorf("fetch config from %s: %s", sanitizeURL(urlStr), resp.Status)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxConfigSize+1))
	if err != nil {
		return fmt.Errorf("read config from %s: %w", sanitizeURL(urlStr), err)
	}
	if len(data) > maxConfigSize {
		return fmt.Errorf("config from %s exceeds maximum size %d", sanitizeURL(urlStr), maxConfigSize)
	}
	format := detectFormat(resp.Header.Get("Content-Type"), urlStr)

	if err := cfg.Read(bytes.NewReader(data), format); err != nil {
		return fmt.Errorf("parse config from %s: %w", sanitizeURL(urlStr), err)
	}
	return nil
}

// sanitizeURL returns the URL with any embedded userinfo stripped for safe
// use in error messages.
func sanitizeURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	u.User = nil
	return u.String()
}

// detectFormat determines the config format from the HTTP Content-Type header
// or the URL path extension. Returns "yaml" or "json".
func detectFormat(contentType, urlStr string) string {
	if mediatype, _, err := mime.ParseMediaType(contentType); err == nil {
		switch mediatype {
		case "application/json":
			return "json"
		case "application/yaml", "application/x-yaml",
			"text/yaml", "text/x-yaml":
			return "yaml"
		}
	}

	if u, err := url.Parse(urlStr); err == nil {
		switch strings.ToLower(strings.TrimPrefix(path.Ext(u.Path), ".")) {
		case "json":
			return "json"
		case "yaml", "yml":
			return "yaml"
		}
	}

	return "yaml"
}

func mergeConfig(cfg1, cfg2 *config.Config) *config.Config {
	if cfg1 == nil {
		return cfg2
	}
	if cfg2 == nil {
		return cfg1
	}

	cfg := &config.Config{
		Services:   append(cfg1.Services, cfg2.Services...),
		Chains:     append(cfg1.Chains, cfg2.Chains...),
		Hops:       append(cfg1.Hops, cfg2.Hops...),
		Nodes:      append(cfg1.Nodes, cfg2.Nodes...),
		Authers:    append(cfg1.Authers, cfg2.Authers...),
		Admissions: append(cfg1.Admissions, cfg2.Admissions...),
		Bypasses:   append(cfg1.Bypasses, cfg2.Bypasses...),
		Resolvers:  append(cfg1.Resolvers, cfg2.Resolvers...),
		Hosts:      append(cfg1.Hosts, cfg2.Hosts...),
		Ingresses:  append(cfg1.Ingresses, cfg2.Ingresses...),
		SDs:        append(cfg1.SDs, cfg2.SDs...),
		Recorders:  append(cfg1.Recorders, cfg2.Recorders...),
		Rewriters:  append(cfg1.Rewriters, cfg2.Rewriters...),
		P2Ps:       append(cfg1.P2Ps, cfg2.P2Ps...),
		Caches:     append(cfg1.Caches, cfg2.Caches...),
		Limiters:   append(cfg1.Limiters, cfg2.Limiters...),
		Quotas:     append(cfg1.Quotas, cfg2.Quotas...),
		CLimiters:  append(cfg1.CLimiters, cfg2.CLimiters...),
		RLimiters:  append(cfg1.RLimiters, cfg2.RLimiters...),
		Loggers:    append(cfg1.Loggers, cfg2.Loggers...),
		Routers:    append(cfg1.Routers, cfg2.Routers...),
		Observers:  append(cfg1.Observers, cfg2.Observers...),
		TLS:        cfg1.TLS,
		Log:        cfg1.Log,
		API:        cfg1.API,
		Metrics:    cfg1.Metrics,
		Profiling:  cfg1.Profiling,
		Dashboard:  cfg1.Dashboard,
	}
	if cfg2.TLS != nil {
		cfg.TLS = cfg2.TLS
	}
	if cfg2.Log != nil {
		cfg.Log = cfg2.Log
	}
	if cfg2.API != nil {
		cfg.API = cfg2.API
	}
	if cfg2.Metrics != nil {
		cfg.Metrics = cfg2.Metrics
	}
	if cfg2.Dashboard != nil {
		cfg.Dashboard = cfg2.Dashboard
	}
	if cfg2.Profiling != nil {
		cfg.Profiling = cfg2.Profiling
	}

	return cfg
}
