package ctx

import (
	"context"

	"github.com/go-gost/core/bypass"
)

type dialBypassKey struct{}

type dialBypass struct {
	bypass  bypass.Bypass
	service string
}

// ContextWithDialBypass stores the service's bypass so the final dialer can
// re-evaluate it against the RESOLVED destination address (ip:port) of every
// connection attempt. Handlers check bypass rules against the requested
// address, which may be a hostname; this closes the gap where a hostname
// resolves to an address the bypass would have refused (SSRF via DNS).
func ContextWithDialBypass(ctx context.Context, bp bypass.Bypass, service string) context.Context {
	if bp == nil {
		return ctx
	}
	return context.WithValue(ctx, dialBypassKey{}, dialBypass{bypass: bp, service: service})
}

// ContextWithoutDialBypass drops a dial bypass stored on ctx. Service resolver
// lookups use it so a nameserver dial (private resolver IP, or port 53 against
// a port whitelist) is not refused by the destination bypass.
func ContextWithoutDialBypass(ctx context.Context) context.Context {
	if _, ok := ctx.Value(dialBypassKey{}).(dialBypass); !ok {
		return ctx
	}
	return context.WithValue(ctx, dialBypassKey{}, dialBypass{})
}

// DialBypassFromContext returns the bypass and service name stored by
// ContextWithDialBypass, or a nil bypass.
func DialBypassFromContext(ctx context.Context) (bypass.Bypass, string) {
	v, _ := ctx.Value(dialBypassKey{}).(dialBypass)
	return v.bypass, v.service
}
