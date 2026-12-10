package ctx

import (
	"context"
	"testing"
)

func TestRouteHost(t *testing.T) {
	ctx := context.Background()
	if got := RouteHostFromContext(ctx); got != "" {
		t.Fatalf("RouteHostFromContext(background) = %q, want empty", got)
	}

	ctx = ContextWithRouteHost(ctx, "example.com:443")
	if got := RouteHostFromContext(ctx); got != "example.com:443" {
		t.Fatalf("RouteHostFromContext = %q, want example.com:443", got)
	}

	// An empty host is not a route host: callers pass "" for "no sniffed host",
	// and it must not shadow the name the flow was already routed by.
	if got := RouteHostFromContext(ContextWithRouteHost(ctx, "")); got != "example.com:443" {
		t.Fatalf("ContextWithRouteHost(ctx, \"\") replaced the host with %q", got)
	}

	// ContextWithoutRouteHost clears an existing host so nested dials do not
	// inherit it, and is a no-op when no host is set.
	cleared := ContextWithoutRouteHost(ctx)
	if got := RouteHostFromContext(cleared); got != "" {
		t.Fatalf("RouteHostFromContext(cleared) = %q, want empty", got)
	}
	if got := ContextWithoutRouteHost(context.Background()); got != context.Background() {
		t.Fatalf("ContextWithoutRouteHost(background) allocated an unnecessary child context")
	}
}
