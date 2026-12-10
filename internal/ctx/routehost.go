package ctx

import "context"

type routeHostKey struct{}

// ContextWithRouteHost records the host the caller based its routing decision
// on, for the cases where the dialed address cannot carry it: a fallback that
// must dial the already-resolved IP of a name that a bypass or hop rule knows
// only as a name. An empty host stores nothing.
func ContextWithRouteHost(ctx context.Context, host string) context.Context {
	if host == "" {
		return ctx
	}
	return context.WithValue(ctx, routeHostKey{}, host)
}

// RouteHostFromContext returns the routing host stored in ctx, or "".
func RouteHostFromContext(ctx context.Context) string {
	v, _ := ctx.Value(routeHostKey{}).(string)
	return v
}
