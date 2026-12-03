package service

import (
	"context"
	"net"

	"github.com/go-gost/core/bypass"
	"github.com/go-gost/core/chain"
	ictx "github.com/go-gost/x/internal/ctx"
)

// MDKeyBypassResolved is the service metadata key that enables re-checking the
// service bypass against the resolved address of outbound dials and direct
// SOCKS5 and HTTP UDP relay destinations.
//
//	services:
//	- name: socks
//	  bypasses: [deny-private]
//	  metadata:
//	    bypass.resolved: true
//
// Without it, a client that sends a hostname (SOCKS5 domain address type, HTTP
// CONNECT host, absolute-URI forward) is checked by name only, so a hostname
// resolving to a refused address (e.g. 169.254.169.254, 10.0.0.0/8) is dialed.
const MDKeyBypassResolved = "bypass.resolved"

// resolvedBypassRouter wraps the handler router and attaches the service
// bypass to the dial context; the final dialer evaluates it against each
// resolved ip:port right before connecting (net.Dialer Control hook), which
// also covers DNS rebinding and every redirect hop the client sends through.
type resolvedBypassRouter struct {
	chain.Router
	bypass  bypass.Bypass
	service string
}

func (r *resolvedBypassRouter) Dial(ctx context.Context, network, address string, opts ...chain.DialOption) (net.Conn, error) {
	return r.Router.Dial(r.DialBypassContext(ctx), network, address, opts...)
}

func (r *resolvedBypassRouter) DialBypassContext(ctx context.Context) context.Context {
	return ictx.ContextWithDialBypass(ctx, r.bypass, r.service)
}
