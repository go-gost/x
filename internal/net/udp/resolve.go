package udp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"

	"github.com/go-gost/core/bypass"
	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/hosts"
	"github.com/go-gost/core/logger"
	"github.com/go-gost/core/resolver"
	ictx "github.com/go-gost/x/internal/ctx"
)

// ErrUnresolved marks a datagram whose destination name did not resolve.
var ErrUnresolved = errors.New("no address for destination")

// ResolvePacketConn resolves domain destinations before writing to a direct UDP socket.
// If the router enables resolved bypass checks, it drops denied datagrams before sending.
func ResolvePacketConn(ctx context.Context, pc net.PacketConn, router chain.Router, log logger.Logger) net.PacketConn {
	if _, ok := pc.(*net.UDPConn); !ok {
		return pc
	}
	if r, ok := router.(interface {
		DialBypassContext(context.Context) context.Context
	}); ok {
		ctx = r.DialBypassContext(ctx)
	}
	return &resolvePacketConn{
		PacketConn: pc,
		ctx:        ctx,
		resolver:   router.Options().Resolver,
		hostMapper: router.Options().HostMapper,
		log:        log,
	}
}

type resolvePacketConn struct {
	net.PacketConn
	ctx        context.Context
	resolver   resolver.Resolver
	hostMapper hosts.HostMapper
	log        logger.Logger
}

func (c *resolvePacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	host, portStr, err := net.SplitHostPort(addr.String())
	if err != nil || net.ParseIP(host) != nil {
		return c.PacketConn.WriteTo(b, addr)
	}

	ctx := ictx.ContextWithoutDialBypass(c.ctx)
	var ips []net.IP
	if c.hostMapper != nil {
		ips, _ = c.hostMapper.Lookup(ctx, "ip", host)
	}
	if len(ips) == 0 && c.resolver != nil {
		ips, _ = c.resolver.Resolve(ctx, "ip", host)
	}
	if len(ips) == 0 {
		ips, _ = net.DefaultResolver.LookupIP(ctx, "ip", host)
	}
	if len(ips) == 0 {
		return 0, fmt.Errorf("udp: cannot resolve %s: %w", host, ErrUnresolved)
	}

	ip := ips[0]
	for _, candidate := range ips {
		if candidate.To4() != nil {
			ip = candidate
			break
		}
	}
	port, _ := strconv.Atoi(portStr)
	dst := &net.UDPAddr{IP: ip, Port: port}
	if bp, service := ictx.DialBypassFromContext(c.ctx); bp != nil &&
		bp.Contains(c.ctx, "udp", dst.String(), bypass.WithService(service)) {
		if c.log != nil {
			c.log.Warnf("udp: resolved address %s denied by bypass (requested %s)", dst, addr)
		}
		// A policy drop must leave the relay open for subsequent datagrams.
		return 0, nil
	}
	return c.PacketConn.WriteTo(b, dst)
}
