package v5

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/go-gost/core/bypass"
	"github.com/go-gost/core/common/bufpool"
	"github.com/go-gost/core/logger"
	ictx "github.com/go-gost/x/internal/ctx"
	metrics "github.com/go-gost/x/metrics/wrapper"
	"golang.org/x/sync/errgroup"
)

type udpDestinationRelay struct {
	handler *socks5Handler
	client  net.PacketConn
	network string
	size    int

	mu     sync.Mutex
	queues map[string]chan []byte
}

func (h *socks5Handler) relayUDPByDestination(ctx context.Context, control net.Conn, client net.PacketConn, network string, log logger.Logger) {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	context.AfterFunc(ctx, func() {
		client.Close()
		control.Close()
	})
	wg.Go(func() {
		io.Copy(io.Discard, control)
		cancel()
	})

	r := udpDestinationRelay{
		handler: h,
		client:  client,
		network: network,
		size:    h.md.udpBufferSize,
		queues:  make(map[string]chan []byte),
	}
	if r.size <= 0 {
		r.size = 4096
	}
	buf := bufpool.Get(r.size)
	defer bufpool.Put(buf)

	// Chain dials mutate the route buffer and recorder path. No single path
	// represents the association, and concurrent dials must not share either.
	dialCtx := ictx.ContextWithRecorderObject(ictx.ContextWithBuffer(ctx, nil), nil)
	for ctx.Err() == nil {
		n, dst, err := client.ReadFrom(buf)
		if err != nil {
			return
		}
		key := dst.String()
		if r.bypassed(ctx, key) {
			continue
		}

		// Reserve a slot before dialing so pending dials count towards the cap.
		r.mu.Lock()
		queue := r.queues[key]
		if queue == nil && len(r.queues) < h.md.udpMaxDestinations {
			queue = make(chan []byte, 16)
			r.queues[key] = queue
			wg.Go(func() {
				if err := r.forward(dialCtx, key, queue); err != nil && ctx.Err() == nil && !errors.Is(err, context.Canceled) {
					log.Debugf("socks5 udp: %s: %v", key, err)
				}
			})
		}
		r.mu.Unlock()

		select {
		case queue <- bytes.Clone(buf[:n]):
		default:
			log.Debugf("socks5 udp: dropping datagram for %s: destination or queue limit", key)
		}
	}
}

func (r *udpDestinationRelay) bypassed(ctx context.Context, addr string) bool {
	opts := &r.handler.options
	return opts.Bypass != nil && opts.Bypass.Contains(ctx, "udp", addr, bypass.WithService(opts.Service))
}

func (r *udpDestinationRelay) forward(ctx context.Context, dst string, queue <-chan []byte) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ttl := r.handler.md.udpIdleTimeout
	idle := time.AfterFunc(ttl, cancel)
	defer idle.Stop()

	pc, err := r.handler.dialUDP(ctx, r.network, dst)
	g, ctx := errgroup.WithContext(ctx)
	if err == nil && ctx.Err() == nil {
		out := metrics.WrapUDPConn(r.handler.options.Service, pc)
		g.Go(func() error {
			for {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case data := <-queue:
					// A connected socket rejects WriteTo; use the router's chosen peer.
					if _, err := out.Write(data); err != nil {
						return err
					}
					idle.Reset(ttl)
				}
			}
		})
		g.Go(func() error {
			buf := bufpool.Get(r.size)
			defer bufpool.Put(buf)
			for {
				n, src, err := out.ReadFrom(buf)
				if err != nil {
					return err
				}
				if src == nil || r.bypassed(ctx, src.String()) {
					continue
				}
				if _, err := r.client.WriteTo(buf[:n], src); err != nil {
					return err
				}
				idle.Reset(ttl)
			}
		})
		<-ctx.Done()
	}

	// Retire the queue before closing the socket: a retry must not be
	// enqueued behind a failed write while the read goroutine winds down.
	r.mu.Lock()
	delete(r.queues, dst)
	r.mu.Unlock()
	if err != nil {
		return err
	}
	pc.Close()
	return g.Wait()
}
