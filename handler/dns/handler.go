package dns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/go-gost/core/bypass"
	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/common/bufpool"
	"github.com/go-gost/core/handler"
	"github.com/go-gost/core/hop"
	"github.com/go-gost/core/hosts"
	"github.com/go-gost/core/logger"
	md "github.com/go-gost/core/metadata"
	"github.com/go-gost/core/observer/stats"
	"github.com/go-gost/core/recorder"
	"github.com/go-gost/core/routing"
	xctx "github.com/go-gost/x/ctx"
	xhop "github.com/go-gost/x/hop"
	ictx "github.com/go-gost/x/internal/ctx"
	resolver_util "github.com/go-gost/x/internal/util/resolver"
	rate_limiter "github.com/go-gost/x/limiter/rate"
	xstats "github.com/go-gost/x/observer/stats"
	stats_wrapper "github.com/go-gost/x/observer/stats/wrapper"
	xrecorder "github.com/go-gost/x/recorder"
	"github.com/go-gost/x/registry"
	"github.com/go-gost/x/resolver/exchanger"
	xs "github.com/go-gost/x/selector"
	"github.com/miekg/dns"
)

// defaultNameserver is the fallback DNS resolver address used when no exchangers are configured.
const defaultNameserver = "udp://127.0.0.1:53"

func init() {
	registry.HandlerRegistry().Register("dns", NewHandler)
}

type dnsHandler struct {
	hop        hop.Hop
	exchangers map[string]exchanger.Exchanger
	cache      *resolver_util.Cache
	hostMapper hosts.HostMapper
	md         metadata
	options    handler.Options
	recorder   recorder.RecorderObject

	// refreshing coalesces concurrent async refreshes per cache key:
	// while one background exchange for a key is in flight, further
	// queries for the same expired entry serve stale without spawning.
	refreshMu  sync.Mutex
	refreshing map[resolver_util.CacheKey]struct{}
}

// NewHandler creates a DNS handler that resolves DNS queries using configured
// nameserver exchangers, with optional host mapper, caching, and async refresh.
func NewHandler(opts ...handler.Option) handler.Handler {
	options := handler.Options{}
	for _, opt := range opts {
		opt(&options)
	}

	return &dnsHandler{
		options:    options,
		exchangers: make(map[string]exchanger.Exchanger),
	}
}

// Init initializes the handler from metadata, building exchangers from the
// configured nameservers or hop nodes.
func (h *dnsHandler) Init(md md.Metadata) (err error) {
	if err = h.parseMetadata(md); err != nil {
		return
	}
	log := h.options.Logger

	h.cache = resolver_util.NewCache().WithLogger(log)

	h.hostMapper = h.options.Router.Options().HostMapper

	if h.hop == nil {
		var nodes []*chain.Node
		for i, addr := range h.md.dns {
			nodes = append(nodes, chain.NewNode(fmt.Sprintf("target-%d", i), addr))
		}
		h.hop = xhop.NewHop(
			xhop.NodeOption(nodes...),
			xhop.LoggerOption(log),
		)
	}

	var nodes []*chain.Node
	if nl, ok := h.hop.(hop.NodeList); ok {
		nodes = nl.Nodes()
	}
	for _, node := range nodes {
		addr := strings.TrimSpace(node.Addr)
		if addr == "" {
			continue
		}
		ex, err := exchanger.NewExchanger(
			addr,
			exchanger.RouterOption(h.options.Router),
			exchanger.TimeoutOption(h.md.timeout),
			exchanger.LoggerOption(log),
		)
		if err != nil {
			log.Warnf("parse %s: %v", addr, err)
			continue
		}
		h.exchangers[node.Name] = ex
	}

	if len(h.exchangers) == 0 {
		// Try system nameservers first (from /etc/resolv.conf on Unix).
		for i, addr := range systemNameservers() {
			ex, err := exchanger.NewExchanger(
				addr,
				exchanger.RouterOption(h.options.Router),
				exchanger.TimeoutOption(h.md.timeout),
				exchanger.LoggerOption(log),
			)
			if err != nil {
				log.Warnf("system nameserver %s: %v", addr, err)
				continue
			}
			h.exchangers[fmt.Sprintf("system-%d", i)] = ex
		}
	}

	if len(h.exchangers) == 0 {
		ex, err := exchanger.NewExchanger(
			defaultNameserver,
			exchanger.RouterOption(h.options.Router),
			exchanger.TimeoutOption(h.md.timeout),
			exchanger.LoggerOption(log),
		)
		log.Warnf("resolver not found, use default %s", defaultNameserver)
		if err != nil {
			return err
		}
		h.exchangers["default"] = ex
	}

	for _, ro := range h.options.Recorders {
		if ro.Record == xrecorder.RecorderServiceHandler {
			h.recorder = ro
			break
		}
	}

	return
}

// packResponse serializes a DNS message using a pooled buffer.
// The buffer is returned to the pool if serialization fails.
func (h *dnsHandler) packResponse(mr *dns.Msg) ([]byte, error) {
	b := bufpool.Get(h.md.bufferSize)
	reply, err := mr.PackBuffer(b)
	if err != nil {
		bufpool.Put(b)
		return nil, err
	}
	return reply, nil
}

// Forward implements handler.Forwarder.
func (h *dnsHandler) Forward(hop hop.Hop) {
	h.hop = hop
}

// Handle processes a DNS query connection: reads the query, resolves it through
// cache/host-mapper/exchanger, and writes the response back.
func (h *dnsHandler) Handle(ctx context.Context, conn net.Conn, opts ...handler.HandleOption) (err error) {
	defer conn.Close()

	start := time.Now()

	ro := &xrecorder.HandlerRecorderObject{
		Service:    h.options.Service,
		Network:    conn.LocalAddr().Network(),
		RemoteAddr: conn.RemoteAddr().String(),
		LocalAddr:  conn.LocalAddr().String(),
		Host:       conn.LocalAddr().String(),
		Proto:      "dns",
		Time:       start,
		SID:        xctx.SidFromContext(ctx).String(),
	}

	if srcAddr := xctx.SrcAddrFromContext(ctx); srcAddr != nil {
		ro.ClientAddr = srcAddr.String()
	}

	log := h.options.Logger.WithFields(map[string]any{
		"network": ro.Network,
		"remote":  conn.RemoteAddr().String(),
		"local":   conn.LocalAddr().String(),
		"client":  ro.ClientAddr,
		"sid":     ro.SID,
	})

	log.Infof("%s <> %s", conn.RemoteAddr(), conn.LocalAddr())

	pStats := xstats.Stats{}
	conn = stats_wrapper.WrapConn(conn, &pStats)

	defer func() {
		ro.Duration = time.Since(start)
		if err != nil {
			ro.Err = err.Error()
		}
		ro.InputBytes = pStats.Get(stats.KindInputBytes)
		ro.OutputBytes = pStats.Get(stats.KindOutputBytes)
		if err := ro.Record(ctx, h.recorder.Recorder); err != nil {
			log.Warnf("recorder: %v", err)
		}

		log.WithFields(map[string]any{
			"duration":    time.Since(start),
			"inputBytes":  ro.InputBytes,
			"outputBytes": ro.OutputBytes,
		}).Infof("%s >< %s", conn.RemoteAddr(), conn.LocalAddr())

	}()

	if !h.checkRateLimit(conn.RemoteAddr()) {
		return rate_limiter.ErrRateLimit
	}

	if h.md.readTimeout > 0 {
		conn.SetReadDeadline(time.Now().Add(h.md.readTimeout))
	}

	b := bufpool.Get(h.md.bufferSize)
	defer bufpool.Put(b)

	n, err := conn.Read(b)
	if err != nil {
		log.Error(err)
		return err
	}

	reply, err := h.request(ctx, b[:n], ro, log)
	if err != nil {
		return err
	}
	defer bufpool.Put(reply)

	if h.md.readTimeout > 0 {
		conn.SetWriteDeadline(time.Now().Add(h.md.readTimeout))
	}
	if _, err = conn.Write(reply); err != nil {
		log.Error(err)
		return err
	}
	return nil
}

func (h *dnsHandler) checkRateLimit(addr net.Addr) bool {
	if h.options.RateLimiter == nil {
		return true
	}
	host, _, _ := net.SplitHostPort(addr.String())
	if limiter := h.options.RateLimiter.Limiter(host); limiter != nil {
		return limiter.Allow(1)
	}

	return true
}

func (h *dnsHandler) request(ctx context.Context, msg []byte, ro *xrecorder.HandlerRecorderObject, log logger.Logger) ([]byte, error) {
	mq := dns.Msg{}
	if err := mq.Unpack(msg); err != nil {
		log.Error(err)
		return nil, err
	}

	if len(mq.Question) == 0 {
		return nil, errors.New("msg: empty question")
	}

	ro.DNS = &xrecorder.DNSRecorderObject{
		ID:       int(mq.Id),
		Name:     mq.Question[0].Name,
		Class:    dns.Class(mq.Question[0].Qclass).String(),
		Type:     dns.Type(mq.Question[0].Qtype).String(),
		Question: mq.String(),
	}

	resolver_util.AddSubnetOpt(&mq, h.md.clientIP)

	if log.IsLevelEnabled(logger.TraceLevel) {
		log.Trace(mq.String())
	}

	var mr *dns.Msg
	defer func() {
		if mr != nil {
			if log.IsLevelEnabled(logger.TraceLevel) {
				log.Trace(mr.String())
			}

			ro.DNS.Answer = mr.String()
		}
	}()

	if h.options.Bypass != nil && mq.Question[0].Qclass == dns.ClassINET {
		if h.options.Bypass.Contains(context.Background(), "udp", strings.Trim(mq.Question[0].Name, "."), bypass.WithService(h.options.Service)) {
			log.Debug("bypass: ", mq.Question[0].Name)
			mr = (&dns.Msg{}).SetReply(&mq)
			return h.packResponse(mr)
		}
	}

	mr = h.lookupHosts(ctx, &mq, log)
	if mr != nil {
		return h.packResponse(mr)
	}

	// only cache for single question message.
	if len(mq.Question) == 1 {
		var ttl time.Duration
		mr, ttl = h.cache.Load(ctx, resolver_util.NewCacheKey(&mq.Question[0]))
		if mr != nil {
			mr.Id = mq.Id
			if int32(ttl.Seconds()) > 0 {
				ro.DNS.Cached = true

				log.Debugf("message %d (cached): %s", mq.Id, mq.Question[0].String())
				return h.packResponse(mr)
			}
		}
	}

	nodes := h.candidates(ctx, strings.Trim(mq.Question[0].Name, "."))
	if len(nodes) == 0 {
		return nil, fmt.Errorf("exchange not found for %s", mq.Question[0].Name)
	}

	if mr != nil && h.md.async {
		reply, err := h.packResponse(mr)
		if err != nil {
			return nil, err
		}
		if ex := h.exchangers[nodes[0].Name]; ex != nil {
			ro.Host = ex.String()
		}

		log.Debugf("exchange message %d (async): %s", mq.Id, mq.Question[0].String())
		key := resolver_util.NewCacheKey(&mq.Question[0])
		if h.tryStartRefresh(key) {
			go func() {
				defer h.finishRefresh(key)
				if _, err := h.exchangeAll(context.WithoutCancel(ctx), nodes, &mq, log); err != nil {
					log.Debugf("async exchange for %s: %v", mq.Question[0].Name, err)
					return // entry stays expired; the next query serves stale and retries in the background again
				}
			}()
		}
		return reply, nil
	}

	log.Debugf("exchange message %d: %s", mq.Id, mq.Question[0].String())

	var buf bytes.Buffer
	mr, won, err := h.exchangeAllNode(ictx.ContextWithBuffer(ctx, &buf), nodes, &mq, log)
	ro.Route = buf.String()
	if won != nil {
		if ex := h.exchangers[won.Name]; ex != nil {
			ro.Host = ex.String()
		}
	} else if ex := h.exchangers[nodes[0].Name]; ex != nil {
		ro.Host = ex.String()
	}
	if err != nil {
		// Every upstream failed: answer SERVFAIL so the client can retry
		// or fall back instead of seeing a dropped connection.
		log.Debugf("all upstreams failed for %s: %v", mq.Question[0].Name, err)
		mr = (&dns.Msg{}).SetReply(&mq)
		mr.Rcode = dns.RcodeServerFailure
		return h.packResponse(mr)
	}

	return h.packResponse(mr)
}

// candidates returns the ordered upstream nodes to try for addr: the node
// selected by the hop first, then the remaining eligible hop nodes in list
// order. A nil selection means the hop excluded everything (hop-level
// bypass or no eligible node), so the candidate set is empty — retrying
// must not resurrect excluded nodes. Retry candidates must pass per-node
// bypass/matcher checks and skip currently-failed nodes (via selector.IsFailed,
// honoring maxFails and failTimeout) unless the hop already fell back to a
// failed node as last resort; dedup is by exchanger name because exchangers
// are keyed by name. When the hop is not a NodeList the selected node alone
// is the candidate set.
func (h *dnsHandler) candidates(ctx context.Context, addr string) []*chain.Node {
	if h.hop == nil {
		return nil
	}
	selected := h.hop.Select(ctx, hop.AddrSelectOption(addr))
	if selected == nil {
		return nil
	}

	var all []*chain.Node
	if nl, ok := h.hop.(hop.NodeList); ok {
		all = nl.Nodes()
	}
	if len(all) == 0 {
		all = []*chain.Node{selected}
	}

	// When the hop's selected node is itself currently failed, the hop took its
	// all-failed last-resort path. Allow other failed nodes as failover
	// candidates so a recovered upstream can still be reached.
	allowFailed := xs.IsFailed(selected, 0, 0)

	var out []*chain.Node
	seen := make(map[string]bool)
	appendNode := func(n *chain.Node) {
		if n == nil || seen[n.Name] {
			return
		}
		if _, ok := h.exchangers[n.Name]; !ok {
			return
		}
		if n != selected {
			if !allowFailed && xs.IsFailed(n, 0, 0) {
				return
			}
			if !nodeEligibleForAddr(ctx, n, addr) {
				return
			}
		}
		seen[n.Name] = true
		out = append(out, n)
	}
	appendNode(selected)
	for _, n := range all {
		appendNode(n)
	}
	return out
}

// nodeEligibleForAddr reports whether a non-selected hop node passes its
// per-node bypass and matcher gates for addr.
func nodeEligibleForAddr(ctx context.Context, n *chain.Node, addr string) bool {
	opts := n.Options()
	if opts == nil {
		return true
	}
	if opts.Bypass != nil && opts.Bypass.Contains(ctx, "", addr) {
		return false
	}
	if opts.Matcher != nil {
		req := routing.Request{}
		if !opts.Matcher.Match(&req) {
			return false
		}
	}
	return true
}

// exchangeAll tries each node's exchanger in order. A failed upstream is
// marked so the hop selector skips it on later queries; a successful one
// is reset. Returns the last error when every candidate fails.
func (h *dnsHandler) exchangeAll(ctx context.Context, nodes []*chain.Node, mq *dns.Msg, log logger.Logger) (*dns.Msg, error) {
	mr, _, err := h.exchangeAllNode(ctx, nodes, mq, log)
	return mr, err
}

// exchangeAllNode is exchangeAll plus the succeeding node (nil on total
// failure), so callers can attribute the answer to the upstream that
// actually produced it.
func (h *dnsHandler) exchangeAllNode(ctx context.Context, nodes []*chain.Node, mq *dns.Msg, log logger.Logger) (*dns.Msg, *chain.Node, error) {
	var lastErr error
	for _, node := range nodes {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		ex := h.exchangers[node.Name]
		if ex == nil {
			continue
		}
		mr, err := h.exchange(ctx, ex, mq)
		if err == nil {
			if node.Marker() != nil {
				node.Marker().Reset()
			}
			return mr, node, nil
		}
		// Caller cancellation/deadline is not an upstream fault: stop
		// retrying without poisoning the remaining nodes' markers.
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if node.Marker() != nil {
			node.Marker().Mark()
		}
		log.Debugf("exchange via %s failed: %v", node.Name, err)
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no upstream exchanger available")
	}
	return nil, nil, lastErr
}

func (h *dnsHandler) exchange(ctx context.Context, ex exchanger.Exchanger, mq *dns.Msg) (*dns.Msg, error) {
	b := bufpool.Get(h.md.bufferSize)
	defer bufpool.Put(b)

	query, err := mq.PackBuffer(b)
	if err != nil {
		return nil, err
	}

	reply, err := ex.Exchange(ctx, query)
	if err != nil {
		return nil, err
	}

	mr := &dns.Msg{}
	if err = mr.Unpack(reply); err != nil {
		return nil, err
	}
	// An upstream that answers SERVFAIL/REFUSED is sick, not successful:
	// fail over to the next candidate instead of serving (and caching)
	// its empty error reply. NXDOMAIN remains a legitimate success.
	if mr.Rcode == dns.RcodeServerFailure || mr.Rcode == dns.RcodeRefused {
		return nil, fmt.Errorf("upstream returned %s", dns.RcodeToString[mr.Rcode])
	}
	if len(mq.Question) == 1 {
		key := resolver_util.NewCacheKey(&mq.Question[0])
		h.cache.Store(ctx, key, mr, h.md.ttl)
	}

	return mr, nil
}

// lookupHosts checks the host mapper for A/AAAA records matching the query.
func (h *dnsHandler) lookupHosts(ctx context.Context, r *dns.Msg, log logger.Logger) (m *dns.Msg) {
	if h.hostMapper == nil ||
		r.Question[0].Qclass != dns.ClassINET ||
		(r.Question[0].Qtype != dns.TypeA && r.Question[0].Qtype != dns.TypeAAAA) {
		return nil
	}

	var network, rrType string
	switch r.Question[0].Qtype {
	case dns.TypeA:
		network, rrType = "ip4", "IN A"
	case dns.TypeAAAA:
		network, rrType = "ip6", "IN AAAA"
	}

	host := strings.TrimSuffix(r.Question[0].Name, ".")
	ips, _ := h.hostMapper.Lookup(ctx, network, host)
	if len(ips) == 0 {
		return nil
	}
	log.Debugf("hit host mapper: %s -> %s", host, ips)

	m = new(dns.Msg)
	m.SetReply(r)
	for _, ip := range ips {
		rr, err := dns.NewRR(fmt.Sprintf("%s %s %s\n", r.Question[0].Name, rrType, ip.String()))
		if err != nil {
			log.Error(err)
			return nil
		}
		m.Answer = append(m.Answer, rr)
	}
	return
}

// tryStartRefresh reports whether the caller won the right to refresh
// key in the background; finishRefresh releases the slot.
func (h *dnsHandler) tryStartRefresh(key resolver_util.CacheKey) bool {
	h.refreshMu.Lock()
	defer h.refreshMu.Unlock()
	if h.refreshing == nil {
		h.refreshing = make(map[resolver_util.CacheKey]struct{})
	}
	if _, ok := h.refreshing[key]; ok {
		return false
	}
	h.refreshing[key] = struct{}{}
	return true
}

func (h *dnsHandler) finishRefresh(key resolver_util.CacheKey) {
	h.refreshMu.Lock()
	defer h.refreshMu.Unlock()
	delete(h.refreshing, key)
}
