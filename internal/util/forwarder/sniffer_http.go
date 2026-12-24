package forwarder

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"

	"github.com/go-gost/core/auth"
	"github.com/go-gost/core/bypass"
	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/hop"
	"github.com/go-gost/core/logger"
	"github.com/go-gost/core/observer/stats"
	xbypass "github.com/go-gost/x/bypass"
	xctx "github.com/go-gost/x/ctx"
	xio "github.com/go-gost/x/internal/io"
	xnet "github.com/go-gost/x/internal/net"
	xhttp "github.com/go-gost/x/internal/net/http"
	"github.com/go-gost/x/internal/util/httpcache"
	"github.com/go-gost/x/internal/util/sniffing"
	xstats "github.com/go-gost/x/observer/stats"
	stats_wrapper "github.com/go-gost/x/observer/stats/wrapper"
	xrecorder "github.com/go-gost/x/recorder"
)

// borrowBodyPrefix reads up to n bytes from body for inspection without
// consuming the stream: the prefix is re-prepended via MultiReader so the
// full body still flows downstream. It returns the prefix (shorter than n on
// EOF or underlying read error) and the restored ReadCloser to assign back to
// the caller's body field. The read error is intentionally ignored —
// io.LimitReader yields whatever was read, which is all a matcher or recorder
// needs; centralizing it here keeps the swallow in one audited place.
func borrowBodyPrefix(body io.ReadCloser, n int) (prefix []byte, restored io.ReadCloser) {
	prefix, _ = io.ReadAll(io.LimitReader(body, int64(n)))
	restored = io.NopCloser(io.MultiReader(bytes.NewReader(prefix), body))
	return
}

// HandleHTTP sniffs and proxies an HTTP connection. It reads the initial
// request, performs node selection via the configured hop, and forwards the
// request with HTTP keep-alive support.
func (h *Sniffer) HandleHTTP(ctx context.Context, conn net.Conn, opts ...HandleOption) error {
	var ho HandleOptions
	for _, opt := range opts {
		opt(&ho)
	}
	ho.ReadTimeout = h.effectiveReadTimeout(&ho)

	pStats := xstats.Stats{}
	conn = stats_wrapper.WrapConn(conn, &pStats)

	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return err
	}

	if ho.ClientID != nil {
		if id := strings.TrimSpace(ho.ClientID(req)); id != "" {
			ctx = xctx.ContextWithClientID(ctx, xctx.ClientID(id))
		}
	}

	log := ho.Log
	if log.IsLevelEnabled(logger.TraceLevel) {
		dump, _ := httputil.DumpRequest(req, false)
		log.Trace(string(dump))
	}

	ro := ho.RecorderObject

	// Copy ro so that all internal recording (cache-hit serveCachedResponse
	// and cache-miss httpRoundTrip) happens on a local clone, preventing
	// double-record when the caller's defer also records ro.
	ro2 := &xrecorder.HandlerRecorderObject{}
	*ro2 = *ro
	ro = ro2
	ho.RecorderObject = ro2

	if clientIP := xhttp.GetClientIP(req); clientIP != nil {
		clientAddr := &net.TCPAddr{IP: clientIP}
		ro.ClientAddr = clientAddr.String()
		ctx = xctx.ContextWithSrcAddr(ctx, clientAddr)
	}

	// http/2
	if req.Method == "PRI" && len(req.Header) == 0 && req.URL.Path == "*" && req.Proto == "HTTP/2.0" {
		return h.serveH2(ctx, xnet.NewReadWriteConn(br, conn, conn), &ho)
	}

	var (
		cc           net.Conn
		node         *chain.Node
		upstreamHost string
	)

	// Retry state belongs to one client request: attempt is the zero-based
	// upstream attempt index, rs carries the remaining budget plus the
	// replayable request. Both are reset when the keep-alive loop reads the
	// next request.
	var (
		attempt int
		rs      *retryState
	)

	// Close the current upstream connection when the handler returns. The
	// keep-alive loop may dial several upstream connections when the request
	// host changes; each previous one is closed in place and set to nil, so
	// this deferred close only owns the last live connection.
	defer func() {
		if cc != nil {
			cc.Close()
		}
	}()

	for {
		// Authorize this request against the bypass in effect now. The check
		// inside dial only runs when a new upstream connection is needed, so
		// it misses a request answered from the cache and a request that
		// arrives after the bypass was reloaded.
		if reqHost := normalizeHost(req.Host, ho.DefaultHTTPPort()); reqHost != "" {
			// MITM already selected its node during the TLS handshake.
			// Record the request authority even on a cache hit or a reused connection.
			if ho.DecryptedTLS {
				ro.Host = reqHost
			}
			if err := ho.CheckBypass(ctx, "tcp", reqHost,
				bypass.WithPathOption(req.RequestURI)); err != nil {
				if cc != nil {
					cc.Close()
					cc = nil
				}
				return err
			}
		}

		// Initialize HTTP recorder fields for this request.
		ro.HTTP = &xrecorder.HTTPRecorderObject{
			Host:   req.Host,
			Proto:  req.Proto,
			Scheme: req.URL.Scheme,
			Method: req.Method,
			URI:    req.RequestURI,
			Request: xrecorder.HTTPRequestRecorderObject{
				ContentLength: req.ContentLength,
				Header:        req.Header.Clone(),
			},
		}
		// A retry continues the loop, so re-attach the attempts already
		// discarded for this request; the fresh object above drops them.
		if rs != nil {
			ro.HTTP.Attempts = rs.attempts
		}

		// --- Cache check before any upstream dial ---
		var (
			staleResp *http.Response
			freshHit  bool
		)
		if h.Cache != nil && h.Cache.CacheableRequest(req) && (rs == nil || rs.retries == 0) {
			if cachedResp, stale, ok := h.Cache.Lookup(ctx, req); ok {
				if !stale {
					if h.serveCachedResponse(ctx, conn, req, cachedResp, ro, log) {
						return nil
					}
					freshHit = true
				} else {
					staleResp = cachedResp
				}
			}
		}

		// --- Dial upstream (miss or stale; fresh cache hit with keep-alive skips) ---
		if !freshHit {
			if cc == nil {
				var dialRes *http.Response
				// Take the attempt start before the dial: the retry state for
				// the first attempt is only built once the dial resolves, and
				// its duration must still cover the connect.
				dialStart := time.Now()
				if rs != nil {
					rs.attemptStart = dialStart
				}
				node, cc, dialRes, err = h.dial(ctx, req, &ho)
				if err != nil {
					// Prefer serving a stale cached entry over surfacing the
					// dial error, when the policy allows it. h.dial no longer
					// writes the error response so this stays the sole writer.
					var shouldClose bool
					if h.serveStale(conn, staleResp, ro, &shouldClose, &ho, log) {
						err = nil
						return nil
					}
					if staleResp != nil && staleResp.Body != nil {
						staleResp.Body.Close()
					}
					// Nothing was written to the upstream yet, so a failed
					// connect is retryable: dial already marked the node, spend
					// one unit of budget and let the loop select again. The
					// budget is only spent once the replay is known good, so a
					// failed replay cannot record a retry that never happened.
					if rs == nil {
						rs = newRetryState(req, node)
					}
					if rs != nil {
						// The state is built after the dial resolved, so the
						// failed connect is timed from dialStart.
						rs.attemptStart = dialStart
					}
					if rs != nil && rs.budget > 0 {
						if replay, rerr := replayRetryRequest(rs.replay); rerr == nil {
							rs.addAttempt(xrecorder.HTTPAttemptRecorderObject{
								Attempt:    attempt,
								Node:       nodeName(node),
								StatusCode: 0,
								Error:      err.Error(),
								DurationMS: time.Since(rs.attemptStart).Milliseconds(),
							})
							ro.HTTP.Attempts = rs.attempts
							rs.budget--
							rs.retries++
							ho.RecorderObject.Retries = rs.retries
							attempt++
							req = replay
							cc = nil
							continue
						}
					}
					if rs != nil {
						// One row covers every attempt, so its duration starts
						// with the first one.
						ro.Time = rs.start
					}
					h.recordDialFailure(ctx, req, ro, dialRes, err, log)
					if dialRes != nil {
						dialRes.Write(conn)
					}
					return err
				}
				upstreamHost = normalizeHost(ro.HTTP.Host, ho.DefaultHTTPPort())

				ho.Log = log.WithFields(map[string]any{"src": cc.LocalAddr().String(), "dst": cc.RemoteAddr().String()})
				log = ho.Log
				log.Debugf("connected to node %s(%s)", node.Name, node.Addr)

				ro.SrcAddr = cc.LocalAddr().String()
				ro.DstAddr = cc.RemoteAddr().String()

				if rs == nil {
					// The selected node opts in to retries: buffer the pristine
					// client request so a later attempt can be replayed against
					// another node.
					rs = newRetryState(req, node)
				}
				if rs != nil {
					// The state is created after the connect, so the first
					// attempt is timed from the dial start.
					rs.attemptStart = dialStart
				}
			}

			if rs == nil && node != nil {
				// A reused upstream connection skips dial and therefore the
				// node select, so the node retained from the dial that opened
				// it carries the retry policy. A retry drops cc, so the next
				// attempt re-selects.
				rs = newRetryState(req, node)
			}

			// --- Forward request and cache response ---
			shouldClose, retry, err := h.httpRoundTrip(withAttempt(ctx, attempt), xio.NewReadWriteCloser(br, conn, conn), cc, node, req, &pStats, &ho, staleResp, rs)
			if staleResp != nil && staleResp.Body != nil {
				staleResp.Body.Close()
			}
			if retry {
				// The attempt was discarded and its node is marked:
				// httpRoundTrip already skipped recording, so spend one unit of
				// budget, drop the upstream connection and replay the pristine
				// request. The next loop iteration re-selects a node.
				rs.budget--
				rs.retries++
				ho.RecorderObject.Retries = rs.retries
				if cc != nil {
					cc.Close()
					cc = nil
				}
				attempt++
				replay, rerr := replayRetryRequest(rs.replay)
				if rerr != nil {
					return rerr
				}
				req = replay
				continue
			}
			if err != nil || shouldClose {
				return err
			}
		}

		// --- Read next request (keep-alive) ---
		req, err = http.ReadRequest(br)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}

		if log.IsLevelEnabled(logger.TraceLevel) {
			dump, _ := httputil.DumpRequest(req, false)
			log.Trace(string(dump))
		}

		// The retry budget, attempt index and recorded retry count belong to
		// the request that just completed; the next one starts from zero.
		attempt, rs = 0, nil
		ho.RecorderObject.Retries = 0

		// Re-dial on host change (DNS override reuses same conn for same host).
		if reqHost := normalizeHost(req.Host, ho.DefaultHTTPPort()); reqHost != "" && reqHost != upstreamHost {
			if cc != nil {
				cc.Close()
			}
			cc = nil
			ro.Host = reqHost

			log = log.WithFields(map[string]any{"host": reqHost})
			ho.Log = log
		}
	}
}

// serveCachedResponse writes resp to conn, records the cache hit in ro, and
// returns whether the client connection should close after the response.
func (h *Sniffer) serveCachedResponse(ctx context.Context, rw io.Writer, req *http.Request, resp *http.Response, ro *xrecorder.HandlerRecorderObject, log logger.Logger) bool {
	defer resp.Body.Close()
	ro.Time = time.Now()
	ro.HTTP.StatusCode = resp.StatusCode
	ro.HTTP.Cached = true
	ro.HTTP.Response.Header = resp.Header.Clone()
	ro.HTTP.Response.ContentLength = resp.ContentLength
	log.Debugf("cache hit: %s", httpcache.Key(req.Method, req.Host, req.RequestURI))
	if err := resp.Write(rw); err != nil {
		log.Errorf("write cached response: %v", err)
		return true
	}
	close := true
	if resp.ContentLength >= 0 {
		close = resp.Close
	}
	if cl := ro.HTTP.Response.ContentLength; cl > 0 {
		ro.OutputBytes = uint64(cl)
	}
	ro.Duration = time.Since(ro.Time)
	if rerr := ro.Record(ctx, h.Recorder); rerr != nil {
		log.Errorf("record: %v", rerr)
	}
	log.WithFields(map[string]any{
		"duration":    ro.Duration,
		"inputBytes":  ro.InputBytes,
		"outputBytes": ro.OutputBytes,
	}).Infof("%s >-< %s", ro.RemoteAddr, req.Host)
	return close
}

// resolveHTTPNode selects a node for an HTTP request by applying bypass rules
// and hop selection. It returns the selected node or an error response.
func resolveHTTPNode(ctx context.Context, host string, req *http.Request, ho *HandleOptions) (node *chain.Node, res *http.Response, err error) {
	res = &http.Response{
		ProtoMajor: req.ProtoMajor,
		ProtoMinor: req.ProtoMinor,
		Header:     http.Header{},
		StatusCode: http.StatusServiceUnavailable,
	}

	if ho.Bypass != nil &&
		ho.Bypass.Contains(ctx, "tcp", host,
			bypass.WithService(ho.Service),
			bypass.WithPathOption(req.RequestURI)) {
		ho.Log.Debugf("bypass: %s %s", host, req.RequestURI)
		res.StatusCode = http.StatusForbidden
		return nil, res, xbypass.ErrBypass
	}

	node = &chain.Node{}
	if ho.Hop != nil {
		var clientIP net.IP
		if clientAddr, _ := net.ResolveTCPAddr("tcp", ho.RecorderObject.ClientAddr); clientAddr != nil {
			clientIP = clientAddr.IP
		}

		// If any node in the hop opts in to body matching, read a sized prefix
		// of the request body now and restore it so the matcher can inspect it
		// without consuming the stream that is still forwarded below.
		var bodyPrefix []byte
		var maxBodySize int
		if nl, ok := ho.Hop.(hop.NodeList); ok {
			for _, n := range nl.Nodes() {
				if n == nil {
					continue
				}
				if s := n.Options().MatcherBodySize; s > maxBodySize {
					maxBodySize = s
				}
			}
		}
		if maxBodySize > 0 && req.Body != nil {
			bodyPrefix, req.Body = borrowBodyPrefix(req.Body, maxBodySize)
			// The forwarded body keeps its original encoding; only the prefix shown
			// to body matchers is decoded so BodyRegexp sees plaintext. Best-effort:
			// a truncated compressed stream yields whatever decoded so far, which is
			// where match patterns (e.g. leading JSON fields) live anyway.
			if enc := req.Header.Get("Content-Encoding"); enc != "" && enc != "identity" && len(bodyPrefix) > 0 {
				if decoded, _ := decompressBody(bodyPrefix, enc); len(decoded) > 0 {
					bodyPrefix = decoded
				}
			}
		}

		node = ho.Hop.Select(ctx,
			hop.ClientIPSelectOption(clientIP),
			hop.ProtocolSelectOption(sniffing.ProtoHTTP),
			hop.HostSelectOption(host),
			hop.MethodSelectOption(req.Method),
			hop.PathSelectOption(req.URL.Path),
			hop.QuerySelectOption(req.URL.Query()),
			hop.HeaderSelectOption(req.Header),
			hop.BodySelectOption(bodyPrefix),
		)
	}
	if node == nil {
		ho.Log.Warnf("node for %s not found", host)
		res.StatusCode = http.StatusBadGateway
		return nil, res, errors.New("node not available")
	}
	ho.RecorderObject.Node = node.Name
	if node.Addr == "" {
		node = &chain.Node{
			Name: node.Name,
			Addr: host,
		}
	}
	return node, nil, nil
}

// dial selects a node and establishes a connection. It does NOT write the
// error response to conn; instead it returns res (nil on a plain dial failure)
// so the caller can choose between serving a stale cached response and writing
// the error response. On a connect failure the selected node is returned with
// the error, and it is already marked.
func (h *Sniffer) dial(ctx context.Context, req *http.Request, ho *HandleOptions) (node *chain.Node, cc net.Conn, res *http.Response, err error) {
	dial := ho.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}

	if node = ho.Node; node != nil {
		cc, err = dial(ctx, "tcp", node.Addr)
		return node, cc, nil, err
	}

	ro := ho.RecorderObject
	host := normalizeHost(req.Host, ho.DefaultHTTPPort())
	if host != "" {
		ro.Host = host
		ho.Log = ho.Log.WithFields(map[string]any{
			"host": host,
		})
	}

	node, res, resolveErr := resolveHTTPNode(ctx, host, req, ho)
	if resolveErr != nil {
		ro.HTTP.StatusCode = res.StatusCode
		return nil, nil, res, resolveErr
	}

	// Prepare an error response for potential connection failures.
	res = &http.Response{
		ProtoMajor: req.ProtoMajor,
		ProtoMinor: req.ProtoMinor,
		Header:     http.Header{},
		StatusCode: http.StatusServiceUnavailable,
	}

	ro.Host = node.Addr
	ho.Log = ho.Log.WithFields(map[string]any{
		"node": node.Name,
		"dst":  node.Addr,
	})
	ho.Log.Debugf("find node for host %s -> %s(%s)", host, node.Name, node.Addr)

	cc, err = dial(ctx, "tcp", node.Addr)
	if err != nil {
		if marker := node.Marker(); marker != nil {
			marker.Mark()
		}
		ho.Log.Warnf("connect to node %s(%s) failed: %v", node.Name, node.Addr, err)
		// Return the selected node alongside the error so the caller can read
		// its retry metadata while the failed attempt is still current.
		return node, nil, res, err
	}
	// A successful connect is not a healthy node: the node is only known to
	// be serving once it returns a non-failCodes response (see
	// httpRoundTrip). Resetting the marker here would run before every
	// request whenever the upstream connection is not kept alive, erasing the
	// failCodes count each time, so a maxFails > 1 threshold could never be
	// reached.

	cc = tlsWrapConn(cc, node.Options().TLS)
	return node, cc, nil, nil
}

// closeOnErrorWriter closes the upstream connection when writing the response
// to the client fails. http.Response.Write defers Body.Close, and for a
// server-side response that drain waits for the upstream body to end; with an
// endless stream the handler would never return after a client disconnect,
// leaking both the goroutine and the upstream socket.
type closeOnErrorWriter struct {
	w    io.Writer
	conn io.Closer
}

func (w closeOnErrorWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	if err != nil && w.conn != nil {
		w.conn.Close()
	}
	return n, err
}

// upstreamBodyIdleTimeout bounds how long the handler waits for the next
// upstream body chunk. Without it, a client that disconnects while the
// upstream stream is silent leaves the handler blocked in Read forever.
var upstreamBodyIdleTimeout = 60 * time.Second

type deadlineSetter interface {
	SetReadDeadline(time.Time) error
}

// idleBody refreshes the upstream read deadline on every Read so a stalled
// stream cannot pin the handler indefinitely.
type idleBody struct {
	io.ReadCloser
	conn deadlineSetter
	idle time.Duration
}

func (b *idleBody) Read(p []byte) (int, error) {
	if b.conn != nil && b.idle > 0 {
		b.conn.SetReadDeadline(time.Now().Add(b.idle))
	}
	return b.ReadCloser.Read(p)
}

// httpRoundTrip forwards a single HTTP request/response pair and records
// traffic metadata. Returns whether the connection should be closed, and
// whether this attempt was discarded in favour of a retry (in which case
// nothing was written to the client and no row was recorded).
// staleResp, when non-nil, is written to the client on upstream read failure
// when the cache policy enables serve-stale. rs carries the retry budget for
// the request and is nil when the request is not retryable.
func (h *Sniffer) httpRoundTrip(ctx context.Context, rw, cc io.ReadWriteCloser, node *chain.Node, req *http.Request, pStats stats.Stats, ho *HandleOptions, staleResp *http.Response, rs *retryState) (shouldClose, retry bool, err error) {
	shouldClose = true

	// Cache key identity is derived from the client's request (method + Host +
	// request-target). Capture it before any rewrite so Lookup (which runs
	// before rewrites in HandleHTTP) and Store agree on the same key — the Host
	// header is rewritten below for mirror routing and must not change the key.
	cacheKey := httpcache.Key(req.Method, req.Host, req.RequestURI)

	log := ho.Log
	ro := &xrecorder.HandlerRecorderObject{}
	*ro = *ho.RecorderObject

	if rs != nil {
		// One row covers every attempt of the request, so it starts with the
		// first one rather than with this attempt.
		ro.Time = rs.start
	} else {
		ro.Time = time.Now()
	}
	log.Infof("%s <-> %s", ro.RemoteAddr, req.Host)
	defer func() {
		if retry {
			// The attempt is discarded: only the attempt whose response
			// reaches the client records a row.
			return
		}
		if err != nil {
			ro.Err = err.Error()
		}
		ro.InputBytes = pStats.Get(stats.KindInputBytes)
		ro.OutputBytes = pStats.Get(stats.KindOutputBytes)
		ro.Duration = time.Since(ro.Time)
		if rerr := ro.Record(ctx, h.Recorder); rerr != nil {
			log.Errorf("record: %v", rerr)
		}

		log.WithFields(map[string]any{
			"duration":    time.Since(ro.Time),
			"inputBytes":  ro.InputBytes,
			"outputBytes": ro.OutputBytes,
		}).Infof("%s >-< %s", ro.RemoteAddr, req.Host)
	}()

	ro.HTTP = &xrecorder.HTTPRecorderObject{
		Host:   req.Host,
		Proto:  req.Proto,
		Scheme: req.URL.Scheme,
		Method: req.Method,
		URI:    req.RequestURI,
		Request: xrecorder.HTTPRequestRecorderObject{
			ContentLength: req.ContentLength,
			Header:        req.Header.Clone(),
		},
	}
	// One row covers every attempt of the request, so the row recorded below
	// carries the earlier attempts that were discarded for a retry.
	if rs != nil {
		ro.HTTP.Attempts = rs.attempts
	}

	// Capture pre-rewrite originals only when this node actually configures a
	// rewrite, so the recorder sees both client-sent and forwarded values.
	// Keep these predicates in sync with chain.HTTPNodeSettings' fields: a new
	// rewrite dimension added there must be added here too, or its originals
	// won't be captured.
	httpSettings := node.Options().HTTP
	hasReqRewrite := httpSettings != nil && (httpSettings.Host != "" || httpSettings.HostPattern != nil ||
		len(httpSettings.RequestHeader) > 0 || len(httpSettings.RewriteURL) > 0 ||
		len(httpSettings.RewriteRequestBody) > 0 || len(httpSettings.RewriteRequestHeader) > 0)
	hasRespRewrite := httpSettings != nil && (len(httpSettings.ResponseHeader) > 0 ||
		len(httpSettings.RewriteResponseBody) > 0 || len(httpSettings.RewriteResponseHeader) > 0)
	bodySize := clampBodySize(h.RecorderOptions)

	res := &http.Response{
		ProtoMajor: req.ProtoMajor,
		ProtoMinor: req.ProtoMinor,
		Header:     http.Header{},
		StatusCode: http.StatusServiceUnavailable,
	}

	// HTTP/1.0
	if req.ProtoMajor == 1 && req.ProtoMinor == 0 {
		if strings.ToLower(req.Header.Get("Connection")) == "keep-alive" {
			req.Header.Del("Connection")
		} else {
			req.Header.Set("Connection", "close")
		}
	}

	var responseHeader map[string]string
	var respBodyRewrites []chain.HTTPBodyRewriteSettings
	var reqBodyRewrites []chain.HTTPBodyRewriteSettings
	var reqHeaderRewrites []chain.HTTPHeaderRewriteSettings
	var respHeaderRewrites []chain.HTTPHeaderRewriteSettings
	if httpSettings != nil {
		if auther := httpSettings.Auther; auther != nil {
			username, password, _ := req.BasicAuth()
			id, ok := auther.Authenticate(ctx, username, password, auth.WithService(ho.Service))
			if !ok {
				res.StatusCode = http.StatusUnauthorized
				ro.HTTP.StatusCode = res.StatusCode
				res.Header.Set("WWW-Authenticate", "Basic")
				log.Warnf("node %s(%s) 401 unauthorized", node.Name, node.Addr)
				res.Write(rw)
				err = errors.New("unauthorized")
				return
			}
			ctx = xctx.ContextWithClientID(ctx, xctx.ClientID(id))
		}

		if hasReqRewrite {
			ro.HTTP.OriginalHost = ro.HTTP.Host
			ro.HTTP.OriginalURI = ro.HTTP.URI
			ro.HTTP.OriginalRequest = &xrecorder.HTTPRequestRecorderObject{
				ContentLength: ro.HTTP.Request.ContentLength,
				Header:        ro.HTTP.Request.Header.Clone(),
			}
		}

		if httpSettings.HostPattern != nil {
			if m := httpSettings.HostPattern.FindStringSubmatchIndex(req.URL.Path); m != nil {
				req.Host = string(httpSettings.HostPattern.ExpandString(nil, httpSettings.Host, req.URL.Path, m))
			}
		} else if httpSettings.Host != "" {
			req.Host = httpSettings.Host
		}
		for k, v := range httpSettings.RequestHeader {
			if v == "" {
				req.Header.Del(k)
			} else {
				req.Header.Set(k, v)
			}
			ro.HTTP.Request.Header = req.Header.Clone()
		}

		for _, re := range httpSettings.RewriteURL {
			if re.Pattern.MatchString(req.URL.Path) {
				if s := re.Pattern.ReplaceAllString(req.URL.Path, re.Replacement); s != "" {
					// Split replacement at '?' so the query portion
					// goes into RawQuery rather than being percent-encoded
					// as part of Path (%3F for '?').
					if path, query, hasQuery := strings.Cut(s, "?"); hasQuery {
						req.URL.Path = path
						req.URL.RawQuery = query
					} else {
						req.URL.Path = s
					}
					ro.HTTP.URI = req.URL.RequestURI()
					break
				}
			}
		}

		reqHeaderRewrites = httpSettings.RewriteRequestHeader
		if len(reqHeaderRewrites) > 0 {
			if err = rewriteReqHeader(ctx, req, reqHeaderRewrites...); err != nil {
				log.Errorf("rewrite request header: %v", err)
				return
			}
			ro.HTTP.Request.Header = req.Header.Clone()
		}

		responseHeader = httpSettings.ResponseHeader
		respBodyRewrites = httpSettings.RewriteResponseBody
		reqBodyRewrites = httpSettings.RewriteRequestBody
		respHeaderRewrites = httpSettings.RewriteResponseHeader
	}

	// Snapshot the original request body before rewriting, restoring it via
	// MultiReader so the body is read from the wire only once. Only when body
	// recording is enabled and request bodies are actually rewritten.
	if hasReqRewrite && bodySize > 0 && len(reqBodyRewrites) > 0 && req.Body != nil {
		origReqBody, restored := borrowBodyPrefix(req.Body, bodySize)
		req.Body = restored
		ro.HTTP.OriginalRequest.Body = origReqBody
	}

	// Rewrite request body before wrapping for recording,
	// so the recorder sees the rewritten content.
	if err = rewriteReqBody(ctx, req, reqBodyRewrites...); err != nil {
		log.Errorf("rewrite request body: %v", err)
		return
	}

	if bodySize > 0 && req.Body != nil {
		reqBody := xhttp.NewBody(req.Body, bodySize)
		req.Body = reqBody
		err = req.Write(cc)
		ro.HTTP.Request.Body = reqBody.Content()
		ro.HTTP.Request.ContentLength = reqBody.Length()
	} else {
		err = req.Write(cc)
	}

	if err != nil {
		if h.serveStale(rw, staleResp, ro, &shouldClose, ho, log) {
			err = nil
			return
		}
		res.Write(rw)
		return
	}

	br := bufio.NewReader(cc)
	var resp *http.Response
	for {
		xio.SetReadDeadline(cc, time.Now().Add(ho.ReadTimeout))
		resp, err = http.ReadResponse(br, req)
		if err != nil {
			log.Errorf("read response: %v", err)
			if h.serveStale(rw, staleResp, ro, &shouldClose, ho, log) {
				err = nil
				return
			}
			res.Write(rw)
			return
		}
		if resp.StatusCode == http.StatusContinue {
			resp.Write(rw)
			resp.Body.Close()
			continue
		}

		break
	}
	defer resp.Body.Close()

	// A response whose status opts into retries is discarded here, before any
	// failCodes handling, rewrite, caching or client write: the node is marked
	// so the selector skips it and HandleHTTP replays the request against the
	// next one. A 101 has already switched protocols, so it is never retried.
	if rs != nil && rs.budget > 0 &&
		resp.StatusCode != http.StatusSwitchingProtocols &&
		rs.codes.Match(resp.StatusCode) {
		if marker := node.Marker(); marker != nil {
			marker.Mark()
		}
		log.Warnf("retryable status %d for node %s", resp.StatusCode, node.Name)
		// Keep a bounded preview of the discarded response so the recorded
		// row can explain the retry. The read error is expected when the
		// upstream cuts the body short; whatever arrived is still kept.
		// Bound the read separately from the header deadline: the connection
		// is dropped on this path, so the deadline is not restored.
		xio.SetReadDeadline(cc, time.Now().Add(attemptPreviewTimeout))
		preview, _ := io.ReadAll(io.LimitReader(resp.Body, attemptBodyLimit))
		rs.addAttempt(xrecorder.HTTPAttemptRecorderObject{
			Attempt:        attemptFromContext(ctx),
			Node:           node.Name,
			StatusCode:     resp.StatusCode,
			DurationMS:     time.Since(rs.attemptStart).Milliseconds(),
			BytesIn:        req.ContentLength,
			BytesOut:       resp.ContentLength,
			ResponseHeader: resp.Header.Clone(),
			ResponseBody:   preview,
		})
		return false, true, nil
	}

	xio.SetReadDeadline(cc, time.Time{})
	if ds, ok := cc.(deadlineSetter); ok && upstreamBodyIdleTimeout > 0 {
		resp.Body = &idleBody{ReadCloser: resp.Body, conn: ds, idle: upstreamBodyIdleTimeout}
	}

	if hasRespRewrite {
		ro.HTTP.OriginalResponse = &xrecorder.HTTPResponseRecorderObject{
			ContentLength: resp.ContentLength,
			Header:        resp.Header.Clone(),
		}
	}

	// Reminder: apply responseHeader AFTER body rewrite, not before —
	// if responseHeader overrides Content-Type, the rewrite must first
	// read the original upstream Content-Type to decide
	// streaming vs non-streaming.

	ro.HTTP.StatusCode = resp.StatusCode

	// failCodes: a matching upstream status marks the node failed so the
	// selector's FailFilter skips it. The response still relays to the client;
	// closing the connection makes the next client request re-select a node.
	//
	// A retry code is a failure even once the retry budget is exhausted and
	// even when it is absent from failCodes: the retry branch above only marks
	// while budget remains, so without this the final attempt of such a status
	// would clear the marker and leave a node selectable that just refused to
	// serve the request.
	hts := node.Options().HTTP
	failCodeHit := hts != nil && hts.FailCodes.Match(resp.StatusCode)
	retryable := rs != nil && resp.StatusCode != http.StatusSwitchingProtocols &&
		rs.codes.Match(resp.StatusCode)
	if failCodeHit || retryable {
		if failCodeHit {
			log.Warnf("failCodes matched status %d for node %s", resp.StatusCode, node.Name)
		} else {
			log.Warnf("retry code matched status %d for node %s with no retry budget left", resp.StatusCode, node.Name)
		}
		if marker := node.Marker(); marker != nil {
			marker.Mark()
		}
		shouldClose = true
	} else if marker := node.Marker(); marker != nil {
		// Any other response proves the node is reachable and serving, so it
		// clears the failure count. This is the success signal that keeps
		// maxFails meaningful: a successful dial no longer resets the marker.
		marker.Reset()
	}

	if log.IsLevelEnabled(logger.TraceLevel) {
		dump, _ := httputil.DumpResponse(resp, false)
		log.Trace(string(dump))
	}

	if resp.StatusCode == http.StatusSwitchingProtocols {
		h.handleUpgradeResponse(ctx, rw, cc, req, resp, ro, log)
		return
	}

	// HTTP/1.0
	if req.ProtoMajor == 1 && req.ProtoMinor == 0 {
		if !resp.Close {
			resp.Header.Set("Connection", "keep-alive")
		}
		resp.ProtoMajor = req.ProtoMajor
		resp.ProtoMinor = req.ProtoMinor
	}

	if !ho.HTTPKeepalive {
		resp.Header.Set("Connection", "close")
	}

	// Snapshot the original response body before rewriting, restoring it via
	// MultiReader so the body is read from upstream only once.
	if hasRespRewrite && bodySize > 0 && len(respBodyRewrites) > 0 {
		origRespBody, restored := borrowBodyPrefix(resp.Body, bodySize)
		resp.Body = restored
		ro.HTTP.OriginalResponse.Body = origRespBody
	}

	if err = rewriteRespBody(ctx, resp, respBodyRewrites...); err != nil {
		log.Errorf("rewrite body: %v", err)
		return
	}

	// Apply response header overrides after body rewrite so Content-Type
	// doesn't affect rewriteRespBody's streaming/non-streaming decision.
	if len(responseHeader) > 0 {
		if resp.Header == nil {
			resp.Header = http.Header{}
		}
		for k, v := range responseHeader {
			resp.Header.Set(k, v)
		}
	}

	// Header regex/plugin rewrite runs after static overrides and before the
	// recorder clone, so the recorder sees the final (post-rewrite) headers.
	if len(respHeaderRewrites) > 0 {
		if err = rewriteRespHeader(ctx, resp, respHeaderRewrites...); err != nil {
			log.Errorf("rewrite response header: %v", err)
			return
		}
	}

	ro.HTTP.Response.Header = resp.Header.Clone()
	ro.HTTP.Response.ContentLength = resp.ContentLength

	// Response cache: tee the final (post-rewrite) response so a copy is
	// captured while it streams to the client, then store it on success.
	var writeTarget io.Writer = closeOnErrorWriter{w: rw, conn: cc}
	var tee *httpcache.TeeWriter
	if h.Cache != nil && h.Cache.Cacheable(req, resp) {
		tee = h.Cache.TeeWriter(writeTarget)
		writeTarget = tee
	}

	if bodySize > 0 {
		respBody := xhttp.NewBody(resp.Body, bodySize)
		resp.Body = respBody
		err = resp.Write(writeTarget)
		ro.HTTP.Response.Body = respBody.Content()
		ro.HTTP.Response.ContentLength = respBody.Length()
	} else {
		err = resp.Write(writeTarget)
	}

	if err != nil {
		log.Errorf("write response: %v", err)
		return
	}

	if tee != nil {
		if data := tee.Captured(); data != nil {
			if serr := h.Cache.StoreKey(ctx, cacheKey, data, resp.StatusCode); serr != nil {
				log.Warnf("cache store: %v", serr)
			} else {
				log.Debugf("cache store: %s", cacheKey)
			}
		}
	}

	if resp.ContentLength >= 0 {
		shouldClose = resp.Close
	}

	return
}

// recordDialFailure records a request that failed before an upstream
// connection was established. The HTTP path normally records inside
// httpRoundTrip, which a dial failure never reaches; without this row the
// failure is invisible to the outer handler's recorder, which sees a zero
// Time and skips the object.
func (h *Sniffer) recordDialFailure(ctx context.Context, req *http.Request, ro *xrecorder.HandlerRecorderObject, res *http.Response, err error, log logger.Logger) {
	if h.Recorder == nil || ro == nil {
		return
	}
	start := ro.Time
	if start.IsZero() {
		start = time.Now()
	}
	ro.Time = start
	ro.Duration = time.Since(start)
	ro.Err = err.Error()
	// Rebuild the request object: a keep-alive connection can carry several
	// requests, and a stale HTTP object would name the previous one. The
	// attempts already discarded for this request belong to the row and must
	// survive the rebuild.
	var attempts []xrecorder.HTTPAttemptRecorderObject
	if ro.HTTP != nil {
		attempts = ro.HTTP.Attempts
	}
	ro.HTTP = &xrecorder.HTTPRecorderObject{
		Host:   req.Host,
		Proto:  req.Proto,
		Scheme: req.URL.Scheme,
		Method: req.Method,
		URI:    req.RequestURI,
		Request: xrecorder.HTTPRequestRecorderObject{
			ContentLength: req.ContentLength,
			Header:        req.Header.Clone(),
		},
		Attempts: attempts,
	}
	ro.HTTP.StatusCode = http.StatusServiceUnavailable
	if res != nil && res.StatusCode != 0 {
		ro.HTTP.StatusCode = res.StatusCode
	}
	if rerr := ro.Record(ctx, h.Recorder); rerr != nil && log != nil {
		log.Errorf("record: %v", rerr)
	}
	// The caller records this object too unless Time is zero; clear it so the
	// dial failure is recorded exactly once.
	ro.Time = time.Time{}
}

// serveStale writes a stale (expired) cached response to the client when the
// upstream fetch failed and the cache policy allows serving stale. It reports
// whether a stale response was served. shouldClose is set from the stale
// response so the keep-alive loop behaves consistently.
func (h *Sniffer) serveStale(rw io.Writer, staleResp *http.Response, ro *xrecorder.HandlerRecorderObject, shouldClose *bool, ho *HandleOptions, log logger.Logger) bool {
	if h.Cache == nil || staleResp == nil || !h.Cache.ServeStale() {
		return false
	}
	if !ho.HTTPKeepalive {
		staleResp.Header.Set("Connection", "close")
	}
	ro.HTTP.StatusCode = staleResp.StatusCode
	log.Debugf("cache serve-stale: %d", staleResp.StatusCode)
	if werr := staleResp.Write(rw); werr != nil {
		log.Errorf("write stale response: %v", werr)
		return false
	}
	if staleResp.ContentLength >= 0 {
		*shouldClose = staleResp.Close
	}
	return true
}
