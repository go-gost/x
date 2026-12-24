package forwarder

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/go-gost/core/chain"
)

func TestBufferedSSERewriteClearsLength(t *testing.T) {
	r := &http.Response{ProtoMajor: 1, ProtoMinor: 1, ContentLength: 9, Body: io.NopCloser(strings.NewReader("data: x\n\n")), Header: http.Header{"Content-Type": {"text/event-stream"}, "Content-Length": {"9"}}}
	if err := rewriteRespBody(context.Background(), r, chain.HTTPBodyRewriteSettings{}); err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if r.ContentLength != -1 || r.Header.Get("Content-Length") != "" || len(r.TransferEncoding) != 1 || r.TransferEncoding[0] != "chunked" {
		t.Fatal("stale framing after SSE rewrite")
	}
}
