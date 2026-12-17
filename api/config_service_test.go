package api

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/go-gost/x/registry"
)

type serviceCloseStub struct {
	closed bool
}

func (*serviceCloseStub) Serve() error   { return nil }
func (*serviceCloseStub) Addr() net.Addr { return nil }
func (s *serviceCloseStub) Close() error {
	s.closed = true
	return nil
}

func TestUpdateService_MissingAutherKeepsExistingService(t *testing.T) {
	const name = "auther-validation-test"
	r := registry.ServiceRegistry()
	old := &serviceCloseStub{}
	if err := r.Register(name, old); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Unregister(name) })

	router := gin.New()
	router.PUT("/services/:service", updateService)
	req := httptest.NewRequest(http.MethodPut, "/services/"+name, strings.NewReader(`{"handler":{"auther":"missing-auther"}}`))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "missing-auther") {
		t.Fatalf("response = %d %s, want 400 identifying the missing auther", w.Code, w.Body)
	}
	if old.closed || r.Get(name) != old {
		t.Fatal("invalid update changed the running service")
	}
}
