package restatequeryproxy

import (
	"net/http"
	"testing"
)

// TestServerTimeouts (review I1): the proxy's HTTP server bounds every phase
// of a connection and the header size.
func TestServerTimeouts(t *testing.T) {
	t.Parallel()
	srv := newServer(http.NotFoundHandler())
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 {
		t.Errorf("timeouts header=%v read=%v write=%v idle=%v, want all set", srv.ReadHeaderTimeout, srv.ReadTimeout, srv.WriteTimeout, srv.IdleTimeout)
	}
	if srv.MaxHeaderBytes <= 0 || srv.MaxHeaderBytes > 16<<10 {
		t.Errorf("MaxHeaderBytes = %d, want a small explicit bound", srv.MaxHeaderBytes)
	}
}
