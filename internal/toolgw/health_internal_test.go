package toolgw

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/controls"
)

// TestWatchFreshRequiresReady proves a watch that has not closed its ready
// channel makes the gateway not ready, and that staleness beyond the threshold
// does too.
func TestWatchFreshRequiresReady(t *testing.T) {
	t.Parallel()
	open := make(chan struct{})
	if watchFresh(open, 0, time.Second) {
		t.Fatal("watch with open ready channel reported fresh")
	}
	close(open)
	if !watchFresh(open, 0, time.Second) {
		t.Fatal("loaded, connected watch reported stale")
	}
	if watchFresh(open, 2, time.Second) {
		t.Fatal("watch stale beyond the threshold reported fresh")
	}
}

// TestNotReadyBeforeFirstWatch proves Gateway.Ready, its health endpoint and
// its MCP endpoint all fail closed while a watch has not loaded its first
// snapshot.
func TestNotReadyBeforeFirstWatch(t *testing.T) {
	t.Parallel()
	g := &Gateway{
		cfg: Config{
			Registry:   &appauth.Registry{},
			Controls:   &controls.Watcher{},
			StaleAfter: time.Second,
		},
		providers: &ProviderSet{},
	}
	if g.Ready() {
		t.Fatal("gateway reported ready before its watchers loaded")
	}
	rec := httptest.NewRecorder()
	g.HealthHandler().ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("health before first watch = %d, want 503", rec.Code)
	}
	rec = httptest.NewRecorder()
	g.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/mcp", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("MCP before first watch = %d, want 503", rec.Code)
	}
}
