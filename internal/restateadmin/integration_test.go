package restateadmin_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"testing"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/restateadmin"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// pauseProbe is a small object whose Broken handler always fails, so its
// short pause policy runs out (the restatex registration test's pattern).
type pauseProbe struct{}

func (pauseProbe) ServiceName() string { return "PausedExporterProbe" }

func (pauseProbe) Fine(restate.ObjectContext) (string, error) { return "fine", nil }
func (pauseProbe) Broken(restate.ObjectContext) error         { return errors.New("probe: always fails") }

func pauseProbeDefinition() restate.ServiceDefinition {
	return restatex.Configure(restate.Reflect(pauseProbe{}), map[string]restatex.Handler{
		"Fine":   {Public: true, Retry: restatex.KillReadAfterRetries()},
		"Broken": {Public: true, Retry: restatex.PauseAfter(10*time.Millisecond, 10*time.Millisecond, 2)},
	})
}

// TestExporterReportsPausedThroughProxy (R3 Task 16e): against a real Restate
// 1.8.1, a handler runs out of its pause policy, and the exporter, which
// knows only the proxy's URL, reports paused = 1 for it through the proxy;
// the proxy still refuses raw SQL against the real admin API.
func TestExporterReportsPausedThroughProxy(t *testing.T) {
	ing := testenv.RestateEndpoint(t, pauseProbeDefinition())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	proxySrv := httptest.NewUnstartedServer(nil)
	// The proxy reuses a good answer for CacheTTL; its clock lets the test
	// move past that instead of waiting.
	clk := &clock{now: time.Now()}
	proxy, err := restateadmin.NewProxy(restateadmin.ProxyConfig{
		AdminURL:     testenv.RestateAdminURL(t, ing),
		ClientToken:  clientToken,
		AllowedHosts: []string{proxySrv.Listener.Addr().String()},
		Logger:       quiet,
		Now:          clk.Now,
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	proxySrv.Config.Handler = proxy
	proxySrv.Start()
	t.Cleanup(proxySrv.Close)

	known, err := restatex.NewHandlerSet("PausedExporterProbe/Fine", "PausedExporterProbe/Broken")
	if err != nil {
		t.Fatalf("known: %v", err)
	}
	exp, err := restateadmin.NewExporter(restateadmin.ExporterConfig{
		ProxyURL: proxySrv.URL,
		Token:    clientToken,
		Known:    known,
		Logger:   quiet,
	})
	if err != nil {
		t.Fatalf("NewExporter: %v", err)
	}

	// Before anything pauses, a scrape through the proxy succeeds with 0. A
	// freshly started Restate answers the query 500 ("node lookup for
	// partition N failed") until its partitions are up; the exporter shows
	// that as up = 0, so wait for the first good scrape.
	ready := time.Now().Add(time.Minute)
	for {
		err := exp.Scrape(ctx)
		if err == nil {
			break
		}
		if exp.Snapshot().Up {
			t.Fatalf("up after a failed scrape")
		}
		if time.Now().After(ready) {
			t.Fatalf("no good scrape through the proxy within a minute: %v", err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	broken := telemetry.RestateHandler{Service: "PausedExporterProbe", Handler: "Broken"}
	if snap := exp.Snapshot(); !snap.Up || snap.Paused[broken] != 0 {
		t.Fatalf("before the pause: %+v, want up and Broken at 0", snap)
	}

	if err := ing.Send(ctx, "PausedExporterProbe", "k", "Broken", nil, nil); err != nil {
		t.Fatalf("send Broken: %v", err)
	}
	// Wait, reading Restate directly, until the invocation is paused (not
	// merely running or backing off), then scrape through the proxy.
	statusQuery := "SELECT status FROM sys_invocation WHERE target_service_name = 'PausedExporterProbe' AND target_handler_name = 'Broken'"
	deadline := time.Now().Add(time.Minute)
	for {
		rows := testenv.RestateQuery(t, ing, statusQuery)
		if len(rows) == 1 && rows[0]["status"] == "paused" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Broken never paused; rows %v", rows)
		}
		time.Sleep(500 * time.Millisecond)
	}
	// Within CacheTTL the proxy still serves the answer from before the
	// pause; past it, the next scrape reaches Restate again.
	if err := exp.Scrape(ctx); err != nil {
		t.Fatalf("scrape through the proxy: %v", err)
	}
	if n := exp.Snapshot().Paused[broken]; n != 0 {
		t.Fatalf("within the cache window Broken = %d, want the cached 0", n)
	}
	clk.Advance(restateadmin.CacheTTL + time.Second)
	if err := exp.Scrape(ctx); err != nil {
		t.Fatalf("scrape through the proxy: %v", err)
	}
	snap := exp.Snapshot()
	if !snap.Up || snap.Paused[broken] != 1 {
		t.Fatalf("after the pause: up=%v paused=%+v, want up and Broken at 1", snap.Up, snap.Paused)
	}
	if n := snap.Paused[telemetry.RestateHandler{Service: "PausedExporterProbe", Handler: "Fine"}]; n != 0 {
		t.Errorf("Fine reported paused = %d", n)
	}

	// The proxy in front of the real admin API still refuses raw SQL.
	status, _ := call{body: `{"query":"SELECT * FROM state"}`}.do(t, proxySrv.URL)
	if status != 403 {
		t.Errorf("raw SQL through the proxy = %d, want 403", status)
	}
}
