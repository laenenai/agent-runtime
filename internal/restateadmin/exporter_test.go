package restateadmin_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/restateadmin"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// fakeProxy answers the exporter as the restate-query-proxy would, and
// records what it was asked.
type fakeProxy struct {
	mu     sync.Mutex
	status int
	body   string
	asked  []string
}

func (f *fakeProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.asked = append(f.asked, r.Method+" "+r.URL.RequestURI()+" "+string(b))
	status, body := f.status, f.body
	f.mu.Unlock()
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func (f *fakeProxy) set(status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status, f.body = status, body
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newExporter(t *testing.T, proxyURL string, clk *clock) *restateadmin.Exporter {
	t.Helper()
	e, err := restateadmin.NewExporter(restateadmin.ExporterConfig{
		ProxyURL: proxyURL,
		Known:    restatex.RegisteredHandlers(),
		Now:      clk.Now,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("NewExporter: %v", err)
	}
	return e
}

const pausedRows = `{"rows":[
 {"target_service_name":"Thread","target_handler_name":"Send","paused":2},
 {"target_service_name":"RunSignals","target_handler_name":"Ack","paused":"1"},
 {"target_service_name":"Thread","target_handler_name":"Renamed","paused":3},
 {"target_service_name":"SomeoneElse","target_handler_name":"X","paused":4},
 {"target_service_name":"Another","target_handler_name":"Y","paused":5}
]}`

// TestExporterSetsPausedPerHandler (R3 Task 16e): one scrape asks the proxy
// for the allowed query id (never SQL) and sets the gauge per handler; every
// registered handler is reported (0 when nothing is paused); an unknown
// handler of a known service maps to handler "other", an unknown service to
// other/other.
func TestExporterSetsPausedPerHandler(t *testing.T) {
	t.Parallel()
	fp := &fakeProxy{body: pausedRows}
	srv := httptest.NewServer(fp)
	t.Cleanup(srv.Close)
	clk := &clock{now: time.Unix(1_800_000_000, 0)}
	e := newExporter(t, srv.URL, clk)

	if err := e.Scrape(context.Background()); err != nil {
		t.Fatalf("Scrape: %v", err)
	}
	fp.mu.Lock()
	asked := append([]string(nil), fp.asked...)
	fp.mu.Unlock()
	if len(asked) != 1 || asked[0] != `POST /query {"query_id":"paused_invocations"}` {
		t.Fatalf("the exporter asked %q, want exactly POST /query {\"query_id\":\"paused_invocations\"}", asked)
	}
	snap := e.Snapshot()
	if !snap.Up || snap.ScrapeAge != 0 {
		t.Errorf("up=%v age=%v after a good scrape, want true and 0", snap.Up, snap.ScrapeAge)
	}
	want := map[telemetry.RestateHandler]int64{
		{Service: "Thread", Handler: "Send"}:       2,
		{Service: "RunSignals", Handler: "Ack"}:    1,
		{Service: "Thread", Handler: "other"}:      3,
		{Service: "other", Handler: "other"}:       9,
		{Service: "Run", Handler: "Run"}:           0,
		{Service: "SandboxSession", Handler: "Do"}: 0,
	}
	for k, n := range want {
		got, ok := snap.Paused[k]
		if !ok || got != n {
			t.Errorf("paused[%v] = %d (present %v), want %d", k, got, ok, n)
		}
	}
	for k := range snap.Paused {
		if k.Service == "other" && k.Handler == "other" {
			continue
		}
		if k.Handler == "other" {
			if !restatex.RegisteredHandlers().Service(k.Service) {
				t.Errorf("label %v: unknown service kept", k)
			}
			continue
		}
		if !restatex.RegisteredHandlers().Handler(k.Service, k.Handler) {
			t.Errorf("label %v is outside the registered handler set", k)
		}
	}
	if n := len(snap.Paused); n > len(restatex.RegisteredHandlers().Pairs())+11 {
		t.Errorf("%d paused series; labels are not bounded", n)
	}

	// The next scrape replaces the values: a handler no longer paused is 0.
	fp.set(http.StatusOK, `{"rows":[]}`)
	if err := e.Scrape(context.Background()); err != nil {
		t.Fatalf("second Scrape: %v", err)
	}
	if got := e.Snapshot().Paused[telemetry.RestateHandler{Service: "Thread", Handler: "Send"}]; got != 0 {
		t.Errorf("Thread/Send after an empty scrape = %d, want 0", got)
	}
}

// TestExporterScrapeFailure (R3 Task 16e): a failed scrape sets up to 0 and
// keeps the last values, stale but visible through the scrape age; the next
// good scrape sets up back to 1 and the age to 0.
func TestExporterScrapeFailure(t *testing.T) {
	t.Parallel()
	fp := &fakeProxy{body: pausedRows}
	srv := httptest.NewServer(fp)
	t.Cleanup(srv.Close)
	clk := &clock{now: time.Unix(1_800_000_000, 0)}
	e := newExporter(t, srv.URL, clk)
	if err := e.Scrape(context.Background()); err != nil {
		t.Fatalf("Scrape: %v", err)
	}
	sendKey := telemetry.RestateHandler{Service: "Thread", Handler: "Send"}

	for _, fail := range []struct {
		status int
		body   string
	}{
		{http.StatusForbidden, "forbidden"},
		{http.StatusBadGateway, "upstream error"},
		{http.StatusOK, "not json"},
		{http.StatusOK, `{"rows":[{"target_service_name":"Thread","target_handler_name":"Send","paused":-1}]}`},
		{http.StatusOK, `{"rows":[{"target_service_name":"Thread","target_handler_name":"Send","paused":"lots"}]}`},
	} {
		clk.Advance(time.Minute)
		fp.set(fail.status, fail.body)
		if err := e.Scrape(context.Background()); err == nil {
			t.Errorf("Scrape against %d %q succeeded", fail.status, fail.body)
		}
		snap := e.Snapshot()
		if snap.Up {
			t.Errorf("up after a failed scrape (%d %q), want false", fail.status, fail.body)
		}
		if snap.Paused[sendKey] != 2 {
			t.Errorf("Thread/Send after a failed scrape = %d, want the stale 2", snap.Paused[sendKey])
		}
	}
	if age := e.Snapshot().ScrapeAge; age != 300 {
		t.Errorf("scrape age after five failed minutes = %v, want 300", age)
	}

	// An unreachable proxy fails the same way.
	srv.Close()
	clk.Advance(time.Minute)
	if err := e.Scrape(context.Background()); err == nil {
		t.Error("Scrape against a closed proxy succeeded")
	}
	if snap := e.Snapshot(); snap.Up || snap.ScrapeAge != 360 || snap.Paused[sendKey] != 2 {
		t.Errorf("after an unreachable proxy: up=%v age=%v send=%d; want false, 360, 2", snap.Up, snap.ScrapeAge, snap.Paused[sendKey])
	}
}

// TestExporterAgeBeforeFirstScrape: before any successful scrape the exporter
// is down and its age counts from its start.
func TestExporterAgeBeforeFirstScrape(t *testing.T) {
	t.Parallel()
	clk := &clock{now: time.Unix(1_800_000_000, 0)}
	e := newExporter(t, "http://127.0.0.1:1", clk)
	clk.Advance(90 * time.Second)
	snap := e.Snapshot()
	if snap.Up || snap.ScrapeAge != 90 || len(snap.Paused) != 0 {
		t.Errorf("before the first scrape: %+v, want down, age 90, no values", snap)
	}
}

// TestNewExporterValidates: the proxy URL must be an absolute http(s) URL and
// the interval positive.
func TestNewExporterValidates(t *testing.T) {
	t.Parallel()
	for _, cfg := range []restateadmin.ExporterConfig{
		{ProxyURL: ""},
		{ProxyURL: "127.0.0.1:19071"},
		{ProxyURL: "file:///etc/passwd"},
		{ProxyURL: "http://127.0.0.1:19071", Interval: -time.Second},
	} {
		if _, err := restateadmin.NewExporter(cfg); !errors.Is(err, restateadmin.ErrInvalidConfig) {
			t.Errorf("NewExporter(%+v) = %v, want ErrInvalidConfig", cfg, err)
		}
	}
}
