package fx_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1"
	"github.com/laenenai/agent-runtime/internal/toolsd/fx"
)

// fakeClock is a Clock a test can move.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

// fxUpstream is a Frankfurter fake with fixed rates. It counts rate fetches so
// the cache test can prove the second call never reaches it.
type fxUpstream struct {
	mu        sync.Mutex
	latestHit int
}

func (u *fxUpstream) hits() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.latestHit
}

func (u *fxUpstream) handler(t *testing.T) http.Handler {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/currencies", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "agent-runtime-toolsd" {
			t.Errorf("user agent = %q", r.Header.Get("User-Agent"))
		}
		writeJSON(t, w, map[string]string{
			"EUR": "Euro",
			"USD": "United States Dollar",
			"AED": "United Arab Emirates Dirham",
			"GBP": "British Pound",
		})
	})
	rates := func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.latestHit++
		u.mu.Unlock()
		base := r.URL.Query().Get("base")
		all := map[string]float64{"USD": 1.1, "AED": 4, "GBP": 0.8}
		out := map[string]float64{}
		for _, symbol := range r.URL.Query()["symbols"] {
			if v, ok := all[symbol]; ok {
				out[symbol] = v
			}
		}
		if len(out) == 0 {
			out = all
		}
		writeJSON(t, w, map[string]any{
			"amount": 1,
			"base":   base,
			"date":   "2026-01-02",
			"rates":  out,
		})
	}
	mux.HandleFunc("/v1/latest", rates)
	mux.HandleFunc("/v1/2026-01-02", rates)
	return mux
}

func writeJSON(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Errorf("encode: %v", err)
	}
}

func newService(t *testing.T, upstream *fxUpstream, clock fx.Clock) *fx.Service {
	t.Helper()
	srv := httptest.NewServer(upstream.handler(t))
	t.Cleanup(srv.Close)
	s, err := fx.New(fx.Config{BaseURL: srv.URL, HTTP: srv.Client(), Clock: clock})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func TestFXConvert(t *testing.T) {
	t.Parallel()
	clock := &fakeClock{now: time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)}
	s := newService(t, &fxUpstream{}, clock)
	ctx := context.Background()

	usd, err := s.Convert(ctx, connect.NewRequest(&v1.ConvertRequest{
		Amount: 100,
		From:   "EUR",
		To:     "USD",
	}))
	if err != nil {
		t.Fatalf("Convert EUR->USD: %v", err)
	}
	if got, want := usd.Msg.Amount, 110.0; got != want {
		t.Errorf("EUR->USD amount = %v, want %v", got, want)
	}
	if got, want := usd.Msg.Date, "2026-01-02"; got != want {
		t.Errorf("date = %q, want %q", got, want)
	}

	aed, err := s.Convert(ctx, connect.NewRequest(&v1.ConvertRequest{
		Amount: 100,
		From:   "EUR",
		To:     "AED",
	}))
	if err != nil {
		t.Fatalf("Convert EUR->AED: %v", err)
	}
	if got, want := aed.Msg.Amount, 400.0; got != want {
		t.Errorf("EUR->AED amount = %v, want %v", got, want)
	}
}

func TestFXRejectsUnknownCurrency(t *testing.T) {
	t.Parallel()
	upstream := &fxUpstream{}
	clock := &fakeClock{now: time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)}
	s := newService(t, upstream, clock)

	_, err := s.Convert(context.Background(), connect.NewRequest(&v1.ConvertRequest{
		Amount: 10,
		From:   "EUR",
		To:     "XYZ",
	}))
	if got, want := connect.CodeOf(err), connect.CodeInvalidArgument; got != want {
		t.Fatalf("code = %v, want %v (err %v)", got, want, err)
	}
	if upstream.hits() != 0 {
		t.Errorf("rate fetches = %d, want 0 for a rejected currency", upstream.hits())
	}
}

func TestFXCachesUntilNextPublication(t *testing.T) {
	t.Parallel()
	clock := &fakeClock{now: time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)} // 11:00 CET
	upstream := &fxUpstream{}
	s := newService(t, upstream, clock)
	ctx := context.Background()
	req := func() *connect.Request[v1.ConvertRequest] {
		return connect.NewRequest(&v1.ConvertRequest{Amount: 10, From: "EUR", To: "USD"})
	}

	if _, err := s.Convert(ctx, req()); err != nil {
		t.Fatalf("first Convert: %v", err)
	}
	if got := upstream.hits(); got != 1 {
		t.Fatalf("first call rate fetches = %d, want 1", got)
	}

	// Still before the 16:00 CET publication.
	clock.Set(time.Date(2026, 1, 2, 14, 0, 0, 0, time.UTC)) // 15:00 CET
	if _, err := s.Convert(ctx, req()); err != nil {
		t.Fatalf("second Convert: %v", err)
	}
	if got := upstream.hits(); got != 1 {
		t.Errorf("rate fetches after cached call = %d, want 1", got)
	}

	// After the next publication the cache is stale.
	clock.Set(time.Date(2026, 1, 2, 15, 30, 0, 0, time.UTC)) // 16:30 CET
	if _, err := s.Convert(ctx, req()); err != nil {
		t.Fatalf("third Convert: %v", err)
	}
	if got := upstream.hits(); got != 2 {
		t.Errorf("rate fetches after publication = %d, want 2", got)
	}
}
