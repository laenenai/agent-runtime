package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1/toolsv1connect"
)

// testUpstream serves enough of every upstream for the end-to-end tests.
type testUpstream struct {
	mu     sync.Mutex
	latest int
	slowFX bool
}

func (u *testUpstream) handler(t *testing.T) http.Handler {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/currencies", func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(t, w, map[string]string{"EUR": "Euro", "USD": "United States Dollar"})
	})
	mux.HandleFunc("/v1/latest", func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.latest++
		slow := u.slowFX
		u.mu.Unlock()
		if slow {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(500 * time.Millisecond):
			}
		}
		writeTestJSON(t, w, map[string]any{
			"amount": 1,
			"base":   "EUR",
			"date":   "2026-01-02",
			"rates":  map[string]float64{"USD": 1.1},
		})
	})
	mux.HandleFunc("/v1/search", func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(t, w, map[string]any{"results": []map[string]any{{
			"name": "Berlin", "country": "Germany", "latitude": 52.52, "longitude": 13.41,
		}}})
	})
	mux.HandleFunc("/v1/forecast", func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(t, w, map[string]any{"daily": map[string]any{
			"time":               []string{"2026-01-02"},
			"temperature_2m_max": []float64{4.5},
			"temperature_2m_min": []float64{-1},
			"precipitation_sum":  []float64{0},
		}})
	})
	mux.HandleFunc("/api/v3/PublicHolidays/2026/US", func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(t, w, []map[string]string{{"date": "2026-01-01", "name": "New Year's Day"}})
	})
	return mux
}

func writeTestJSON(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Errorf("encode: %v", err)
	}
}

func newTestServer(t *testing.T, upstream *testUpstream, client *http.Client) *httptest.Server {
	t.Helper()
	up := httptest.NewServer(upstream.handler(t))
	t.Cleanup(up.Close)
	handler, err := newHandler(config{
		FrankfurterURL:  up.URL,
		NagerURL:        up.URL,
		OpenMeteoURL:    up.URL,
		OpenMeteoGeoURL: up.URL,
		HTTPClient:      client,
	})
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

func mcpSession(t *testing.T, srv *httptest.Server) *mcp.ClientSession {
	t.Helper()
	return mcpSessionWithToken(t, srv, "")
}

// mcpSessionWithToken opens a session whose requests carry a bearer token.
// Discovery and listing do not need one; tools/call does when RequireToken is
// set.
func mcpSessionWithToken(t *testing.T, srv *httptest.Server, token string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "toolsd-test", Version: "0"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	base := srv.Client().Transport
	if base == nil {
		base = http.DefaultTransport
	}
	var httpClient *http.Client
	if token != "" {
		httpClient = &http.Client{Transport: headerTransport{
			base:   base,
			header: http.Header{"Authorization": []string{"Bearer " + token}},
		}}
	} else {
		httpClient = srv.Client()
	}
	sess, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             srv.URL + "/mcp",
		HTTPClient:           httpClient,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("connect MCP: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess
}

func TestToolsdMCPListsToolsWithSchemas(t *testing.T) {
	t.Parallel()
	srv := newTestServer(t, &testUpstream{}, nil)
	sess := mcpSession(t, srv)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := sess.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}

	want := []string{
		"fx_convert", "fx_rates", "time_now", "time_convert",
		"time_add_business_days", "holidays_list", "weather_forecast", "units_convert",
	}
	got := make(map[string]*mcp.Tool, len(res.Tools))
	for _, tool := range res.Tools {
		got[tool.Name] = tool
	}
	for _, name := range want {
		tool, ok := got[name]
		if !ok {
			t.Errorf("tool %q is missing", name)
			continue
		}
		if tool.Description == "" {
			t.Errorf("tool %q has no description", name)
		}
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
			t.Errorf("tool %q is not read-only: %+v", name, tool.Annotations)
		}
		if tool.InputSchema == nil {
			t.Errorf("tool %q has no input schema", name)
		}
		if tool.OutputSchema == nil {
			t.Errorf("tool %q has no output schema", name)
		}
	}
	if len(res.Tools) != len(want) {
		t.Errorf("tool count = %d, want %d: %+v", len(res.Tools), len(want), got)
	}
}

func TestToolsdConnectAndMCPAgree(t *testing.T) {
	t.Parallel()
	srv := newTestServer(t, &testUpstream{}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	connectClient := toolsv1connect.NewFxServiceClient(srv.Client(), srv.URL)
	converted, err := connectClient.Convert(ctx, connect.NewRequest(&v1.ConvertRequest{
		Amount: 100, From: "EUR", To: "USD",
	}))
	if err != nil {
		t.Fatalf("Connect Convert: %v", err)
	}

	sess := mcpSession(t, srv)
	call, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "fx_convert",
		Arguments: map[string]any{"amount": 100, "from": "EUR", "to": "USD"},
	})
	if err != nil {
		t.Fatalf("MCP CallTool: %v", err)
	}
	if call.IsError {
		t.Fatalf("MCP CallTool returned an error: %s", textContent(call))
	}
	var viaMCP struct {
		Amount float64 `json:"amount"`
	}
	if err := json.Unmarshal([]byte(textContent(call)), &viaMCP); err != nil {
		t.Fatalf("decode MCP result %q: %v", textContent(call), err)
	}
	if got, want := viaMCP.Amount, converted.Msg.Amount; got != want {
		t.Errorf("MCP amount = %v, Connect amount = %v", got, want)
	}
}

func TestUpstreamTimeoutIsErrorResult(t *testing.T) {
	t.Parallel()
	srv := newTestServer(t, &testUpstream{slowFX: true}, &http.Client{Timeout: 50 * time.Millisecond})
	sess := mcpSession(t, srv)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "fx_convert",
		Arguments: map[string]any{"amount": 1, "from": "EUR", "to": "USD"},
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if !res.IsError {
		t.Fatalf("timeout returned a successful result: %s", textContent(res))
	}
	if textContent(res) == "" {
		t.Error("timeout error result is empty")
	}
}

func textContent(res *mcp.CallToolResult) string {
	var b strings.Builder
	for _, part := range res.Content {
		if text, ok := part.(*mcp.TextContent); ok {
			b.WriteString(text.Text)
		}
	}
	return b.String()
}

// TestLiveUpstreams is the optional check against the real services. It runs
// only with TOOLSD_LIVE=1.
func TestLiveUpstreams(t *testing.T) {
	if os.Getenv("TOOLSD_LIVE") != "1" {
		t.Skip("set TOOLSD_LIVE=1 to call the real upstreams")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	fxSvc, err := newFXService(config{FrankfurterURL: "https://api.frankfurter.dev"})
	if err != nil {
		t.Fatalf("fx: %v", err)
	}
	if _, err := fxSvc.Convert(ctx, connect.NewRequest(&v1.ConvertRequest{Amount: 1, From: "EUR", To: "USD"})); err != nil {
		t.Errorf("live fx: %v", err)
	}

	holidaySvc, err := newHolidaysService(config{NagerURL: "https://date.nager.at"})
	if err != nil {
		t.Fatalf("holidays: %v", err)
	}
	if _, err := holidaySvc.List(ctx, connect.NewRequest(&v1.HolidaysServiceListRequest{CountryCode: "DE", Year: 2026})); err != nil {
		t.Errorf("live holidays: %v", err)
	}

	weatherSvc, err := newWeatherService(config{
		OpenMeteoURL:    "https://api.open-meteo.com",
		OpenMeteoGeoURL: "https://geocoding-api.open-meteo.com",
	})
	if err != nil {
		t.Fatalf("weather: %v", err)
	}
	if _, err := weatherSvc.Forecast(ctx, connect.NewRequest(&v1.ForecastRequest{Place: "Berlin", Days: 1})); err != nil {
		t.Errorf("live weather: %v", err)
	}
}
