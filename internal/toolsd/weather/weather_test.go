package weather_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1"
	"github.com/laenenai/agent-runtime/internal/toolsd/weather"
)

// weatherUpstream serves the geocoding and forecast endpoints of one test.
type weatherUpstream struct {
	mu           sync.Mutex
	geocodeQuery string
	forecastLat  string
	forecastLon  string
	forecastDays string
}

func (u *weatherUpstream) handler(t *testing.T) http.Handler {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/search", func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.geocodeQuery = r.URL.Query().Get("name")
		u.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		var results []map[string]any
		switch r.URL.Query().Get("name") {
		case "Berlin":
			results = []map[string]any{{
				"name": "Berlin", "country": "Germany", "latitude": 52.52, "longitude": 13.41,
			}}
		default: // Paris
			results = []map[string]any{
				{"name": "Paris", "country": "France", "latitude": 48.85, "longitude": 2.35},
				{"name": "Paris", "country": "United States", "latitude": 33.66, "longitude": -95.55},
			}
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"results": results}); err != nil {
			t.Errorf("encode geocode: %v", err)
		}
	})
	mux.HandleFunc("/v1/forecast", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		u.mu.Lock()
		u.forecastLat = q.Get("latitude")
		u.forecastLon = q.Get("longitude")
		u.forecastDays = q.Get("forecast_days")
		u.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"daily": map[string]any{
				"time":               []string{"2026-01-02", "2026-01-03"},
				"temperature_2m_max": []float64{4.5, 6},
				"temperature_2m_min": []float64{-1, 0.5},
				"precipitation_sum":  []float64{0, 1.2},
			},
		}); err != nil {
			t.Errorf("encode forecast: %v", err)
		}
	})
	return mux
}

func newService(t *testing.T, upstream *weatherUpstream) *weather.Service {
	t.Helper()
	srv := httptest.NewServer(upstream.handler(t))
	t.Cleanup(srv.Close)
	s, err := weather.New(weather.Config{
		BaseURL:      srv.URL,
		GeocodingURL: srv.URL,
		HTTP:         srv.Client(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func TestWeatherGeocodesThenForecasts(t *testing.T) {
	t.Parallel()
	upstream := &weatherUpstream{}
	s := newService(t, upstream)

	res, err := s.Forecast(context.Background(), connect.NewRequest(&v1.ForecastRequest{
		Place: "Berlin",
		Days:  2,
	}))
	if err != nil {
		t.Fatalf("Forecast: %v", err)
	}
	if got, want := upstream.geocodeQuery, "Berlin"; got != want {
		t.Errorf("geocode query = %q, want %q", got, want)
	}
	if got, want := upstream.forecastLat, "52.520000"; got != want {
		t.Errorf("forecast latitude = %q, want %q", got, want)
	}
	if got, want := upstream.forecastDays, "2"; got != want {
		t.Errorf("forecast days = %q, want %q", got, want)
	}
	if got, want := res.Msg.Place, "Berlin, Germany"; got != want {
		t.Errorf("place = %q, want %q", got, want)
	}
	if got, want := len(res.Msg.Daily), 2; got != want {
		t.Fatalf("daily entries = %d, want %d", got, want)
	}
	if got, want := res.Msg.Daily[0].TemperatureMaxC, 4.5; got != want {
		t.Errorf("first max = %v, want %v", got, want)
	}
	if got, want := res.Msg.Daily[1].PrecipitationMm, 1.2; got != want {
		t.Errorf("second precipitation = %v, want %v", got, want)
	}
}

func TestWeatherAmbiguousPlaceReportsChoice(t *testing.T) {
	t.Parallel()
	upstream := &weatherUpstream{}
	s := newService(t, upstream)

	res, err := s.Forecast(context.Background(), connect.NewRequest(&v1.ForecastRequest{
		Place: "Paris",
		Days:  1,
	}))
	if err != nil {
		t.Fatalf("Forecast: %v", err)
	}
	if got, want := res.Msg.Place, "Paris, France"; got != want {
		t.Errorf("place = %q, want %q", got, want)
	}
	if got, want := res.Msg.Country, "France"; got != want {
		t.Errorf("country = %q, want %q", got, want)
	}
	if len(res.Msg.Alternatives) != 1 || res.Msg.Alternatives[0] != "Paris, United States" {
		t.Errorf("alternatives = %v, want [Paris, United States]", res.Msg.Alternatives)
	}
}
