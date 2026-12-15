package holidays_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1"
	"github.com/laenenai/agent-runtime/internal/toolsd/holidays"
)

func TestHolidaysList(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v3/PublicHolidays/2026/DE", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode([]map[string]string{
			{"date": "2026-01-01", "localName": "Neujahr", "name": "New Year's Day"},
			{"date": "2026-12-25", "localName": "1. Weihnachtstag", "name": "Christmas Day"},
		}); err != nil {
			t.Errorf("encode: %v", err)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	s, err := holidays.New(holidays.Config{
		BaseURL: srv.URL,
		HTTP:    srv.Client(),
		Now:     func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	res, err := s.List(context.Background(), connect.NewRequest(&v1.HolidaysServiceListRequest{
		CountryCode: "de",
		Year:        2026,
	}))
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if got, want := res.Msg.CountryCode, "DE"; got != want {
		t.Errorf("country = %q, want %q", got, want)
	}
	if got, want := len(res.Msg.Holidays), 2; got != want {
		t.Fatalf("holidays = %d, want %d", got, want)
	}
	if got, want := res.Msg.Holidays[0].Date, "2026-01-01"; got != want {
		t.Errorf("first date = %q, want %q", got, want)
	}
	if got, want := res.Msg.Holidays[0].Name, "New Year's Day"; got != want {
		t.Errorf("first name = %q, want %q", got, want)
	}
}

func TestHolidaysRejectsBadCountryCode(t *testing.T) {
	t.Parallel()
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		called = true
	}))
	t.Cleanup(srv.Close)

	s, err := holidays.New(holidays.Config{BaseURL: srv.URL, HTTP: srv.Client()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = s.List(context.Background(), connect.NewRequest(&v1.HolidaysServiceListRequest{
		CountryCode: "../../etc/passwd",
		Year:        2026,
	}))
	if got, want := connect.CodeOf(err), connect.CodeInvalidArgument; got != want {
		t.Fatalf("code = %v, want %v (err %v)", got, want, err)
	}
	if called {
		t.Error("bad country code reached the upstream")
	}
}
