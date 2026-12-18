package modelcatalog_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/modelcatalog"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

type fixedClock struct{ now time.Time }

func (c *fixedClock) Now() time.Time { return c.now }

// TestWriterWritesCatalog proves the writer keeps the allowlist order, takes
// each model's class and window from configuration and LiteLLM, and marks a
// model absent from LiteLLM as unavailable.
func TestWriterWritesCatalog(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	litellm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/model/info" {
			t.Errorf("path = %q, want /model/info", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{"model_name": "public-model", "max_input_tokens": 128000},
				{"model_name": "local-model", "model_info": map[string]any{"max_input_tokens": 32768}},
				{"model_name": "gateway-only", "max_input_tokens": 64000},
			},
		})
	}))
	t.Cleanup(litellm.Close)
	fetch := func(ctx context.Context) (map[string]int, error) {
		return modelcatalog.FetchLiteLLM(ctx, litellm.URL, "test-key")
	}
	writer, err := modelcatalog.NewWriter(js, modelcatalog.WriterConfig{
		Models:       []string{"local-model", "public-model", "offline-model"},
		Classes:      map[string]string{"local-model": "local", "public-model": "public", "offline-model": "public"},
		DefaultModel: "local-model",
		Fetch:        fetch,
		Clock:        &fixedClock{now: now},
	})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	if err := writer.Write(context.Background()); err != nil {
		t.Fatalf("Write: %v", err)
	}

	doc, stale, err := modelcatalog.NewReader(js, &fixedClock{now: now}).Read(context.Background())
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if stale {
		t.Fatal("fresh document reported stale")
	}
	want := modelcatalog.Document{
		V:            modelcatalog.Version,
		UpdatedAt:    now,
		DefaultModel: "local-model",
		Models: []modelcatalog.Model{
			{Name: "local-model", Class: "local", ContextWindow: 32768, Available: true},
			{Name: "public-model", Class: "public", ContextWindow: 128000, Available: true},
			{Name: "offline-model", Class: "public", ContextWindow: 0, Available: false},
		},
	}
	if !reflect.DeepEqual(doc, want) {
		t.Fatalf("document = %#v, want %#v", doc, want)
	}
}

// TestWriterFetchErrorKeepsPrevious proves a failed fetch never overwrites the
// last good catalog document, including its timestamp.
func TestWriterFetchErrorKeepsPrevious(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	good, err := modelcatalog.NewWriter(js, modelcatalog.WriterConfig{
		Models:       []string{"local-model"},
		Classes:      map[string]string{"local-model": "local"},
		DefaultModel: "local-model",
		Fetch: func(context.Context) (map[string]int, error) {
			return map[string]int{"local-model": 32768}, nil
		},
		Clock: &fixedClock{now: now},
	})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	if err := good.Write(context.Background()); err != nil {
		t.Fatalf("Write: %v", err)
	}
	before, _, err := modelcatalog.NewReader(js, &fixedClock{now: now}).Read(context.Background())
	if err != nil {
		t.Fatalf("Read before: %v", err)
	}

	failing, err := modelcatalog.NewWriter(js, modelcatalog.WriterConfig{
		Models:       []string{"local-model"},
		Classes:      map[string]string{"local-model": "local"},
		DefaultModel: "local-model",
		Fetch: func(context.Context) (map[string]int, error) {
			return nil, errors.New("gateway down")
		},
		Clock: &fixedClock{now: now.Add(time.Hour)},
	})
	if err != nil {
		t.Fatalf("NewWriter failing: %v", err)
	}
	if err := failing.Write(context.Background()); err == nil {
		t.Fatal("Write with a failing fetch succeeded")
	}
	after, _, err := modelcatalog.NewReader(js, &fixedClock{now: now.Add(time.Hour)}).Read(context.Background())
	if err != nil {
		t.Fatalf("Read after: %v", err)
	}
	if !reflect.DeepEqual(after, before) {
		t.Fatalf("document changed after fetch error: %#v, want %#v", after, before)
	}
}

// TestReaderReportsStaleAfterFiveMinutes proves staleness is judged against the
// injected clock: exactly five minutes old is fresh, one second more is stale.
func TestReaderReportsStaleAfterFiveMinutes(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	written := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	writer, err := modelcatalog.NewWriter(js, modelcatalog.WriterConfig{
		Models:       []string{"local-model"},
		Classes:      map[string]string{"local-model": "local"},
		DefaultModel: "local-model",
		Fetch: func(context.Context) (map[string]int, error) {
			return map[string]int{"local-model": 32768}, nil
		},
		Clock: &fixedClock{now: written},
	})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	if err := writer.Write(context.Background()); err != nil {
		t.Fatalf("Write: %v", err)
	}

	for _, tc := range []struct {
		name  string
		now   time.Time
		stale bool
	}{
		{name: "at the boundary", now: written.Add(5 * time.Minute), stale: false},
		{name: "one second past", now: written.Add(5*time.Minute + time.Second), stale: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, stale, err := modelcatalog.NewReader(js, &fixedClock{now: tc.now}).Read(context.Background())
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			if stale != tc.stale {
				t.Fatalf("stale = %v, want %v", stale, tc.stale)
			}
		})
	}
}

// TestReaderMissingDocument proves a missing catalog is ErrNotFound, distinct
// from an unreachable KV store.
func TestReaderMissingDocument(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	_, _, err := modelcatalog.NewReader(js, nil).Read(context.Background())
	if !errors.Is(err, modelcatalog.ErrNotFound) {
		t.Fatalf("Read error = %v, want ErrNotFound", err)
	}
}
