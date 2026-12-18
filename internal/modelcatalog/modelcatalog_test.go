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

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/modelcatalog"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

type fixedClock struct{ now time.Time }

func (c *fixedClock) Now() time.Time { return c.now }

// putCatalogDocument writes doc directly to the catalog bucket so a test can
// control fields the writer would not produce, such as a future updated_at.
func putCatalogDocument(t *testing.T, js jetstream.JetStream, doc modelcatalog.Document) {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("encode catalog: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	kv, err := js.KeyValue(ctx, natsx.KVModelCatalog)
	if err != nil {
		t.Fatalf("open catalog kv: %v", err)
	}
	if _, err := kv.Put(ctx, modelcatalog.Key, data); err != nil {
		t.Fatalf("put catalog: %v", err)
	}
}

// catalogCreated returns the KV entry's server timestamp for the catalog key.
func catalogCreated(t *testing.T, js jetstream.JetStream) time.Time {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	kv, err := js.KeyValue(ctx, natsx.KVModelCatalog)
	if err != nil {
		t.Fatalf("open catalog kv: %v", err)
	}
	entry, err := kv.Get(ctx, modelcatalog.Key)
	if err != nil {
		t.Fatalf("get catalog entry: %v", err)
	}
	return entry.Created()
}

// TestWriterWritesCatalog proves the writer keeps the allowlist order, takes
// each model's class and window from configuration and LiteLLM, and marks a
// model absent from LiteLLM as unavailable.
func TestWriterWritesCatalog(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	now := time.Now().UTC().Truncate(time.Second)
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

	doc, stale, err := modelcatalog.NewReader(js, nil).Read(context.Background())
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
	now := time.Now().UTC().Truncate(time.Second)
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
// KV entry's server timestamp: exactly five minutes old is fresh, one second
// more is stale.
func TestReaderReportsStaleAfterFiveMinutes(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	now := time.Now().UTC()
	writer, err := modelcatalog.NewWriter(js, modelcatalog.WriterConfig{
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
	if err := writer.Write(context.Background()); err != nil {
		t.Fatalf("Write: %v", err)
	}
	created := catalogCreated(t, js)

	for _, tc := range []struct {
		name  string
		now   time.Time
		stale bool
	}{
		{name: "at the boundary", now: created.Add(5 * time.Minute), stale: false},
		{name: "one second past", now: created.Add(5*time.Minute + time.Second), stale: true},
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

// TestReaderFutureUpdatedAtIsStale proves a document whose updated_at is more
// than 30 seconds ahead of the reader's clock is stale, even though its KV
// entry was just written.
func TestReaderFutureUpdatedAtIsStale(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	base := time.Now().UTC()
	for _, tc := range []struct {
		name  string
		ahead time.Duration
		stale bool
	}{
		{name: "at 30 seconds", ahead: 30 * time.Second, stale: false},
		{name: "31 seconds ahead", ahead: 31 * time.Second, stale: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			putCatalogDocument(t, js, modelcatalog.Document{
				V:            modelcatalog.Version,
				UpdatedAt:    base.Add(tc.ahead),
				DefaultModel: "local-model",
				Models:       []modelcatalog.Model{{Name: "local-model", Class: "local", Available: true}},
			})
			_, stale, err := modelcatalog.NewReader(js, &fixedClock{now: base}).Read(context.Background())
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			if stale != tc.stale {
				t.Fatalf("stale = %v, want %v", stale, tc.stale)
			}
		})
	}
}

// TestReaderFutureKVEntryIsStale proves a KV entry whose server timestamp is
// more than 30 seconds ahead of the reader's clock is stale, so a NATS clock
// running ahead cannot keep a stopped catalog fresh.
func TestReaderFutureKVEntryIsStale(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	base := time.Now().UTC()
	putCatalogDocument(t, js, modelcatalog.Document{
		V:            modelcatalog.Version,
		UpdatedAt:    base.Add(-time.Hour),
		DefaultModel: "local-model",
		Models:       []modelcatalog.Model{{Name: "local-model", Class: "local", Available: true}},
	})
	created := catalogCreated(t, js)
	for _, tc := range []struct {
		name   string
		behind time.Duration
		stale  bool
	}{
		{name: "at 30 seconds behind", behind: 30 * time.Second, stale: false},
		{name: "31 seconds behind", behind: 31 * time.Second, stale: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, stale, err := modelcatalog.NewReader(js, &fixedClock{now: created.Add(-tc.behind)}).Read(context.Background())
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			if stale != tc.stale {
				t.Fatalf("stale = %v, want %v", stale, tc.stale)
			}
		})
	}
}

// TestReaderOldKVEntryIsStaleDespiteFreshUpdatedAt proves the KV entry's
// server timestamp, not the document's updated_at, decides age: an old entry is
// stale even when updated_at equals the reader's clock.
func TestReaderOldKVEntryIsStaleDespiteFreshUpdatedAt(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	readerNow := time.Now().UTC().Add(modelcatalog.StaleAfter + 10*time.Minute)
	putCatalogDocument(t, js, modelcatalog.Document{
		V:            modelcatalog.Version,
		UpdatedAt:    readerNow,
		DefaultModel: "local-model",
		Models:       []modelcatalog.Model{{Name: "local-model", Class: "local", Available: true}},
	})
	_, stale, err := modelcatalog.NewReader(js, &fixedClock{now: readerNow}).Read(context.Background())
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !stale {
		t.Fatal("old KV entry reported fresh because updated_at was fresh")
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
