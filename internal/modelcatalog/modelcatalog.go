// Package modelcatalog maintains and reads the deployment's model catalog.
//
// The runtime writes one document to the model_catalog NATS KV bucket on start
// and every minute: every model in the deployment's allowlist, in configuration
// order, with its class, context window and whether the model gateway currently
// serves it. The gateway reads that document for ListModels.
//
// Invariant: a failed gateway read leaves the last written document untouched,
// and no API key or gateway response body appears in an error or log line. A
// missing, invalid or stale document is never treated as available: the
// gateway falls back to the last document it read (or its own allowlist when it
// has never read one) with every model marked unavailable.
package modelcatalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

const (
	// Key is the single document's key in the model_catalog bucket.
	Key = "current"
	// Version is the schema version carried in Document.V.
	Version = 1
	// StaleAfter is how old the KV entry's server timestamp may be before the
	// catalog is stale.
	StaleAfter = 5 * time.Minute

	// maxFutureSkew is how far ahead of the reader's clock updated_at or the KV
	// entry's server timestamp may be before the catalog is treated as stale.
	maxFutureSkew = 30 * time.Second

	kvOpTimeout = 5 * time.Second
)

// ErrNotFound is returned by Reader.Read when the catalog document is absent.
var ErrNotFound = errors.New("modelcatalog: no catalog document")

// ErrInvalid is returned by Reader.Read when the catalog document cannot be
// decoded or carries an unknown schema version.
var ErrInvalid = errors.New("modelcatalog: invalid catalog document")

// Model is one allowlisted model's catalog entry.
type Model struct {
	Name          string `json:"name"`
	Class         string `json:"class"`
	ContextWindow int    `json:"context_window"`
	Available     bool   `json:"available"`
}

// Document is the catalog stored under Key.
type Document struct {
	V            int       `json:"v"`
	UpdatedAt    time.Time `json:"updated_at"`
	Models       []Model   `json:"models"`
	DefaultModel string    `json:"default_model"`
}

// Clock supplies the current time for catalog timestamps and staleness.
type Clock interface {
	Now() time.Time
}

// SystemClock is the real clock.
type SystemClock struct{}

// Now returns the current time.
func (SystemClock) Now() time.Time { return time.Now() }

// Fetcher returns the models the gateway serves and their input context
// windows, keyed by model name. A listed model with no reported window has
// window 0; a model absent from the map is unavailable.
type Fetcher func(ctx context.Context) (map[string]int, error)

// WriterConfig configures a Writer.
type WriterConfig struct {
	// Models is the allowlist in configuration order.
	Models []string
	// Classes maps a model name to "local" or "public".
	Classes map[string]string
	// DefaultModel is the model a run that names none gets; empty means
	// Models[0].
	DefaultModel string
	// Fetch reads the gateway's current model list. Required.
	Fetch Fetcher
	// Clock supplies updated_at; nil uses SystemClock.
	Clock Clock
}

// Writer builds and writes the model catalog document.
type Writer struct {
	js           jetstream.JetStream
	models       []string
	classes      map[string]string
	defaultModel string
	fetch        Fetcher
	clock        Clock
}

// NewWriter validates cfg and returns a catalog writer.
func NewWriter(js jetstream.JetStream, cfg WriterConfig) (*Writer, error) {
	if js == nil {
		return nil, errors.New("modelcatalog: nil JetStream")
	}
	if cfg.Fetch == nil {
		return nil, errors.New("modelcatalog: fetch function is required")
	}
	if len(cfg.Models) == 0 {
		return nil, errors.New("modelcatalog: at least one model is required")
	}
	clock := cfg.Clock
	if clock == nil {
		clock = SystemClock{}
	}
	classes := make(map[string]string, len(cfg.Classes))
	for model, class := range cfg.Classes {
		classes[model] = class
	}
	defaultModel := cfg.DefaultModel
	if defaultModel == "" {
		defaultModel = cfg.Models[0]
	}
	return &Writer{
		js:           js,
		models:       append([]string(nil), cfg.Models...),
		classes:      classes,
		defaultModel: defaultModel,
		fetch:        cfg.Fetch,
		clock:        clock,
	}, nil
}

// Write fetches the gateway's model list and replaces the catalog document. A
// fetch error returns before touching KV, so the previous document and its
// updated_at stay in place and age into staleness.
func (w *Writer) Write(ctx context.Context) error {
	fetched, err := w.fetch(ctx)
	if err != nil {
		return fmt.Errorf("modelcatalog: fetch gateway models: %w", err)
	}
	doc := Document{
		V:            Version,
		UpdatedAt:    w.clock.Now().UTC(),
		DefaultModel: w.defaultModel,
		Models:       make([]Model, 0, len(w.models)),
	}
	for _, name := range w.models {
		window, available := fetched[name]
		if window < 0 {
			window = 0
		}
		doc.Models = append(doc.Models, Model{
			Name:          name,
			Class:         w.classes[name],
			ContextWindow: window,
			Available:     available,
		})
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("modelcatalog: encode: %w", err)
	}
	opCtx, cancel := context.WithTimeout(ctx, kvOpTimeout)
	defer cancel()
	kv, err := w.js.KeyValue(opCtx, natsx.KVModelCatalog)
	if err != nil {
		return fmt.Errorf("modelcatalog: open kv %s: %w", natsx.KVModelCatalog, err)
	}
	if _, err := kv.Put(opCtx, Key, data); err != nil {
		return fmt.Errorf("modelcatalog: write %s: %w", Key, err)
	}
	return nil
}

// Reader reads the catalog document from KV.
type Reader struct {
	js    jetstream.JetStream
	clock Clock
}

// NewReader returns a reader over the model_catalog bucket; nil clock uses
// SystemClock.
func NewReader(js jetstream.JetStream, clock Clock) *Reader {
	if clock == nil {
		clock = SystemClock{}
	}
	return &Reader{js: js, clock: clock}
}

// Read returns the current document and whether it is stale. A missing
// document is ErrNotFound and a malformed one is ErrInvalid; any other error
// means KV itself could not be read.
func (r *Reader) Read(ctx context.Context) (Document, bool, error) {
	if r == nil || r.js == nil {
		return Document{}, true, errors.New("modelcatalog: nil JetStream")
	}
	opCtx, cancel := context.WithTimeout(ctx, kvOpTimeout)
	defer cancel()
	kv, err := r.js.KeyValue(opCtx, natsx.KVModelCatalog)
	if err != nil {
		telemetry.Metrics().DependencyErrors.Add(ctx, telemetry.DependencyNATS)
		return Document{}, true, fmt.Errorf("modelcatalog: open kv %s: %w", natsx.KVModelCatalog, err)
	}
	entry, err := kv.Get(opCtx, Key)
	if err != nil {
		if errors.Is(err, jetstream.ErrKeyNotFound) {
			return Document{}, true, ErrNotFound
		}
		telemetry.Metrics().DependencyErrors.Add(ctx, telemetry.DependencyNATS)
		return Document{}, true, fmt.Errorf("modelcatalog: read %s: %w", Key, err)
	}
	var doc Document
	if err := json.Unmarshal(entry.Value(), &doc); err != nil {
		return Document{}, true, fmt.Errorf("%w: decode", ErrInvalid)
	}
	if doc.V != Version {
		return Document{}, true, fmt.Errorf("%w: version %d", ErrInvalid, doc.V)
	}
	now := r.clock.Now()
	created := entry.Created()
	if !created.IsZero() {
		telemetry.Metrics().ModelCatalogAge.Record(ctx, now.Sub(created).Seconds())
	}
	stale := created.IsZero() ||
		now.Sub(created) > StaleAfter ||
		created.Sub(now) > maxFutureSkew ||
		doc.UpdatedAt.IsZero() ||
		doc.UpdatedAt.Sub(now) > maxFutureSkew
	return doc, stale, nil
}
