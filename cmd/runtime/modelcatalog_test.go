package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/modelcatalog"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestModelCatalogLoopStopsWithContext proves the periodic writer runs once at
// start, repeats, and exits promptly when its context is cancelled rather than
// leaking a goroutine.
func TestModelCatalogLoopStopsWithContext(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	var calls atomic.Int32
	writer, err := modelcatalog.NewWriter(js, modelcatalog.WriterConfig{
		Models:       []string{"local-model"},
		Classes:      map[string]string{"local-model": "local"},
		DefaultModel: "local-model",
		Fetch: func(context.Context) (map[string]int, error) {
			calls.Add(1)
			return map[string]int{"local-model": 32768}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runModelCatalog(ctx, writer, 5*time.Millisecond, slog.New(slog.NewTextHandler(io.Discard, nil)))
		close(done)
	}()

	waitUntil(t, func() bool { return calls.Load() >= 2 })
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("model catalog loop did not stop after context cancellation")
	}
	stoppedAt := calls.Load()
	time.Sleep(30 * time.Millisecond)
	if got := calls.Load(); got != stoppedAt {
		t.Fatalf("fetch calls after the loop stopped = %d, was %d", got, stoppedAt)
	}
}

// TestModelCatalogErrorDoesNotLogSecret proves neither the LiteLLM API key nor
// a response body appears in the returned error or in the warning the periodic
// writer logs.
func TestModelCatalogErrorDoesNotLogSecret(t *testing.T) {
	const (
		apiKey     = "sk-fake-secret-canary-0123456789" //nolint:gosec // fake test value, never a real credential
		bodyCanary = "upstream-body-canary-9876543210"
	)
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if got := r.Header.Get("Authorization"); got != "Bearer "+apiKey {
			t.Errorf("Authorization = %q, want the fake key", got)
		}
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, bodyCanary+" "+apiKey)
	}))
	t.Cleanup(srv.Close)

	_, js := testenv.NATS(t)
	writer, err := modelcatalog.NewWriter(js, modelcatalog.WriterConfig{
		Models:       []string{"local-model"},
		Classes:      map[string]string{"local-model": "local"},
		DefaultModel: "local-model",
		Fetch: func(ctx context.Context) (map[string]int, error) {
			return modelcatalog.FetchLiteLLM(ctx, srv.URL, apiKey)
		},
	})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}

	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runModelCatalog(ctx, writer, time.Hour, logger)
		close(done)
	}()
	waitUntil(t, func() bool { return requests.Load() >= 1 })
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("model catalog loop did not stop after context cancellation")
	}

	if logged := logs.String(); logged == "" {
		t.Fatal("a fetch failure logged nothing")
	} else if strings.Contains(logged, apiKey) || strings.Contains(logged, bodyCanary) {
		t.Fatalf("log line leaked the API key or response body: %q", logged)
	}

	_, fetchErr := modelcatalog.FetchLiteLLM(context.Background(), srv.URL, apiKey)
	if fetchErr == nil {
		t.Fatal("FetchLiteLLM succeeded against a 500 response")
	}
	if msg := fetchErr.Error(); strings.Contains(msg, apiKey) || strings.Contains(msg, bodyCanary) {
		t.Fatalf("error leaked the API key or response body: %q", msg)
	}
}

// waitUntil blocks until cond is true or fails the test after a bounded wait.
func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("condition was not met before the deadline")
}
