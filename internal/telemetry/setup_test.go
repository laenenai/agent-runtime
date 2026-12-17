package telemetry_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"

	"github.com/laenenai/agent-runtime/internal/telemetry"
)

func TestSetupNoEndpointIsNoop(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("RUNTIME_ENV", "")

	shutdown, err := telemetry.Setup(context.Background(), telemetry.Config{
		Service:      "test",
		Version:      "v0",
		DeploymentID: "test:unit",
		Env:          "dev",
	})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	_, span := otel.Tracer("test").Start(context.Background(), "root")
	recording := span.IsRecording()
	valid := span.SpanContext().IsValid()
	span.End()
	if recording || valid {
		t.Errorf("no-endpoint setup recorded a span (recording=%v valid=%v)", recording, valid)
	}
	if err := shutdown(context.Background()); err != nil {
		t.Errorf("shutdown: %v", err)
	}
}

func TestHeadersNotLogged(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "Authorization=Basic Q0FOQVJZ")
	t.Setenv("OTEL_EXPORTER_OTLP_TIMEOUT", "200")

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	shutdown, err := telemetry.Setup(context.Background(), telemetry.Config{Service: "test"})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	_, span := otel.Tracer("test").Start(context.Background(), "root")
	span.End()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = shutdown(ctx)

	if strings.Contains(buf.String(), "Q0FOQVJZ") {
		t.Errorf("setup logged the OTLP headers value: %s", buf.String())
	}
}

func TestProductionRefusesPlainHTTP(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		wantErr  bool
	}{
		{name: "plain http", endpoint: "http://collector:4318", wantErr: true},
		{name: "loopback http", endpoint: "http://127.0.0.1:4318"},
		{name: "https", endpoint: "https://collector:4318"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("RUNTIME_ENV", "production")
			t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", tt.endpoint)

			shutdown, err := telemetry.Setup(context.Background(), telemetry.Config{Service: "test"})
			if tt.wantErr {
				if err == nil {
					t.Fatal("want error for plain-http non-loopback endpoint")
				}
				return
			}
			if err != nil {
				t.Fatalf("setup: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			// The endpoint need not be reachable; Setup is what the rule guards.
			_ = shutdown(ctx)
		})
	}
}

func TestExporterDownDoesNotBlock(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
	t.Setenv("OTEL_EXPORTER_OTLP_TIMEOUT", "200")

	shutdown, err := telemetry.Setup(context.Background(), telemetry.Config{Service: "test"})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}

	tr := otel.Tracer("test")
	start := time.Now()
	for i := 0; i < 100; i++ {
		_, span := tr.Start(context.Background(), "down")
		span.End()
	}
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Errorf("ending 100 spans blocked for %s", elapsed)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = shutdown(ctx)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not return")
	}
}

func TestExporterHungDoesNotBlock(t *testing.T) {
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-done:
		}
	}))
	t.Cleanup(func() {
		close(done)
		srv.Close()
	})
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", srv.URL)
	t.Setenv("OTEL_EXPORTER_OTLP_TIMEOUT", "1000")

	shutdown, err := telemetry.Setup(context.Background(), telemetry.Config{Service: "test"})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}

	tr := otel.Tracer("test")
	start := time.Now()
	for i := 0; i < 100; i++ {
		_, span := tr.Start(context.Background(), "hung")
		span.End()
	}
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Errorf("ending 100 spans blocked for %s", elapsed)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		_ = shutdown(ctx)
	}()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not return")
	}
}

func TestSamplerParentBasedRatio(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
	t.Setenv("OTEL_TRACES_SAMPLER_ARG", "0")

	shutdown, err := telemetry.Setup(context.Background(), telemetry.Config{Service: "test"})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = shutdown(ctx)
	})

	tr := otel.Tracer("test")
	_, root := tr.Start(context.Background(), "root")
	if root.SpanContext().IsSampled() {
		t.Error("ratio 0 sampled a root span")
	}
	root.End()

	traceID, err := trace.TraceIDFromHex(strings.Repeat("1", 32))
	if err != nil {
		t.Fatal(err)
	}
	spanID, err := trace.SpanIDFromHex(strings.Repeat("2", 16))
	if err != nil {
		t.Fatal(err)
	}
	remote := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceFlags: trace.FlagsSampled,
		Remote:     true,
	})
	ctx := trace.ContextWithRemoteSpanContext(context.Background(), remote)
	_, child := tr.Start(ctx, "child")
	if !child.SpanContext().IsSampled() {
		t.Error("child of a sampled remote parent was not sampled")
	}
	child.End()
}
