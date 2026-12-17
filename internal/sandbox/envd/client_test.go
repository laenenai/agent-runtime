package envd

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// TestEnvdRequestHasNoTraceHeaders proves no trace headers reach envd, even
// when the request context holds a sampled span and the caller already put
// traceparent, tracestate and baggage on the request. The sandbox is untrusted
// and must never receive trace context.
func TestEnvdRequestHasNoTraceHeaders(t *testing.T) {
	received := make(chan http.Header, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))

	sockDir, err := os.MkdirTemp("", "envd-trace-")
	if err != nil {
		t.Fatalf("socket dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "envd.sock")

	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)

	c := NewClient(func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	})

	traceID, err := trace.TraceIDFromHex(strings.Repeat("1", 32))
	if err != nil {
		t.Fatalf("TraceIDFromHex: %v", err)
	}
	spanID, err := trace.SpanIDFromHex(strings.Repeat("2", 16))
	if err != nil {
		t.Fatalf("SpanIDFromHex: %v", err)
	}
	sc := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceFlags: trace.FlagsSampled,
	})
	ctx := trace.ContextWithSpanContext(context.Background(), sc)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://envd/list/", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	propagation.TraceContext{}.Inject(ctx, propagation.HeaderCarrier(req.Header))
	req.Header.Set("tracestate", "vendor=value")
	req.Header.Set("baggage", "key=value")
	if req.Header.Get("traceparent") == "" {
		t.Fatal("setup: no traceparent injected from the sampled span")
	}

	resp, err := c.hc.Transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	_ = resp.Body.Close()

	select {
	case got := <-received:
		for _, key := range []string{"traceparent", "tracestate", "baggage"} {
			if v := got.Get(key); v != "" {
				t.Errorf("envd request carried %s = %q, want it stripped", key, v)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("envd server did not receive the request")
	}
}
