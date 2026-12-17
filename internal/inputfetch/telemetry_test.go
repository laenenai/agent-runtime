package inputfetch_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/laenenai/agent-runtime/internal/inputfetch"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// TestPresignedURLNotInSpans proves the presigned URL, which is a bearer
// credential, never reaches an exported span even though otelhttp adds URL
// attributes to the request span.
func TestPresignedURLNotInSpans(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	restore := telemetry.InstallTestExporter(exp)
	t.Cleanup(restore)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "file contents")
	}))
	t.Cleanup(srv.Close)

	ctx, store := testWorkspace(t)
	fetcher := inputfetch.New(fetchConfig())
	url := srv.URL + "/obj?X-Amz-Signature=canary"
	if _, err := fetcher.Fetch(ctx, store, testTenant, testThread, testPrefix, []inputfetch.File{
		{Name: "a.txt", URL: url},
	}); err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	spans := exp.GetSpans()
	var getSpan *tracetest.SpanStub
	for i := range spans {
		if spans[i].Name == "inputfetch.get" {
			getSpan = &spans[i]
			break
		}
	}
	if getSpan == nil {
		t.Fatalf("no inputfetch.get span among %d exported spans", len(spans))
	}
	for _, kv := range getSpan.Attributes {
		if kv.Key == "url.full" || kv.Key == "url.path" || kv.Key == "url.query" {
			t.Errorf("span carries forbidden attribute %q", kv.Key)
		}
		if v := kv.Value.String(); strings.Contains(v, "canary") || strings.Contains(v, "X-Amz") {
			t.Errorf("span attribute %q carries the presigned URL: %q", kv.Key, v)
		}
	}
}
