package llm_test

import (
	"context"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// TestStreamSpanCarriesUsage checks that a model call is exported as one
// llm.chat client span carrying the request model and the response's token
// usage, and nothing of the prompt, the answer or the URL.
func TestStreamSpanCarriesUsage(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	t.Cleanup(telemetry.InstallTestExporter(exp))

	srv, _ := sseServer(t,
		`{"choices":[{"index":0,"delta":{"content":"CANARY-ANSWER"}}]}`,
		`{"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":4}}`,
	)
	c := llm.NewOpenAICompatible(srv.URL, "k", nil)
	_, err := c.Stream(context.Background(), llm.CompletionRequest{
		Model:    "test-model",
		Messages: []llm.Message{{Role: "user", Content: "CANARY-PROMPT"}},
	}, func(llm.Delta) {})
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}

	spans := exp.GetSpans()
	if len(spans) != 1 || spans[0].Name != "llm.chat" {
		t.Fatalf("spans = %v, want one llm.chat", spans)
	}
	got := map[string]string{}
	for _, kv := range spans[0].Attributes {
		got[string(kv.Key)] = kv.Value.String()
	}
	want := map[string]string{
		"gen_ai.request.model":       "test-model",
		"gen_ai.usage.input_tokens":  "11",
		"gen_ai.usage.output_tokens": "4",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("llm.chat %s = %q, want %q", k, got[k], v)
		}
	}
	for k, v := range got {
		for _, canary := range []string{"CANARY-ANSWER", "CANARY-PROMPT", srv.URL, "/v1/"} {
			if strings.Contains(v, canary) {
				t.Errorf("llm.chat %s = %q carries %q", k, v, canary)
			}
		}
	}
}
