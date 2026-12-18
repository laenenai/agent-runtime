package llm_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/laenenai/agent-runtime/internal/llm"
)

// recorded is what the fake LiteLLM saw.
type recorded struct {
	mu   sync.Mutex
	auth string
	body map[string]any
}

// sseServer serves chunks as SSE "data:" lines followed by [DONE], and records
// the request.
func sseServer(t *testing.T, chunks ...string) (*httptest.Server, *recorded) {
	t.Helper()
	rec := &recorded{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" || r.Method != http.MethodPost {
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusNotFound)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		rec.mu.Lock()
		rec.auth = r.Header.Get("Authorization")
		_ = json.Unmarshal(raw, &rec.body)
		rec.mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		for _, c := range chunks {
			_, _ = fmt.Fprintf(w, "data: %s\n\n", c)
		}
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	t.Cleanup(srv.Close)
	return srv, rec
}

var req = llm.CompletionRequest{Model: "local-small", Messages: []llm.Message{{Role: "user", Content: "hi"}}}

func TestStreamText(t *testing.T) {
	t.Parallel()
	srv, rec := sseServer(t,
		`{"choices":[{"index":0,"delta":{"role":"assistant","content":"Hel"}}]}`,
		`{"choices":[{"index":0,"delta":{"content":"lo"},"finish_reason":"stop"}]}`,
		`{"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":2}}`)
	var got []string
	c, err := llm.NewOpenAICompatible(srv.URL, "k", nil).Stream(context.Background(), req,
		func(d llm.Delta) { got = append(got, d.Text) })
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{"Hel", "lo"}) {
		t.Errorf("deltas = %q", got)
	}
	if c.Message.Content != "Hello" || c.Message.Role != "assistant" {
		t.Errorf("message = %+v", c.Message)
	}
	if c.FinishReason != "stop" {
		t.Errorf("finish = %q", c.FinishReason)
	}
	if c.Usage != (llm.Usage{PromptTokens: 5, CompletionTokens: 2}) {
		t.Errorf("usage = %+v", c.Usage)
	}
	if rec.auth != "Bearer k" || rec.body["model"] != "local-small" || rec.body["stream"] != true {
		t.Errorf("request auth=%q model=%v stream=%v", rec.auth, rec.body["model"], rec.body["stream"])
	}
}

func TestStreamToolCallFragments(t *testing.T) {
	t.Parallel()
	srv, _ := sseServer(t,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"python","arguments":"{\"code\":"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"print(1)\"}"}}]},"finish_reason":"tool_calls"}]}`)
	var frags []string
	c, err := llm.NewOpenAICompatible(srv.URL, "k", nil).Stream(context.Background(), req,
		func(d llm.Delta) { frags = append(frags, d.ArgsFragment) })
	if err != nil {
		t.Fatal(err)
	}
	want := []llm.ToolCall{{ID: "call_1", Name: "python", Arguments: json.RawMessage(`{"code":"print(1)"}`)}}
	if !reflect.DeepEqual(c.Message.ToolCalls, want) {
		t.Errorf("tool calls = %+v", c.Message.ToolCalls)
	}
	if c.FinishReason != "tool_calls" {
		t.Errorf("finish = %q", c.FinishReason)
	}
	if strings.Join(frags, "") != `{"code":"print(1)"}` {
		t.Errorf("arg fragments = %q", frags)
	}
}

// LiteLLM with some providers emits a chunk after the one carrying
// finish_reason (observed: "received content after the finish reason").
// The client must keep accumulating, not fail.
func TestStreamToleratesContentAfterFinishReason(t *testing.T) {
	t.Parallel()
	srv, _ := sseServer(t,
		`{"choices":[{"index":0,"delta":{"content":"a"},"finish_reason":"stop"}]}`,
		`{"choices":[{"index":0,"delta":{"content":"b"}}]}`)
	c, err := llm.NewOpenAICompatible(srv.URL, "k", nil).Stream(context.Background(), req, func(llm.Delta) {})
	if err != nil {
		t.Fatal(err)
	}
	if c.Message.Content != "ab" || c.FinishReason != "stop" {
		t.Errorf("got %q / %q", c.Message.Content, c.FinishReason)
	}
}

func TestStreamHTTPError(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	_, err := llm.NewOpenAICompatible(srv.URL, "k", nil).Stream(context.Background(), req, func(llm.Delta) {})
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "Bearer") {
		t.Fatalf("error leaks credentials: %v", err)
	}
}

func TestStreamMissingDoneIsError(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"partial\"}}]}\n\n")
	}))
	t.Cleanup(srv.Close)
	_, err := llm.NewOpenAICompatible(srv.URL, "k", nil).Stream(context.Background(), req, func(llm.Delta) {})
	if err == nil {
		t.Fatal("a stream cut before [DONE] must be an error, not a short answer")
	}
}

func TestRequestEncodesToolsAndToolMessages(t *testing.T) {
	t.Parallel()
	srv, rec := sseServer(t, `{"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}]}`)
	r := llm.CompletionRequest{
		Model: "m",
		Messages: []llm.Message{
			{Role: "assistant", ToolCalls: []llm.ToolCall{{ID: "call_1", Name: "python", Arguments: json.RawMessage(`{"code":"1"}`)}}},
			{Role: "tool", ToolCallID: "call_1", Content: "ok"},
		},
		Tools: []llm.ToolSpec{{Name: "python", Description: "run python", Parameters: json.RawMessage(`{"type":"object"}`)}},
	}
	if _, err := llm.NewOpenAICompatible(srv.URL, "k", nil).Stream(context.Background(), r, func(llm.Delta) {}); err != nil {
		t.Fatal(err)
	}
	tools := rec.body["tools"].([]any)
	tool := tools[0].(map[string]any)
	fn := tool["function"].(map[string]any)
	if tool["type"] != "function" || fn["name"] != "python" {
		t.Errorf("tools = %v", tools)
	}
	msgs := rec.body["messages"].([]any)
	asst := msgs[0].(map[string]any)
	call := asst["tool_calls"].([]any)[0].(map[string]any)
	if call["function"].(map[string]any)["arguments"] != `{"code":"1"}` {
		t.Errorf("assistant tool_calls arguments must be a JSON string: %v", call)
	}
	if msgs[1].(map[string]any)["tool_call_id"] != "call_1" {
		t.Errorf("tool message = %v", msgs[1])
	}
	opts, _ := rec.body["stream_options"].(map[string]any)
	if opts["include_usage"] != true {
		t.Errorf("stream_options = %v", rec.body["stream_options"])
	}
}

func TestStreamHTTPErrorIsStatusError(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "bad tool name", http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)
	_, err := llm.NewOpenAICompatible(srv.URL, "k", nil).Stream(context.Background(), req, func(llm.Delta) {})
	var se *llm.StatusError
	if !errors.As(err, &se) || se.Code != http.StatusBadRequest {
		t.Fatalf("err = %v, want *llm.StatusError with code 400", err)
	}
	if !se.Permanent() {
		t.Error("400 must be permanent")
	}
	for code, permanent := range map[int]bool{400: true, 401: true, 404: true, 408: false, 429: false, 500: false, 503: false} {
		if got := (&llm.StatusError{Code: code}).Permanent(); got != permanent {
			t.Errorf("Permanent(%d) = %v, want %v", code, got, permanent)
		}
	}
}

// TestStatusErrorCarriesNoResponseBody proves a non-2xx answer never puts
// LiteLLM's response body in the error: a 401 or 403 for a bad per-app key can
// echo the key's last characters or its hash, and other bodies can echo the
// request. Only the status code and its class remain.
func TestStatusErrorCarriesNoResponseBody(t *testing.T) {
	t.Parallel()
	const canary = "sk-CANARY-KEY-TAIL-7f3a hash=CANARYHASH9b2c"
	for _, code := range []int{400, 401, 403, 404, 408, 422, 429, 500, 502, 503} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, `{"error":{"message":"Authentication Error, Invalid proxy server token passed. Received API Key = `+canary+`"}}`, code)
			}))
			t.Cleanup(srv.Close)
			_, err := llm.NewOpenAICompatible(srv.URL, "k", nil).Stream(context.Background(), req, func(llm.Delta) {})
			var se *llm.StatusError
			if !errors.As(err, &se) || se.Code != code {
				t.Fatalf("err = %v, want *llm.StatusError with code %d", err, code)
			}
			for _, part := range []string{"CANARY", "Received API Key", "Authentication Error"} {
				if strings.Contains(err.Error(), part) {
					t.Errorf("error %q carries the response body (%q)", err.Error(), part)
				}
			}
			if !strings.Contains(err.Error(), fmt.Sprint(code)) {
				t.Errorf("error %q lost the status code", err.Error())
			}
		})
	}
}
