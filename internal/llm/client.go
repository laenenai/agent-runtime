package llm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

const (
	completionsPath = "/v1/chat/completions"
	maxSSELine      = 1 << 20 // one SSE data line; tool arguments can be large
	maxErrorExcerpt = 512
)

// StatusError is a non-2xx response from the endpoint. It carries the status
// code only, never the response body: LiteLLM's answer to a refused key (401,
// 403) can echo the key's last characters and its hash, and other error bodies
// can echo the request. The error is journaled and can reach run events.
type StatusError struct {
	Code int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("llm: status %d (%s)", e.Code, statusClass(e.Code))
}

// statusClass names a status by its class, a fixed string per code range.
func statusClass(code int) string {
	switch {
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return "authentication refused"
	case code == http.StatusRequestTimeout:
		return "timeout"
	case code == http.StatusTooManyRequests:
		return "rate limited"
	case code >= 400 && code < 500:
		return "request refused"
	case code >= 500:
		return "upstream error"
	default:
		return "unexpected status"
	}
}

// Permanent reports whether retrying the same request cannot succeed: a 4xx
// other than 408 (timeout) and 429 (rate limit) means the request itself is
// wrong, e.g. an invalid tool name.
func (e *StatusError) Permanent() bool {
	return e.Code >= 400 && e.Code < 500 && e.Code != 408 && e.Code != 429
}

// ErrTruncatedStream is returned when the stream ends without "[DONE]": a
// partial answer must not be mistaken for a complete one.
var ErrTruncatedStream = errors.New("llm: stream ended before [DONE]")

type openAICompatible struct {
	baseURL string
	apiKey  string
	hc      *http.Client
}

// llmSpanModelKey carries the request's model alias from Stream to the
// instrumented round trip, which sets it on the llm.chat span.
type llmSpanModelKey struct{}

// usageTransport is the base of the otelhttp transport, so the request context
// it sees carries the llm.chat span. It tags that span with the request model
// and wraps the response body so the token usage is set on the span as the
// usage chunk streams past: otelhttp ends the span when the body reaches EOF,
// which is before the caller has parsed the last chunk.
type usageTransport struct{ base http.RoundTripper }

func (t usageTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	span := trace.SpanFromContext(req.Context())
	if model, ok := req.Context().Value(llmSpanModelKey{}).(string); ok {
		span.SetAttributes(attribute.String("gen_ai.request.model", model))
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil || resp.Body == nil || !span.IsRecording() {
		return resp, err
	}
	resp.Body = &usageSniffer{ReadCloser: resp.Body, span: span}
	return resp, nil
}

// usageSniffer watches SSE lines for the usage chunk and copies its token
// counts onto the span. Only the current line is buffered, bounded by
// maxSSELine; nothing of the content is kept or exported.
type usageSniffer struct {
	io.ReadCloser
	span trace.Span
	line []byte
	skip bool
}

func (s *usageSniffer) Read(p []byte) (int, error) {
	n, err := s.ReadCloser.Read(p)
	for _, b := range p[:n] {
		if b != '\n' {
			if !s.skip {
				if len(s.line) >= maxSSELine {
					s.line, s.skip = s.line[:0], true
				} else {
					s.line = append(s.line, b)
				}
			}
			continue
		}
		if !s.skip {
			s.observe(s.line)
		}
		s.line, s.skip = s.line[:0], false
	}
	return n, err
}

func (s *usageSniffer) observe(line []byte) {
	data, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("data:"))
	if !ok || !bytes.Contains(data, []byte(`"usage"`)) {
		return
	}
	var chunk wireChunk
	if json.Unmarshal(bytes.TrimSpace(data), &chunk) != nil || chunk.Usage == nil {
		return
	}
	s.span.SetAttributes(
		attribute.Int("gen_ai.usage.input_tokens", chunk.Usage.PromptTokens),
		attribute.Int("gen_ai.usage.output_tokens", chunk.Usage.CompletionTokens),
	)
}

// NewOpenAICompatible returns a Client for an OpenAI-compatible endpoint
// such as LiteLLM. baseURL is the server root (without /v1). A nil hc uses
// http.DefaultClient; callers bound each call with ctx. Every request carries
// a traceparent and is exported as the llm.chat client span.
func NewOpenAICompatible(baseURL, apiKey string, hc *http.Client) Client {
	if hc == nil {
		hc = http.DefaultClient
	}
	// Clone the caller's client so wrapping its transport does not change a
	// shared one.
	client := *hc
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	client.Transport = otelhttp.NewTransport(usageTransport{base: base},
		otelhttp.WithSpanNameFormatter(func(string, *http.Request) string { return "llm.chat" }))
	return &openAICompatible{baseURL: strings.TrimRight(baseURL, "/"), apiKey: apiKey, hc: &client}
}

// Wire types for the OpenAI chat completions API.
type (
	wireRequest struct {
		Model         string        `json:"model"`
		Messages      []wireMessage `json:"messages"`
		Tools         []wireTool    `json:"tools,omitempty"`
		Stream        bool          `json:"stream"`
		StreamOptions struct {
			IncludeUsage bool `json:"include_usage"`
		} `json:"stream_options"`
		// Metadata is LiteLLM's chat-completions metadata object. The dev
		// stack's LiteLLM version accepts `metadata` on /v1/chat/completions
		// and stores it in SpendLogs; it must carry exactly app and tenancy.
		Metadata wireMetadata `json:"metadata"`
	}
	wireMetadata struct {
		App     string `json:"app"`
		Tenancy string `json:"tenancy"`
	}
	wireMessage struct {
		Role       string         `json:"role"`
		Content    string         `json:"content"`
		ToolCalls  []wireToolCall `json:"tool_calls,omitempty"`
		ToolCallID string         `json:"tool_call_id,omitempty"`
	}
	wireTool struct {
		Type     string       `json:"type"`
		Function wireFunction `json:"function"`
	}
	wireFunction struct {
		Name        string          `json:"name"`
		Description string          `json:"description,omitempty"`
		Parameters  json.RawMessage `json:"parameters,omitempty"`
	}
	wireToolCall struct {
		Index    *int   `json:"index,omitempty"`
		ID       string `json:"id,omitempty"`
		Type     string `json:"type,omitempty"`
		Function struct {
			Name      string `json:"name,omitempty"`
			Arguments string `json:"arguments"`
		} `json:"function"`
	}
	wireChunk struct {
		Choices []struct {
			Index int `json:"index"`
			Delta struct {
				Role      string         `json:"role"`
				Content   string         `json:"content"`
				ToolCalls []wireToolCall `json:"tool_calls"`
			} `json:"delta"`
			FinishReason *string `json:"finish_reason"`
		} `json:"choices"`
		Usage *struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
)

func encodeRequest(req CompletionRequest) ([]byte, error) {
	w := wireRequest{
		Model:    req.Model,
		Stream:   true,
		Metadata: wireMetadata{App: req.Metadata.App, Tenancy: req.Metadata.Tenancy},
	}
	w.StreamOptions.IncludeUsage = true
	for _, m := range req.Messages {
		wm := wireMessage{Role: m.Role, Content: m.Content, ToolCallID: m.ToolCallID}
		for _, tc := range m.ToolCalls {
			var call wireToolCall
			call.ID, call.Type = tc.ID, "function"
			call.Function.Name = tc.Name
			call.Function.Arguments = string(tc.Arguments) // the API wants a JSON string
			wm.ToolCalls = append(wm.ToolCalls, call)
		}
		w.Messages = append(w.Messages, wm)
	}
	for _, t := range req.Tools {
		w.Tools = append(w.Tools, wireTool{Type: "function", Function: wireFunction(t)})
	}
	return json.Marshal(w)
}

func (c *openAICompatible) Stream(ctx context.Context, req CompletionRequest, onDelta func(Delta)) (Completion, error) {
	body, err := encodeRequest(req)
	if err != nil {
		return Completion{}, fmt.Errorf("llm: encode request: %w", err)
	}
	ctx = context.WithValue(ctx, llmSpanModelKey{}, req.Model)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+completionsPath, bytes.NewReader(body))
	if err != nil {
		return Completion{}, fmt.Errorf("llm: build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "text/event-stream")
	apiKey := c.apiKey
	if req.APIKey != "" {
		apiKey = req.APIKey
	}
	httpReq.Header.Set("Authorization", "Bearer "+apiKey)

	resp, err := c.hc.Do(httpReq)
	if err != nil {
		return Completion{}, fmt.Errorf("llm: request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		// Drain a bounded amount so the connection can be reused; the body is
		// never kept (see StatusError).
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorExcerpt))
		return Completion{}, &StatusError{Code: resp.StatusCode}
	}
	return accumulate(resp.Body, onDelta)
}

// accumulate reads the SSE stream until "data: [DONE]".
//
// It deliberately keeps accumulating after a chunk carrying finish_reason:
// LiteLLM with some providers sends further content after it, and dropping
// that content would silently truncate the answer.
func accumulate(r io.Reader, onDelta func(Delta)) (Completion, error) {
	var (
		out   Completion
		text  strings.Builder
		calls = map[int]*ToolCall{}
		args  = map[int]*strings.Builder{}
	)
	out.Message.Role = "assistant"

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), maxSSELine)
	for sc.Scan() {
		line := sc.Text()
		data, ok := strings.CutPrefix(line, "data:")
		if !ok {
			continue // comments, event names, blank separators
		}
		data = strings.TrimSpace(data)
		if data == "[DONE]" {
			out.Message.Content = text.String()
			out.Message.ToolCalls = collectCalls(calls, args)
			return out, nil
		}
		var chunk wireChunk
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			return Completion{}, fmt.Errorf("llm: decode chunk: %w", err)
		}
		if chunk.Usage != nil {
			out.Usage = Usage{PromptTokens: chunk.Usage.PromptTokens, CompletionTokens: chunk.Usage.CompletionTokens}
		}
		for _, ch := range chunk.Choices {
			if ch.Index != 0 {
				continue // only the first choice is requested
			}
			if ch.Delta.Content != "" {
				text.WriteString(ch.Delta.Content)
				onDelta(Delta{Text: ch.Delta.Content})
			}
			for _, tc := range ch.Delta.ToolCalls {
				idx := 0
				if tc.Index != nil {
					idx = *tc.Index
				}
				call, ok := calls[idx]
				if !ok {
					call = &ToolCall{}
					calls[idx] = call
					args[idx] = &strings.Builder{}
				}
				if tc.ID != "" {
					call.ID = tc.ID
				}
				if tc.Function.Name != "" {
					call.Name = tc.Function.Name
				}
				_, _ = args[idx].WriteString(tc.Function.Arguments) // strings.Builder never fails
				onDelta(Delta{ToolCallIndex: idx, ToolCallID: tc.ID, ToolName: tc.Function.Name, ArgsFragment: tc.Function.Arguments})
			}
			if ch.FinishReason != nil && *ch.FinishReason != "" && out.FinishReason == "" {
				out.FinishReason = *ch.FinishReason
			}
		}
	}
	if err := sc.Err(); err != nil {
		return Completion{}, fmt.Errorf("llm: read stream: %w", err)
	}
	return Completion{}, ErrTruncatedStream
}

func collectCalls(calls map[int]*ToolCall, args map[int]*strings.Builder) []ToolCall {
	if len(calls) == 0 {
		return nil
	}
	idx := make([]int, 0, len(calls))
	for i := range calls {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	out := make([]ToolCall, 0, len(idx))
	for _, i := range idx {
		c := *calls[i]
		c.Arguments = json.RawMessage(args[i].String())
		out = append(out, c)
	}
	return out
}
