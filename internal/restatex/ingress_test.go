package restatex_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// TestIngressPaths pins the ingress URL shapes. They are the wire contract with
// the Restate server: a wrong path is a 404 that looks like a missing service.
func TestIngressPaths(t *testing.T) {
	type request struct {
		method string
		path   string
	}

	got := make(chan request, 3)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- request{method: r.Method, path: r.URL.EscapedPath()}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(srv.Close)

	ing := &restatex.Ingress{BaseURL: srv.URL, HC: srv.Client()}
	ctx := context.Background()

	var out struct {
		OK bool `json:"ok"`
	}
	if err := ing.Call(ctx, "Thread", "acme/s1", "Send", map[string]string{"x": "y"}, &out); err != nil {
		t.Fatalf("Call: %v", err)
	}
	if !out.OK {
		t.Fatal("Call did not decode the response body")
	}
	if err := ing.ResolveAwakeable(ctx, "sign_1abc", map[string]string{"ok": "yes"}); err != nil {
		t.Fatalf("ResolveAwakeable: %v", err)
	}
	if err := ing.WorkflowOutput(ctx, "Run", "r1", &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}

	cases := []request{
		{method: http.MethodPost, path: "/Thread/acme%2Fs1/Send"},
		{method: http.MethodPost, path: "/restate/awakeables/sign_1abc/resolve"},
		{method: http.MethodGet, path: "/restate/workflow/Run/r1/output"},
	}
	for i, want := range cases {
		select {
		case r := <-got:
			if r != want {
				t.Errorf("request %d: got %s %s, want %s %s", i, r.method, r.path, want.method, want.path)
			}
		default:
			t.Fatalf("request %d was not sent", i)
		}
	}
}

// TestIngressCarriesTraceparent proves the default ingress client injects the
// caller's W3C trace context, so Restate can join our trace.
func TestIngressCarriesTraceparent(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	restore := telemetry.InstallTestExporter(exp)
	t.Cleanup(restore)

	var gotTraceparent, gotTracestate string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTraceparent = r.Header.Get("traceparent")
		gotTracestate = r.Header.Get("tracestate")
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(srv.Close)

	ing := &restatex.Ingress{BaseURL: srv.URL}
	ctx, span := otel.Tracer("test").Start(context.Background(), "caller")
	defer span.End()
	if err := ing.Call(ctx, "Thread", "k1", "Send", nil, nil); err != nil {
		t.Fatalf("Call: %v", err)
	}

	parts := strings.Split(gotTraceparent, "-")
	if len(parts) != 4 {
		t.Fatalf("traceparent = %q, want a W3C value", gotTraceparent)
	}
	if want := span.SpanContext().TraceID().String(); parts[1] != want {
		t.Errorf("traceparent trace id = %s, want %s", parts[1], want)
	}
	if gotTracestate != "" {
		t.Errorf("tracestate = %q, want none", gotTracestate)
	}
}

// TestIngressEmptyKey checks the keyless shape: a service or workflow call
// without an object key must not grow an empty path segment.
func TestIngressEmptyKey(t *testing.T) {
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.EscapedPath()
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(srv.Close)

	ing := &restatex.Ingress{BaseURL: srv.URL, HC: srv.Client()}
	if err := ing.Call(context.Background(), "Thread", "", "Send", nil, nil); err != nil {
		t.Fatalf("Call: %v", err)
	}
	if want := "/Thread/Send"; path != want {
		t.Fatalf("path = %q, want %q", path, want)
	}
}

// TestIngressSend checks the one-way shape.
func TestIngressSend(t *testing.T) {
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.EscapedPath()
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(srv.Close)

	ing := &restatex.Ingress{BaseURL: srv.URL, HC: srv.Client()}
	if err := ing.Send(context.Background(), "Thread", "s1", "Ensure", map[string]string{"t": "x"}, nil); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if want := "/Thread/s1/Ensure/send"; path != want {
		t.Fatalf("path = %q, want %q", path, want)
	}
}

// TestIngressHTTPError checks that a non-2xx response is an *HTTPError the
// caller can inspect, not an opaque string.
func TestIngressHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"code":"META0003"}`)
	}))
	t.Cleanup(srv.Close)

	ing := &restatex.Ingress{BaseURL: srv.URL, HC: srv.Client()}
	err := ing.Call(context.Background(), "Thread", "s1", "Ensure", nil, nil)
	var herr *restatex.HTTPError
	if !errors.As(err, &herr) {
		t.Fatalf("err = %v, want *restatex.HTTPError", err)
	}
	if herr.Status != http.StatusConflict {
		t.Errorf("Status = %d, want %d", herr.Status, http.StatusConflict)
	}
	if herr.Debug() != `{"code":"META0003"}` {
		t.Errorf("Debug() = %q", herr.Debug())
	}

	// Debug() is the server's own document, for an operator's local look.
	var raw map[string]any
	if err := json.Unmarshal([]byte(herr.Debug()), &raw); err != nil {
		t.Errorf("Body is not the server's JSON: %v", err)
	}
}

// TestIngressCallIdempotent checks that CallIdempotent posts to the handler
// path (a call, not /send), carries the idempotency key and decodes the
// result.
func TestIngressCallIdempotent(t *testing.T) {
	var path, key string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, key = r.URL.EscapedPath(), r.Header.Get("idempotency-key")
		_, _ = io.WriteString(w, `true`)
	}))
	t.Cleanup(srv.Close)

	ing := &restatex.Ingress{BaseURL: srv.URL, HC: srv.Client()}
	var won bool
	if err := ing.CallIdempotent(context.Background(), "Run", "r1", "Abandon", "abandon:r1", nil, &won); err != nil {
		t.Fatalf("CallIdempotent: %v", err)
	}
	if path != "/Run/r1/Abandon" || key != "abandon:r1" || !won {
		t.Fatalf("path %q, key %q, result %v; want /Run/r1/Abandon, abandon:r1, true", path, key, won)
	}
}

// TestIngressSignsHandlerCalls (R3 Task 16b): with a caller signer, every
// handler call carries an X-Internal-Caller token for "Service/Handler" over the
// exact body sent, and an awakeable resolve carries none.
func TestIngressSignsHandlerCalls(t *testing.T) {
	type seen struct {
		path, token string
		body        []byte
	}
	got := make(chan seen, 5)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- seen{path: r.URL.EscapedPath(), token: r.Header.Get(callerauth.Header), body: b}
		_, _ = io.WriteString(w, `{}`)
	}))
	t.Cleanup(srv.Close)
	signer := callerauthtest.Signer(callerauth.RoleAPIGW)
	ing := &restatex.Ingress{BaseURL: srv.URL, HC: srv.Client(), Caller: signer}
	ctx := context.Background()
	// A gate call: the token's key is the object the input names.
	if err := ing.Call(ctx, "RunSignalsGate", "", "Transition", gateInput{ObjectKey: "tk/run-1"}, nil); err != nil {
		t.Fatalf("Call: %v", err)
	}
	// A keyed call: the token's key is the call's key.
	if err := ing.Call(ctx, "AppControl", "", "Cancel", map[string]string{"x": "y"}, nil); err != nil {
		t.Fatalf("Call: %v", err)
	}
	if err := ing.SendIdempotent(ctx, "ApprovalDelivery", "", "Deliver", "idem", "key"); err != nil {
		t.Fatalf("SendIdempotent: %v", err)
	}
	if err := ing.ResolveAwakeable(ctx, "sign_1abc", map[string]string{"ok": "yes"}); err != nil {
		t.Fatalf("ResolveAwakeable: %v", err)
	}
	reg := callerauthtest.Registry()
	now := time.Now()
	gate := <-got
	if _, o := reg.Check(gate.token, "RunSignalsGate/Transition", "tk/run-1", gate.body, now); o != callerauth.OutcomeOK {
		t.Errorf("gate call token for its input's object: outcome %q, want ok", o)
	}
	if _, o := reg.Check(gate.token, "RunSignalsGate/Transition", "", gate.body, now); o == callerauth.OutcomeOK {
		t.Error("a gate token verified without its object key")
	}
	cancel := <-got
	if _, o := reg.Check(cancel.token, "AppControl/Cancel", "", cancel.body, now); o != callerauth.OutcomeOK {
		t.Errorf("AppControl/Cancel token: outcome %q, want ok", o)
	}
	send := <-got
	if _, o := reg.Check(send.token, "ApprovalDelivery/Deliver", "", send.body, now); o != callerauth.OutcomeInvalid && o != callerauth.OutcomeForbidden {
		t.Errorf("Deliver token outcome %q: the test registry does not list apigw for it", o)
	}
	if _, o := reg.Check(send.token, "RunSignalsGate/Transition", "", send.body, now); o == callerauth.OutcomeOK {
		t.Error("a token signed for ApprovalDelivery/Deliver verified for RunSignalsGate/Transition")
	}
	if resolve := <-got; resolve.token != "" {
		t.Error("an awakeable resolve carried a caller token")
	}

	unsigned := &restatex.Ingress{BaseURL: srv.URL, HC: srv.Client()}
	if err := unsigned.Call(ctx, "RunSignals", "tk/run-1", "Transition", map[string]string{}, nil); err != nil {
		t.Fatalf("unsigned Call: %v", err)
	}
	if c := <-got; c.token != "" {
		t.Error("an ingress without a signer sent a caller token")
	}
}

// gateInput names the key its caller token carries (restatex.CallerKeyed).
type gateInput struct {
	ObjectKey string `json:"object_key"`
}

func (g gateInput) CallerKey() string { return g.ObjectKey }
