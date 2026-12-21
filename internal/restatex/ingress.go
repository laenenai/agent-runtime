// Package restatex is the outbound half of the Restate integration: the trusted
// bridge and other processes call services and object handlers through the
// ingress, and complete awakeables through it.
//
// It exists because the Restate Go SDK is for hosting a service, not for
// calling one from a process that is not part of an invocation. The shapes this
// package builds are the ingress's own URL contract, pinned by
// TestIngressPaths: a wrong path is a 404 that reads like a missing service.
//
// Invariant: a non-2xx response is never flattened into a string. Callers must
// be able to tell a retryable 503 from a terminal 409 with errors.As, so every
// failure is an *HTTPError.
package restatex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/laenenai/agent-runtime/internal/callerauth"
)

// requestTimeout bounds one ingress call when the caller's context has no
// shorter deadline. A call that outlives it is a call the server will not
// answer.
const requestTimeout = 2 * time.Minute

// maxErrorBody caps how much of a failing response is kept. The body is for an
// operator reading an error line, not for transport.
const maxErrorBody = 1024

// Ingress calls Restate handlers and completes awakeables through a Restate
// server's ingress.
type Ingress struct {
	// BaseURL is the ingress root, e.g. "http://127.0.0.1:8080".
	BaseURL string
	// HC is the HTTP client; nil means http.DefaultClient.
	HC *http.Client
	// Caller signs every handler call (Call, Send and their idempotent forms)
	// with an X-Internal-Caller token for "Service/Handler" over the exact request
	// body. Nil sends no token, which a handler that requires a signed caller
	// (RunSignals/Transition) refuses. Awakeable and workflow-output requests
	// are never signed.
	Caller *callerauth.Signer
}

// HTTPError is a non-2xx ingress response. Callers branch on Status.
//
// The server's raw body is kept behind Debug() only (R3 Task 16h): a Restate
// error document can name an invocation id (enough to cancel that invocation
// through the ingress) or echo a key, so it never reaches Error(), any fmt
// verb, slog or JSON.
type HTTPError struct {
	Status int
	body   string
}

// NewHTTPError returns an HTTPError with status and the server's raw body.
func NewHTTPError(status int, body string) *HTTPError {
	return &HTTPError{Status: status, body: body}
}

// Error implements error. It names the status only.
func (e *HTTPError) Error() string { return e.render() }

func (e HTTPError) render() string { return "restatex: ingress returned " + strconv.Itoa(e.Status) }

// Format renders the error for every fmt verb, %#v included, so reflection
// never reaches the body.
func (e HTTPError) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, e.render()) }

// LogValue keeps the body out of slog under every handler.
func (e HTTPError) LogValue() slog.Value { return slog.StringValue(e.render()) }

// Debug returns the server's raw response body (at most 1 KiB) for local
// diagnosis. Never log it above DEBUG.
func (e *HTTPError) Debug() string { return e.body }

// Call invokes one handler and decodes its output into out. An empty key is a
// service or workflow call without a key, which has no key path segment. A nil
// in sends no body, as a handler with no input requires.
func (i *Ingress) Call(ctx context.Context, service, key, handler string, in, out any) error {
	return i.doSigned(ctx, i.handlerPath(service, key, handler), callerauth.Audience(service, handler), key, in, out, nil)
}

// Send invokes one handler one-way. The server returns before the handler
// finishes.
func (i *Ingress) Send(ctx context.Context, service, key, handler string, in, out any) error {
	return i.doSigned(ctx, i.handlerPath(service, key, handler)+"/send", callerauth.Audience(service, handler), key, in, out, nil)
}

// SendIdempotent invokes one handler one-way with an idempotency key. Restate
// deduplicates retries carrying the same key, so a resent command does not
// start a second delivery.
func (i *Ingress) SendIdempotent(ctx context.Context, service, key, handler, idempotencyKey string, in any) error {
	return i.doSigned(ctx, i.handlerPath(service, key, handler)+"/send", callerauth.Audience(service, handler), key, in, nil,
		map[string]string{"idempotency-key": idempotencyKey})
}

// CallIdempotent calls a handler with an idempotency key and decodes its
// result. Restate runs one invocation per key (within the service's
// idempotency retention); a repeated call attaches to it and gets its result.
func (i *Ingress) CallIdempotent(ctx context.Context, service, key, handler, idempotencyKey string, in, out any) error {
	return i.doSigned(ctx, i.handlerPath(service, key, handler), callerauth.Audience(service, handler), key, in, out,
		map[string]string{"idempotency-key": idempotencyKey})
}

// ResolveAwakeable completes an awakeable with payload. It is how the bridge
// hands a sandbox result back to the suspended handler that asked for it.
func (i *Ingress) ResolveAwakeable(ctx context.Context, id string, payload any) error {
	return i.call(ctx, "/restate/awakeables/"+url.PathEscape(id)+"/resolve", payload, nil)
}

// WorkflowOutput reads a workflow's finished output.
func (i *Ingress) WorkflowOutput(ctx context.Context, workflow, key string, out any) error {
	path := "/restate/workflow/" + url.PathEscape(workflow) + "/" + url.PathEscape(key) + "/output"
	return i.do(ctx, http.MethodGet, path, nil, out)
}

// handlerPath builds "/{service}/{key}/{handler}", dropping the key segment
// when there is no key.
func (i *Ingress) handlerPath(service, key, handler string) string {
	p := "/" + url.PathEscape(service)
	if key != "" {
		p += "/" + url.PathEscape(key)
	}
	return p + "/" + url.PathEscape(handler)
}

func (i *Ingress) call(ctx context.Context, path string, in, out any) error {
	return i.do(ctx, http.MethodPost, path, in, out)
}

func (i *Ingress) do(ctx context.Context, method, path string, in, out any) error {
	return i.doWithHeaders(ctx, method, path, in, out, nil)
}

// CallerKeyed is an input that names the key its caller token must carry
// when it differs from the call's own key: a gate service, which is unkeyed,
// forwards to the object its input names.
type CallerKeyed interface {
	CallerKey() string
}

// doSigned is a POST to a handler path, carrying a caller token for aud and
// key when the ingress has a signer. The token covers the exact bytes sent.
// An input that is CallerKeyed sets the token's key instead.
func (i *Ingress) doSigned(ctx context.Context, path, aud, key string, in, out any, headers map[string]string) error {
	if i.Caller == nil || !callerauth.ValidAudience(aud) {
		return i.doWithHeaders(ctx, http.MethodPost, path, in, out, headers)
	}
	raw, err := encodeBody(in)
	if err != nil {
		return err
	}
	if keyed, ok := in.(CallerKeyed); ok {
		key = keyed.CallerKey()
	}
	token, err := i.Caller.Sign(aud, key, raw)
	if err != nil {
		return fmt.Errorf("restatex: sign caller token: %w", err)
	}
	all := map[string]string{callerauth.Header: token}
	for k, v := range headers {
		all[k] = v
	}
	return i.doRaw(ctx, http.MethodPost, path, raw, in != nil, out, all)
}

// encodeBody is the JSON body of in; nil sends none.
func encodeBody(in any) ([]byte, error) {
	if in == nil {
		return nil, nil
	}
	b, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("restatex: encode request: %w", err)
	}
	return b, nil
}

func (i *Ingress) doWithHeaders(ctx context.Context, method, path string, in, out any, headers map[string]string) error {
	raw, err := encodeBody(in)
	if err != nil {
		return err
	}
	return i.doRaw(ctx, method, path, raw, in != nil, out, headers)
}

func (i *Ingress) doRaw(ctx context.Context, method, path string, raw []byte, hasBody bool, out any, headers map[string]string) error {
	var body io.Reader
	if hasBody {
		body = bytes.NewReader(raw)
	}

	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, requestTimeout)
		defer cancel()
	}

	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(i.BaseURL, "/")+path, body)
	if err != nil {
		return fmt.Errorf("restatex: build request: %w", err)
	}
	if hasBody {
		req.Header.Set("Content-Type", "application/json")
	}
	for name, value := range headers {
		if value != "" {
			req.Header.Set(name, value)
		}
	}

	resp, err := i.client().Do(req)
	if err != nil {
		// Neither the URL nor the path is named: a path can carry an
		// awakeable id (which embeds an invocation id), a run id or a tenant
		// key. The url.Error is unwrapped for the same reason; its cause
		// (a dial failure, a deadline) is kept for errors.Is.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return fmt.Errorf("restatex: %s request failed: %w", method, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		return &HTTPError{Status: resp.StatusCode, body: string(b)}
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBody))
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("restatex: decode response: %w", err)
	}
	return nil
}

// defaultClient injects trace context into every ingress call. It resolves the
// global tracer at request time, so it is correct whether or not Setup has run.
var defaultClient = &http.Client{Transport: otelhttp.NewTransport(http.DefaultTransport)}

func (i *Ingress) client() *http.Client {
	if i.HC != nil {
		return i.HC
	}
	return defaultClient
}
