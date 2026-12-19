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
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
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
}

// HTTPError is a non-2xx ingress response, with the server's body for
// diagnosis.
type HTTPError struct {
	Status int
	Body   string
}

// Error implements error. The body is the server's error document, which names
// the rejection; it never carries a request payload.
func (e *HTTPError) Error() string {
	return fmt.Sprintf("restatex: ingress returned %d: %s", e.Status, e.Body)
}

// Call invokes one handler and decodes its output into out. An empty key is a
// service or workflow call without a key, which has no key path segment. A nil
// in sends no body, as a handler with no input requires.
func (i *Ingress) Call(ctx context.Context, service, key, handler string, in, out any) error {
	return i.call(ctx, i.handlerPath(service, key, handler), in, out)
}

// Send invokes one handler one-way. The server returns before the handler
// finishes.
func (i *Ingress) Send(ctx context.Context, service, key, handler string, in, out any) error {
	return i.call(ctx, i.handlerPath(service, key, handler)+"/send", in, out)
}

// SendIdempotent invokes one handler one-way with an idempotency key. Restate
// deduplicates retries carrying the same key, so a resent command does not
// start a second delivery.
func (i *Ingress) SendIdempotent(ctx context.Context, service, key, handler, idempotencyKey string, in any) error {
	return i.doWithHeaders(ctx, http.MethodPost, i.handlerPath(service, key, handler)+"/send", in, nil,
		map[string]string{"idempotency-key": idempotencyKey})
}

// CallIdempotent calls a handler with an idempotency key and decodes its
// result. Restate runs one invocation per key (within the service's
// idempotency retention); a repeated call attaches to it and gets its result.
func (i *Ingress) CallIdempotent(ctx context.Context, service, key, handler, idempotencyKey string, in, out any) error {
	return i.doWithHeaders(ctx, http.MethodPost, i.handlerPath(service, key, handler), in, out,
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

func (i *Ingress) doWithHeaders(ctx context.Context, method, path string, in, out any, headers map[string]string) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("restatex: encode request: %w", err)
		}
		body = bytes.NewReader(b)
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
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for name, value := range headers {
		if value != "" {
			req.Header.Set(name, value)
		}
	}

	resp, err := i.client().Do(req)
	if err != nil {
		return fmt.Errorf("restatex: %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		return &HTTPError{Status: resp.StatusCode, Body: string(b)}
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
