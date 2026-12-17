// Package kinclient calls Kin's Connect API on behalf of one run.
//
// Every call carries a runtime call token (README §2.5) and Kin decides the
// answer live (README §2.10). The client never logs or returns the token, and a
// refusal is mapped to the module's sentinel rather than to a value from the
// response.
package kinclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

// ErrThreadEnded reports that Kin no longer holds the thread: GetThreadSettings
// answered not_found (README §2.10). No further run may start on it.
var ErrThreadEnded = errors.New("kinclient: thread ended")

const (
	callTimeout        = 10 * time.Second
	maxResponseBytes   = 64 << 10
	threadSettingsPath = "/kin.threads.v1.ThreadSettingsDelivery/GetThreadSettings"
)

// threadIDRE is the request's declared bound (thread_settings.proto).
var threadIDRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// Client calls one Kin endpoint. It is safe for concurrent use.
type Client struct {
	endpoint string
	httpc    *http.Client
}

// New returns a client for endpoint, which is the base URL of Kin's
// service-caller listener. It refuses anything but https, or plain http to a
// loopback host, the same rule the Kin JWKS registry applies: a public
// plain-http endpoint would let anyone on the path read the call token. A nil
// httpc uses a client with no additional configuration; every request still
// carries its own ten-second deadline.
func New(endpoint string, httpc *http.Client) (*Client, error) {
	endpoint = strings.TrimRight(endpoint, "/")
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || !secureEndpoint(u) {
		return nil, errors.New("kinclient: endpoint must be https, or http to a loopback host")
	}
	if httpc == nil {
		httpc = &http.Client{Transport: otelhttp.NewTransport(withoutTracestate{next: http.DefaultTransport},
			otelhttp.WithSpanNameFormatter(func(string, *http.Request) string { return "kin.call" }))}
	}
	return &Client{endpoint: endpoint, httpc: httpc}, nil
}

// withoutTracestate strips the W3C tracestate header after the telemetry
// transport injected trace context but before the request leaves the process.
// traceparent crosses the Kin boundary; tracestate never does.
type withoutTracestate struct {
	next http.RoundTripper
}

func (t withoutTracestate) RoundTrip(r *http.Request) (*http.Response, error) {
	r.Header.Del("tracestate")
	return t.next.RoundTrip(r)
}

// secureEndpoint reports whether a request to u protects the call token in
// transit. Plain http to a loopback host is allowed for tests and the dev
// issuer; anywhere else it would expose the token to every hop.
func secureEndpoint(u *url.URL) bool {
	if u.Scheme == "https" {
		return true
	}
	return u.Scheme == "http" && isLoopbackHost(u.Hostname())
}

// isLoopbackHost is the same set kinauth accepts for a plain-http JWKS URL.
func isLoopbackHost(host string) bool {
	switch strings.ToLower(host) {
	case "127.0.0.1", "::1", "localhost":
		return true
	default:
		return false
	}
}

// GetThreadSettings fetches the thread's current signed settings document
// (README §2.8) and returns the compact JWS exactly as Kin served it. The
// returned document is unverified: the caller must pass it through
// Registry.VerifySettings before trusting any value in it. The call is a POST
// with the call token as a Bearer credential; nothing travels in the URL. A
// not_found answer is ErrThreadEnded.
func (c *Client) GetThreadSettings(ctx context.Context, callToken, thread string) (string, error) {
	if c == nil || c.endpoint == "" {
		return "", errors.New("kinclient: no endpoint configured")
	}
	if callToken == "" {
		return "", errors.New("kinclient: no call token")
	}
	if !threadIDRE.MatchString(thread) {
		return "", errors.New("kinclient: invalid thread id")
	}

	body, err := json.Marshal(struct {
		ThreadID string `json:"thread_id"`
	}{ThreadID: thread})
	if err != nil {
		return "", fmt.Errorf("kinclient: marshal request: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.endpoint+threadSettingsPath, bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("kinclient: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+callToken)

	res, err := c.httpc.Do(req)
	if err != nil {
		return "", fmt.Errorf("kinclient: get thread settings: %w", err)
	}
	defer func() { _ = res.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if err != nil {
		return "", fmt.Errorf("kinclient: read thread settings: %w", err)
	}
	if len(data) > maxResponseBytes {
		return "", errors.New("kinclient: thread settings response exceeds the size limit")
	}
	if res.StatusCode != http.StatusOK {
		if res.StatusCode == http.StatusNotFound || connectCode(data) == "not_found" {
			return "", ErrThreadEnded
		}
		return "", fmt.Errorf("kinclient: get thread settings: status %d", res.StatusCode)
	}

	var out struct {
		Settings string `json:"settings"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", fmt.Errorf("kinclient: decode thread settings: %w", err)
	}
	if out.Settings == "" {
		return "", errors.New("kinclient: Kin returned an empty settings document")
	}
	return out.Settings, nil
}

// connectCode reads the Connect error code from a refusal body. The body holds
// a code and a message, never the settings document.
func connectCode(data []byte) string {
	var e struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(data, &e); err != nil {
		return ""
	}
	return e.Code
}
