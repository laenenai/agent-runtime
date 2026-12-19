package runsignals

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"connectrpc.com/connect"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	agentsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/agents/v1"
	"github.com/laenenai/agent-runtime/sdk/go/gen/app/agents/v1/v1connect"
)

// AttemptTimeout bounds one ReportRunSignal attempt: at most a third of any
// caller's 10 s budget (§17).
const AttemptTimeout = 3 * time.Second

// Client sends one ReportRunSignal request to an app's signals endpoint with
// the attempt's call token, and returns the app's answer (ResultAccepted,
// ResultDuplicate or ResultStale). Any other outcome is an error.
type Client interface {
	ReportRunSignal(ctx context.Context, endpoint, callToken string, req *agentsv1.ReportRunSignalRequest) (string, error)
}

// HTTPClient is the Connect client of app.agents.v1.RunSignals. The token
// travels only in the Authorization header; a refusal never carries the body
// back into an error.
type HTTPClient struct {
	HTTP *http.Client
}

// ReportRunSignal implements Client with a 3 s timeout. The endpoint must be
// https, or plain http to a loopback host (the rule the app client applies):
// a public plain-http endpoint would expose the call token and the body.
func (c HTTPClient) ReportRunSignal(ctx context.Context, endpoint, callToken string, req *agentsv1.ReportRunSignalRequest) (string, error) {
	endpoint = strings.TrimRight(endpoint, "/")
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || !secureEndpoint(u) {
		return "", errors.New("run signals: endpoint must be https, or http to a loopback host")
	}
	if callToken == "" {
		return "", errors.New("run signals: no call token")
	}
	httpc := c.HTTP
	if httpc == nil {
		httpc = defaultHTTPClient
	}
	ctx, cancel := context.WithTimeout(ctx, AttemptTimeout)
	defer cancel()
	client := v1connect.NewRunSignalsClient(httpc, endpoint)
	r := connect.NewRequest(req)
	r.Header().Set("Authorization", "Bearer "+callToken)
	res, err := client.ReportRunSignal(ctx, r)
	if err != nil {
		return "", errors.New("run signals: the app did not acknowledge the signal")
	}
	switch res.Msg.GetResult() {
	case agentsv1.ReportRunSignalResponse_RESULT_ACCEPTED:
		return ResultAccepted, nil
	case agentsv1.ReportRunSignalResponse_RESULT_DUPLICATE:
		return ResultDuplicate, nil
	case agentsv1.ReportRunSignalResponse_RESULT_STALE:
		return ResultStale, nil
	default:
		return "", errors.New("run signals: the app answered no result")
	}
}

// defaultHTTPClient traces the call and strips tracestate before the request
// leaves the process: traceparent crosses the app boundary, tracestate never
// does.
var defaultHTTPClient = &http.Client{Transport: otelhttp.NewTransport(withoutTracestate{next: http.DefaultTransport},
	otelhttp.WithSpanNameFormatter(func(string, *http.Request) string { return "app.call" }))}

type withoutTracestate struct {
	next http.RoundTripper
}

func (t withoutTracestate) RoundTrip(r *http.Request) (*http.Response, error) {
	r.Header.Del("tracestate")
	return t.next.RoundTrip(r)
}

func secureEndpoint(u *url.URL) bool {
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	switch strings.ToLower(u.Hostname()) {
	case "127.0.0.1", "::1", "localhost":
		return true
	default:
		return false
	}
}
