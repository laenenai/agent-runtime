package restateadmin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// Proxy bounds.
const (
	// maxRequestBytes bounds a client's request body; the only valid body is
	// {"query_id": "<id>"}.
	maxRequestBytes = 1 << 10
	// maxResponseBytes bounds the admin API's answer passed back.
	maxResponseBytes = 4 << 20
	// upstreamTimeout bounds one admin API call.
	upstreamTimeout = 15 * time.Second
)

// ProxyConfig configures a Proxy.
type ProxyConfig struct {
	// AdminURL is the Restate admin API's base URL. Only the proxy holds it;
	// it is never logged.
	AdminURL string
	// Token, when set, is sent to the admin API as a bearer token. It is
	// never logged.
	Token string
	// Client calls the admin API; nil is a client with upstreamTimeout that
	// never follows a redirect.
	Client *http.Client
	// Logger receives the fixed refusal and upstream-failure lines; nil is
	// slog.Default().
	Logger *slog.Logger
	// Refused counts refusals; the zero value is the counter on the global
	// meter provider.
	Refused *telemetry.QueryProxyRefusedCounter
}

// Proxy forwards the allow-listed admin queries and refuses everything else.
type Proxy struct {
	query   string
	token   string
	client  *http.Client
	log     *slog.Logger
	refused telemetry.QueryProxyRefusedCounter
}

// NewProxy validates cfg and returns a Proxy.
func NewProxy(cfg ProxyConfig) (*Proxy, error) {
	base, err := baseURL("the Restate admin URL", cfg.AdminURL)
	if err != nil {
		return nil, err
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{
			Timeout: upstreamTimeout,
			// A redirect would carry the request (and the credential's
			// purpose) somewhere the operator did not configure.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	refused := telemetry.NewQueryProxyRefusedCounter(nil)
	if cfg.Refused != nil {
		refused = *cfg.Refused
	}
	return &Proxy{query: joinQuery(base), token: cfg.Token, client: client, log: logger, refused: refused}, nil
}

// queryRequest is the only body the proxy accepts.
type queryRequest struct {
	QueryID string `json:"query_id"`
}

// ServeHTTP forwards POST /query {"query_id": <allowed id>} and refuses
// anything else with 403.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		p.refuse(w, r, telemetry.QueryProxyRefusedMethod)
		return
	}
	if r.URL.Path != "/query" || r.URL.RawQuery != "" || r.URL.RawPath != "" {
		p.refuse(w, r, telemetry.QueryProxyRefusedPath)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes+1))
	if err != nil || len(body) > maxRequestBytes {
		p.refuse(w, r, telemetry.QueryProxyRefusedBody)
		return
	}
	var req queryRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		p.refuse(w, r, telemetry.QueryProxyRefusedBody)
		return
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		p.refuse(w, r, telemetry.QueryProxyRefusedBody)
		return
	}
	sql, ok := allowedQueries[req.QueryID]
	if !ok {
		p.refuse(w, r, telemetry.QueryProxyRefusedQueryID)
		return
	}
	answer, status, err := p.forward(r.Context(), sql)
	if err != nil {
		// The error may name the admin address; log only the status.
		p.log.WarnContext(r.Context(), "restate query proxy: upstream failed", "http.response.status_code", status)
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(answer)
}

func (p *Proxy) refuse(w http.ResponseWriter, r *http.Request, reason telemetry.QueryProxyRefusal) {
	p.refused.Add(r.Context(), reason)
	p.log.WarnContext(r.Context(), "restate query proxy: refused", "reason", string(reason))
	http.Error(w, "forbidden", http.StatusForbidden)
}

// forward sends sql to the admin API's POST /query and returns a 200 answer.
func (p *Proxy) forward(ctx context.Context, sql string) ([]byte, int, error) {
	payload, err := json.Marshal(struct {
		Query string `json:"query"`
	}{Query: sql})
	if err != nil {
		return nil, 0, fmt.Errorf("encode: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, upstreamTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.query, bytes.NewReader(payload))
	if err != nil {
		return nil, 0, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	// Restate answers Arrow unless JSON is asked for.
	req.Header.Set("Accept", "application/json")
	if p.token != "" {
		req.Header.Set("Authorization", "Bearer "+p.token)
	}
	res, err := p.client.Do(req)
	if err != nil {
		return nil, 0, errors.New("admin API unreachable")
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, res.StatusCode, errors.New("admin API refused the query")
	}
	answer, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if err != nil {
		return nil, res.StatusCode, errors.New("admin API answer unreadable")
	}
	if len(answer) > maxResponseBytes {
		return nil, res.StatusCode, errors.New("admin API answer too large")
	}
	return answer, res.StatusCode, nil
}
