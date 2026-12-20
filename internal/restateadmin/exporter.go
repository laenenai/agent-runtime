package restateadmin

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// Exporter defaults and bounds.
const (
	// DefaultInterval is the exporter's poll period.
	DefaultInterval = 60 * time.Second
	// scrapeTimeout bounds one scrape.
	scrapeTimeout = 20 * time.Second
	// maxRows bounds the rows one answer may hold: one per paused handler,
	// so far more than any real answer.
	maxRows = 10_000
)

// ExporterConfig configures an Exporter.
type ExporterConfig struct {
	// ProxyURL is the restate-query-proxy's base URL. It is the only address
	// the exporter knows. Plain http only to a loopback host; otherwise https.
	ProxyURL string
	// CAFile holds the CA certificate(s) the exporter verifies the proxy's
	// TLS certificate against; required for an https ProxyURL.
	CAFile string
	// Token is the client token the proxy requires, sent as a bearer token.
	// Required; never logged.
	Token string
	// Interval is the poll period; zero is DefaultInterval.
	Interval time.Duration
	// Known bounds the service and handler labels; an empty set is
	// restatex.RegisteredHandlers().
	Known restatex.HandlerSet
	// Client calls the proxy; nil is a client with scrapeTimeout, its own
	// transport that ignores HTTP(S)_PROXY, and no redirects.
	Client *http.Client
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// Logger receives the fixed scrape-failure line; nil is slog.Default().
	Logger *slog.Logger
	// Failures counts failed scrapes; nil is the counter on the global meter
	// provider.
	Failures *telemetry.RestateScrapeFailuresCounter
}

// Exporter polls the proxy for the paused invocations per handler and keeps
// the last reading for the gauges.
type Exporter struct {
	query    string
	token    string
	failures telemetry.RestateScrapeFailuresCounter
	interval time.Duration
	known    restatex.HandlerSet
	client   *http.Client
	now      func() time.Time
	log      *slog.Logger

	mu      sync.Mutex
	paused  map[telemetry.RestateHandler]int64
	up      bool
	lastOK  time.Time
	started time.Time
}

// NewExporter validates cfg and returns an Exporter.
func NewExporter(cfg ExporterConfig) (*Exporter, error) {
	base, err := baseURL("the restate query proxy URL", cfg.ProxyURL)
	if err != nil {
		return nil, err
	}
	if cfg.Token == "" {
		return nil, fmt.Errorf("%w: the restate query proxy token is required", ErrInvalidConfig)
	}
	if cfg.Interval < 0 {
		return nil, fmt.Errorf("%w: the scrape interval must be positive", ErrInvalidConfig)
	}
	interval := cfg.Interval
	if interval == 0 {
		interval = DefaultInterval
	}
	known := cfg.Known
	if len(known.Pairs()) == 0 {
		known = restatex.RegisteredHandlers()
	}
	var tlsCfg *tls.Config
	switch {
	case base.Scheme == "https":
		if cfg.CAFile == "" {
			return nil, fmt.Errorf("%w: an https restate query proxy URL needs a CA file", ErrInvalidConfig)
		}
		if tlsCfg, err = clientTLSConfig(cfg.CAFile); err != nil {
			return nil, err
		}
	case !IsLoopbackHost(base.Hostname()):
		return nil, fmt.Errorf("%w: plain http to the restate query proxy is allowed on loopback only; use https", ErrInvalidConfig)
	}
	client := cfg.Client
	if client == nil {
		client = newHTTPClient(scrapeTimeout, tlsCfg)
	}
	failures := telemetry.NewRestateScrapeFailuresCounter(nil)
	if cfg.Failures != nil {
		failures = *cfg.Failures
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Exporter{
		query:    joinQuery(base),
		token:    cfg.Token,
		failures: failures,
		interval: interval,
		known:    known,
		client:   client,
		now:      now,
		log:      logger,
		started:  now(),
	}, nil
}

// Snapshot returns the gauges' current reading: the last successful scrape's
// values (stale while scrapes fail), whether the last scrape succeeded, and
// the seconds since the last success (or since the exporter started).
func (e *Exporter) Snapshot() telemetry.RestateSnapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	paused := make(map[telemetry.RestateHandler]int64, len(e.paused))
	for k, v := range e.paused {
		paused[k] = v
	}
	since := e.lastOK
	if since.IsZero() {
		since = e.started
	}
	age := e.now().Sub(since).Seconds()
	if age < 0 {
		age = 0
	}
	return telemetry.RestateSnapshot{Paused: paused, Up: e.up, ScrapeAge: age}
}

// Run scrapes at once and then every interval until ctx ends. A failed scrape
// is logged and shows on the gauges; it never stops the loop.
func (e *Exporter) Run(ctx context.Context) {
	ticker := time.NewTicker(e.interval)
	defer ticker.Stop()
	for {
		_ = e.Scrape(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// The bounded reasons of a failed scrape, for its log line and counter.
const (
	failRequest   = telemetry.RestateScrapeRequest
	failStatus    = telemetry.RestateScrapeStatus
	failForbidden = telemetry.RestateScrapeForbidden
	failDecode    = telemetry.RestateScrapeDecode
)

// Scrape asks the proxy once. On success it replaces the values: every known
// handler at 0, then each row's count under its bounded labels. On failure it
// sets up to 0 and keeps the last values.
func (e *Exporter) Scrape(ctx context.Context) error {
	paused, reason, err := e.fetch(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()
	if err != nil {
		e.up = false
		e.failures.Add(ctx, reason)
		e.log.WarnContext(ctx, "restate exporter: scrape failed", "reason", string(reason))
		return err
	}
	e.paused = paused
	e.up = true
	e.lastOK = e.now()
	return nil
}

func (e *Exporter) fetch(ctx context.Context) (map[telemetry.RestateHandler]int64, telemetry.RestateScrapeFailure, error) {
	ctx, cancel := context.WithTimeout(ctx, scrapeTimeout)
	defer cancel()
	body, err := json.Marshal(queryRequest{QueryID: QueryPausedInvocations})
	if err != nil {
		return nil, failRequest, fmt.Errorf("restateadmin: encode: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.query, bytes.NewReader(body))
	if err != nil {
		return nil, failRequest, fmt.Errorf("restateadmin: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+e.token)
	res, err := e.client.Do(req)
	if err != nil {
		return nil, failRequest, errors.New("restateadmin: query proxy unreachable")
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode == http.StatusForbidden {
		return nil, failForbidden, errors.New("restateadmin: query proxy refused the exporter (check the token)")
	}
	if res.StatusCode != http.StatusOK {
		return nil, failStatus, fmt.Errorf("restateadmin: query proxy answered %d", res.StatusCode)
	}
	var answer struct {
		Rows []map[string]json.RawMessage `json:"rows"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, maxResponseBytes)).Decode(&answer); err != nil {
		return nil, failDecode, errors.New("restateadmin: query answer is not JSON rows")
	}
	if len(answer.Rows) > maxRows {
		return nil, failDecode, errors.New("restateadmin: query answer has too many rows")
	}
	paused := make(map[telemetry.RestateHandler]int64, len(e.known.Pairs())+1)
	for _, pair := range e.known.Pairs() {
		svc, h, _ := strings.Cut(pair, "/")
		paused[telemetry.RestateHandler{Service: svc, Handler: h}] = 0
	}
	for _, row := range answer.Rows {
		var svc, h string
		if json.Unmarshal(row["target_service_name"], &svc) != nil || json.Unmarshal(row["target_handler_name"], &h) != nil {
			return nil, failDecode, errors.New("restateadmin: query row has no service or handler")
		}
		n, err := count(row["paused"])
		if err != nil {
			return nil, failDecode, err
		}
		svc, h = e.known.Labels(svc, h)
		paused[telemetry.RestateHandler{Service: svc, Handler: h}] += n
	}
	return paused, "", nil
}

// count reads a row's count, a JSON number or a decimal string, never
// negative.
func count(raw json.RawMessage) (int64, error) {
	var n int64
	if err := json.Unmarshal(raw, &n); err != nil {
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return 0, errors.New("restateadmin: query row count is not a number")
		}
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, errors.New("restateadmin: query row count is not a number")
		}
		n = v
	}
	if n < 0 {
		return 0, errors.New("restateadmin: query row count is negative")
	}
	return n, nil
}
