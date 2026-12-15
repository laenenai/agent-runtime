// Package fx implements FxService against the European Central Bank
// reference rates published through Frankfurter.
//
// The rates are reference rates, not tradable quotes: one daily fixing, no
// crypto, no intraday. Every upstream error is reduced to a short Connect
// reason; the upstream body never reaches a caller.
package fx

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1/toolsv1mcp"
	"github.com/laenenai/agent-runtime/internal/toolsd/upstream"
)

// Clock is the package's view of time. Tests give it a fixed publication time.
type Clock interface {
	Now() time.Time
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// Config configures the service. A zero HTTP means the shared 5-second client;
// a zero Clock means the system clock.
type Config struct {
	BaseURL string
	HTTP    *http.Client
	Clock   Clock
}

// Service is the FxService implementation. Currencies and rates are cached in
// memory: the currency list until the process ends and one rate observation
// until the next 16:00 CET publication.
type Service struct {
	baseURL string
	http    *http.Client
	clock   Clock

	mu         sync.Mutex
	currencies map[string]string
	cache      map[string]cachedRates
}

type cachedRates struct {
	data  latestResponse
	until time.Time
}

// latestResponse is the part of Frankfurter's answer the tools use.
type latestResponse struct {
	Amount float64            `json:"amount"`
	Base   string             `json:"base"`
	Date   string             `json:"date"`
	Rates  map[string]float64 `json:"rates"`
}

var currencyCode = regexp.MustCompile(`^[A-Z]{3}$`)

// New builds the service. The base URL must be an absolute http or https URL.
func New(cfg Config) (*Service, error) {
	base, err := parseBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	hc := cfg.HTTP
	if hc == nil {
		hc = upstream.Client()
	}
	clock := cfg.Clock
	if clock == nil {
		clock = systemClock{}
	}
	return &Service{
		baseURL: base,
		http:    hc,
		clock:   clock,
		cache:   make(map[string]cachedRates),
	}, nil
}

// Convert implements FxService.Convert.
func (s *Service) Convert(ctx context.Context, req *connect.Request[v1.ConvertRequest]) (*connect.Response[v1.ConvertResponse], error) {
	msg := req.Msg
	if math.IsNaN(msg.GetAmount()) || math.IsInf(msg.GetAmount(), 0) {
		return nil, invalid("amount must be finite")
	}
	from, err := s.checkedCurrency(ctx, msg.GetFrom())
	if err != nil {
		return nil, err
	}
	to, err := s.checkedCurrency(ctx, msg.GetTo())
	if err != nil {
		return nil, err
	}
	date, err := normalizeDate(msg.GetDate())
	if err != nil {
		return nil, err
	}
	if from == to {
		if date == "" {
			date = s.clock.Now().UTC().Format("2006-01-02")
		}
		return connect.NewResponse(&v1.ConvertResponse{
			Amount: round2(msg.GetAmount()),
			From:   from,
			To:     to,
			Rate:   1,
			Date:   date,
		}), nil
	}

	obs, err := s.observation(ctx, from, date, []string{to})
	if err != nil {
		return nil, err
	}
	rate, ok := obs.Rates[to]
	if !ok || rate <= 0 {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no reference rate for that pair and date"))
	}
	return connect.NewResponse(&v1.ConvertResponse{
		Amount: round2(msg.GetAmount() * rate),
		From:   from,
		To:     to,
		Rate:   rate,
		Date:   obs.Date,
	}), nil
}

// Rates implements FxService.Rates.
func (s *Service) Rates(ctx context.Context, req *connect.Request[v1.RatesRequest]) (*connect.Response[v1.RatesResponse], error) {
	base, err := s.checkedCurrency(ctx, req.Msg.GetBase())
	if err != nil {
		return nil, err
	}
	date, err := normalizeDate(req.Msg.GetDate())
	if err != nil {
		return nil, err
	}
	symbols := make([]string, 0, len(req.Msg.GetSymbols()))
	for _, symbol := range req.Msg.GetSymbols() {
		code, err := s.checkedCurrency(ctx, symbol)
		if err != nil {
			return nil, err
		}
		if code != base {
			symbols = append(symbols, code)
		}
	}
	obs, err := s.observation(ctx, base, date, symbols)
	if err != nil {
		return nil, err
	}
	rates := make([]*v1.FxRate, 0, len(obs.Rates))
	for currency, rate := range obs.Rates {
		rates = append(rates, &v1.FxRate{Currency: currency, Rate: rate})
	}
	sort.Slice(rates, func(i, j int) bool { return rates[i].Currency < rates[j].Currency })
	return connect.NewResponse(&v1.RatesResponse{
		Base:  base,
		Date:  obs.Date,
		Rates: rates,
	}), nil
}

// checkedCurrency normalizes and validates one ISO 4217 code against the
// upstream's own list. A code that is not there is refused before any rate
// request is made.
func (s *Service) checkedCurrency(ctx context.Context, raw string) (string, error) {
	code := strings.ToUpper(strings.TrimSpace(raw))
	if !currencyCode.MatchString(code) {
		return "", invalid("currency must be a three-letter ISO 4217 code")
	}
	currencies, err := s.currencyList(ctx)
	if err != nil {
		return "", err
	}
	if _, ok := currencies[code]; !ok {
		return "", invalid(fmt.Sprintf("unknown currency %q", code))
	}
	return code, nil
}

func (s *Service) currencyList(ctx context.Context) (map[string]string, error) {
	s.mu.Lock()
	if s.currencies != nil {
		list := s.currencies
		s.mu.Unlock()
		return list, nil
	}
	s.mu.Unlock()

	var list map[string]string
	err := upstream.GetJSON(ctx, s.http, s.baseURL+"/v1/currencies", &list)
	if err != nil {
		return nil, upstreamError(err)
	}
	if len(list) == 0 {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("currency list is empty"))
	}
	s.mu.Lock()
	s.currencies = list
	s.mu.Unlock()
	return list, nil
}

// observation returns one base/date pair, from the cache when the publication
// it belongs to has not been superseded yet.
func (s *Service) observation(ctx context.Context, base, date string, symbols []string) (latestResponse, error) {
	// Symbols are part of the key: a cached answer fetched for one set of
	// symbols must not be served to a request for another set.
	key := base + "|" + date + "|" + strings.Join(symbols, ",")
	s.mu.Lock()
	if cached, ok := s.cache[key]; ok && s.clock.Now().Before(cached.until) {
		s.mu.Unlock()
		return filterRates(cached.data, symbols), nil
	}
	s.mu.Unlock()

	target := s.baseURL + "/v1/latest"
	if date != "" {
		target = s.baseURL + "/v1/" + date
	}
	q := url.Values{}
	q.Set("base", base)
	if len(symbols) > 0 {
		q.Set("symbols", strings.Join(symbols, ","))
	}
	target += "?" + q.Encode()

	var obs latestResponse
	if err := upstream.GetJSON(ctx, s.http, target, &obs); err != nil {
		return latestResponse{}, upstreamError(err)
	}
	if obs.Date == "" {
		return latestResponse{}, connect.NewError(connect.CodeUnavailable, errors.New("upstream returned no date"))
	}
	s.mu.Lock()
	s.cache[key] = cachedRates{data: obs, until: nextPublication(s.clock.Now())}
	s.mu.Unlock()
	return filterRates(obs, symbols), nil
}

func filterRates(obs latestResponse, symbols []string) latestResponse {
	if len(symbols) == 0 {
		return obs
	}
	wanted := make(map[string]bool, len(symbols))
	for _, symbol := range symbols {
		wanted[symbol] = true
	}
	filtered := make(map[string]float64, len(symbols))
	for currency, rate := range obs.Rates {
		if wanted[currency] {
			filtered[currency] = rate
		}
	}
	obs.Rates = filtered
	return obs
}

// nextPublication returns the next 16:00 in Brussels, the ECB's local
// publication time. The caller's clock may be any zone.
func nextPublication(now time.Time) time.Time {
	loc, err := time.LoadLocation("Europe/Brussels")
	if err != nil {
		loc = time.FixedZone("CET", 3600)
	}
	local := now.In(loc)
	publication := time.Date(local.Year(), local.Month(), local.Day(), 16, 0, 0, 0, loc)
	if !local.Before(publication) {
		publication = publication.AddDate(0, 0, 1)
	}
	return publication
}

func normalizeDate(raw string) (string, error) {
	date := strings.TrimSpace(raw)
	if date == "" {
		return "", nil
	}
	parsed, err := time.Parse("2006-01-02", date)
	if err != nil {
		return "", invalid("date must be YYYY-MM-DD")
	}
	return parsed.Format("2006-01-02"), nil
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func parseBaseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("fx: base URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("fx: base URL must be http or https")
	}
	if u.Host == "" {
		return "", errors.New("fx: base URL has no host")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func invalid(reason string) error {
	return connect.NewError(connect.CodeInvalidArgument, errors.New(reason))
}

func upstreamError(err error) error {
	if upstream.IsTimeout(err) {
		return connect.NewError(connect.CodeDeadlineExceeded, errors.New("fx upstream timed out"))
	}
	var status *upstream.StatusError
	if errors.As(err, &status) && status.Code == http.StatusNotFound {
		return connect.NewError(connect.CodeNotFound, errors.New("no reference rate for that date"))
	}
	return connect.NewError(connect.CodeUnavailable, errors.New("fx upstream unavailable"))
}

// MCP adapts the Connect implementation to the generated MCP server
// interface, so both endpoints run the same code.
func MCP(s *Service) toolsv1mcp.FxServiceServer { return mcpServer{s} }

type mcpServer struct{ *Service }

func (m mcpServer) Convert(ctx context.Context, req *v1.ConvertRequest) (*v1.ConvertResponse, error) {
	res, err := m.Service.Convert(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (m mcpServer) Rates(ctx context.Context, req *v1.RatesRequest) (*v1.RatesResponse, error) {
	res, err := m.Service.Rates(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}
