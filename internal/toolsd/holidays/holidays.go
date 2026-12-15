// Package holidays implements HolidaysService against Nager.Date.
//
// The country code is validated before it reaches a URL path, and upstream
// bodies never enter an error. The public holiday list is also what the clock
// tools use in-process for business-day arithmetic.
package holidays

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1/toolsv1mcp"
	"github.com/laenenai/agent-runtime/internal/toolsd/upstream"
)

// Config configures the service. A zero HTTP means the shared 5-second client.
type Config struct {
	BaseURL string
	HTTP    *http.Client
	// Now supplies the current year when a request leaves Year zero.
	Now func() time.Time
}

// Service is the HolidaysService implementation.
type Service struct {
	baseURL string
	http    *http.Client
	now     func() time.Time
}

var countryCode = regexp.MustCompile(`^[A-Z]{2}$`)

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
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Service{baseURL: base, http: hc, now: now}, nil
}

// List implements HolidaysService.List.
func (s *Service) List(ctx context.Context, req *connect.Request[v1.HolidaysServiceListRequest]) (*connect.Response[v1.HolidaysServiceListResponse], error) {
	country, year, err := s.resolve(req.Msg.GetCountryCode(), int(req.Msg.GetYear()))
	if err != nil {
		return nil, err
	}
	holidays, err := s.fetch(ctx, country, year)
	if err != nil {
		return nil, err
	}
	out := make([]*v1.Holiday, 0, len(holidays))
	for _, holiday := range holidays {
		out = append(out, &v1.Holiday{
			Date:      holiday.Date,
			Name:      holiday.Name,
			LocalName: holiday.LocalName,
		})
	}
	return connect.NewResponse(&v1.HolidaysServiceListResponse{
		CountryCode: country,
		Year:        int32(year), //nolint:gosec // resolve bounds year to 1900..2100
		Holidays:    out,
	}), nil
}

// Dates returns the holiday dates of one country and year as YYYY-MM-DD
// strings. It is the clock tools' in-process entry point.
func (s *Service) Dates(ctx context.Context, rawCountry string, year int) ([]string, error) {
	country, resolvedYear, err := s.resolve(rawCountry, year)
	if err != nil {
		return nil, err
	}
	holidays, err := s.fetch(ctx, country, resolvedYear)
	if err != nil {
		return nil, err
	}
	dates := make([]string, 0, len(holidays))
	for _, holiday := range holidays {
		dates = append(dates, holiday.Date)
	}
	return dates, nil
}

func (s *Service) resolve(rawCountry string, year int) (string, int, error) {
	country := strings.ToUpper(strings.TrimSpace(rawCountry))
	if !countryCode.MatchString(country) {
		return "", 0, invalid("country_code must be an ISO 3166-1 alpha-2 code")
	}
	resolved := year
	if resolved == 0 {
		resolved = s.now().UTC().Year()
	}
	if resolved < 1900 || resolved > 2100 {
		return "", 0, invalid("year must be between 1900 and 2100")
	}
	return country, resolved, nil
}

type holidayJSON struct {
	Date      string `json:"date"`
	Name      string `json:"name"`
	LocalName string `json:"localName"`
}

func (s *Service) fetch(ctx context.Context, country string, year int) ([]holidayJSON, error) {
	target := fmt.Sprintf("%s/api/v3/PublicHolidays/%d/%s", s.baseURL, year, url.PathEscape(country))
	var holidays []holidayJSON
	if err := upstream.GetJSON(ctx, s.http, target, &holidays); err != nil {
		return nil, upstreamError(err)
	}
	sort.Slice(holidays, func(i, j int) bool { return holidays[i].Date < holidays[j].Date })
	return holidays, nil
}

func parseBaseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("holidays: base URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("holidays: base URL must be http or https")
	}
	if u.Host == "" {
		return "", errors.New("holidays: base URL has no host")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func invalid(reason string) error {
	return connect.NewError(connect.CodeInvalidArgument, errors.New(reason))
}

func upstreamError(err error) error {
	if upstream.IsTimeout(err) {
		return connect.NewError(connect.CodeDeadlineExceeded, errors.New("holidays upstream timed out"))
	}
	var status *upstream.StatusError
	if errors.As(err, &status) && (status.Code == http.StatusNotFound || status.Code == http.StatusBadRequest) {
		return connect.NewError(connect.CodeNotFound, errors.New("country code not found"))
	}
	return connect.NewError(connect.CodeUnavailable, errors.New("holidays upstream unavailable"))
}

// MCP adapts the Connect implementation to the generated MCP server
// interface, so both endpoints run the same code.
func MCP(s *Service) toolsv1mcp.HolidaysServiceServer { return mcpServer{s} }

type mcpServer struct{ *Service }

func (m mcpServer) List(ctx context.Context, req *v1.HolidaysServiceListRequest) (*v1.HolidaysServiceListResponse, error) {
	res, err := m.Service.List(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}
