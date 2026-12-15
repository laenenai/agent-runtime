// Package clock implements ClockService: time-zone conversion and business-day
// arithmetic.
//
// The binary embeds Go's time-zone database, so an IANA name resolves the same
// way in the container as on a developer machine, without a host zoneinfo
// dependency. Business days skip weekends and, when a country is named, that
// country's public holidays from the holidays service in-process.
package clock

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	// Embed the IANA database so zone names resolve in the scratch container.
	_ "time/tzdata"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1/toolsv1mcp"
)

const maxBusinessDays = 1000

// Holidays is the holiday source the business-day tool needs. The holidays
// service implements it in-process; tests supply a fixed calendar.
type Holidays interface {
	Dates(ctx context.Context, countryCode string, year int) ([]string, error)
}

// Config configures the service. A nil Holidays makes a country-scoped
// business-day request fail; a nil Now means the system clock.
type Config struct {
	Holidays Holidays
	Now      func() time.Time
}

// Service is the ClockService implementation.
type Service struct {
	holidays Holidays
	now      func() time.Time
}

var countryCode = regexp.MustCompile(`^[A-Z]{2}$`)

// New builds the service.
func New(cfg Config) *Service {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Service{holidays: cfg.Holidays, now: now}
}

// Now implements ClockService.Now.
func (s *Service) Now(_ context.Context, req *connect.Request[v1.NowRequest]) (*connect.Response[v1.NowResponse], error) {
	loc, name, err := loadZone(req.Msg.GetTimezone())
	if err != nil {
		return nil, err
	}
	local := s.now().In(loc)
	return connect.NewResponse(&v1.NowResponse{
		Timezone:  name,
		Time:      local.Format(time.RFC3339),
		Date:      local.Format("2006-01-02"),
		TimeOfDay: local.Format("15:04:05"),
		Weekday:   local.Weekday().String(),
	}), nil
}

// Convert implements ClockService.Convert.
func (s *Service) Convert(_ context.Context, req *connect.Request[v1.ClockServiceConvertRequest]) (*connect.Response[v1.ClockServiceConvertResponse], error) {
	from, _, err := loadZone(req.Msg.GetFromTimezone())
	if err != nil {
		return nil, err
	}
	to, toName, err := loadZone(req.Msg.GetToTimezone())
	if err != nil {
		return nil, err
	}
	instant, err := parseInstant(req.Msg.GetTime(), from)
	if err != nil {
		return nil, err
	}
	local := instant.In(to)
	return connect.NewResponse(&v1.ClockServiceConvertResponse{
		Timezone:  toName,
		Time:      local.Format(time.RFC3339),
		Date:      local.Format("2006-01-02"),
		TimeOfDay: local.Format("15:04:05"),
		Weekday:   local.Weekday().String(),
	}), nil
}

// AddBusinessDays implements ClockService.AddBusinessDays.
func (s *Service) AddBusinessDays(ctx context.Context, req *connect.Request[v1.AddBusinessDaysRequest]) (*connect.Response[v1.AddBusinessDaysResponse], error) {
	start, err := time.Parse("2006-01-02", strings.TrimSpace(req.Msg.GetDate()))
	if err != nil {
		return nil, invalid("date must be YYYY-MM-DD")
	}
	days := int(req.Msg.GetDays())
	if days < -maxBusinessDays || days > maxBusinessDays {
		return nil, invalid("days must be between -1000 and 1000")
	}
	country := strings.ToUpper(strings.TrimSpace(req.Msg.GetCountryCode()))
	if country != "" && !countryCode.MatchString(country) {
		return nil, invalid("country_code must be an ISO 3166-1 alpha-2 code")
	}
	if country != "" && s.holidays == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("holiday calendar is unavailable"))
	}

	holidaySets := make(map[int]map[string]bool)
	holidaysFor := func(year int) (map[string]bool, error) {
		if set, ok := holidaySets[year]; ok {
			return set, nil
		}
		dates, err := s.holidays.Dates(ctx, country, year)
		if err != nil {
			return nil, err
		}
		set := make(map[string]bool, len(dates))
		for _, date := range dates {
			set[date] = true
		}
		holidaySets[year] = set
		return set, nil
	}

	current := start
	step := 1
	remaining := days
	if remaining < 0 {
		step = -1
		remaining = -remaining
	}
	for remaining > 0 {
		current = current.AddDate(0, 0, step)
		if current.Weekday() == time.Saturday || current.Weekday() == time.Sunday {
			continue
		}
		if country != "" {
			set, err := holidaysFor(current.Year())
			if err != nil {
				return nil, err
			}
			if set[current.Format("2006-01-02")] {
				continue
			}
		}
		remaining--
	}
	return connect.NewResponse(&v1.AddBusinessDaysResponse{
		Date:    current.Format("2006-01-02"),
		Weekday: current.Weekday().String(),
	}), nil
}

func loadZone(raw string) (*time.Location, string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		name = "UTC"
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, "", invalid("unknown time zone")
	}
	return loc, name, nil
}

func parseInstant(raw string, from *time.Location) (time.Time, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return time.Time{}, invalid("time is required")
	}
	if t, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return t, nil
	}
	for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, value, from); err == nil {
			return t, nil
		}
	}
	return time.Time{}, invalid("time must be an ISO 8601 timestamp")
}

func invalid(reason string) error {
	return connect.NewError(connect.CodeInvalidArgument, errors.New(reason))
}

// MCP adapts the Connect implementation to the generated MCP server
// interface, so both endpoints run the same code.
func MCP(s *Service) toolsv1mcp.ClockServiceServer { return mcpServer{s} }

type mcpServer struct{ *Service }

func (m mcpServer) Now(ctx context.Context, req *v1.NowRequest) (*v1.NowResponse, error) {
	res, err := m.Service.Now(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (m mcpServer) Convert(ctx context.Context, req *v1.ClockServiceConvertRequest) (*v1.ClockServiceConvertResponse, error) {
	res, err := m.Service.Convert(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (m mcpServer) AddBusinessDays(ctx context.Context, req *v1.AddBusinessDaysRequest) (*v1.AddBusinessDaysResponse, error) {
	res, err := m.Service.AddBusinessDays(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}
