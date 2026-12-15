// Package weather implements WeatherService through Open-Meteo's geocoding
// and forecast APIs.
//
// The response always names the place that was resolved, so a model (or a
// user) can see which "Paris" the forecast is for. When a name matches more
// than one place, the first match is used and the other matches are reported
// as alternatives rather than silently dropped.
package weather

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1/toolsv1mcp"
	"github.com/laenenai/agent-runtime/internal/toolsd/upstream"
)

const (
	maxPlaceLength = 200
	maxDays        = 7
	maxAlternates  = 4
)

// Config configures the service. A zero HTTP means the shared 5-second client.
type Config struct {
	// BaseURL is the forecast API, e.g. https://api.open-meteo.com.
	BaseURL string
	// GeocodingURL is the geocoding API, e.g.
	// https://geocoding-api.open-meteo.com.
	GeocodingURL string
	HTTP         *http.Client
}

// Service is the WeatherService implementation.
type Service struct {
	baseURL      string
	geocodingURL string
	http         *http.Client
}

// New builds the service. Both URLs must be absolute http or https URLs.
func New(cfg Config) (*Service, error) {
	base, err := parseBaseURL(cfg.BaseURL, "forecast")
	if err != nil {
		return nil, err
	}
	geocoding, err := parseBaseURL(cfg.GeocodingURL, "geocoding")
	if err != nil {
		return nil, err
	}
	hc := cfg.HTTP
	if hc == nil {
		hc = upstream.Client()
	}
	return &Service{baseURL: base, geocodingURL: geocoding, http: hc}, nil
}

// Forecast implements WeatherService.Forecast.
func (s *Service) Forecast(ctx context.Context, req *connect.Request[v1.ForecastRequest]) (*connect.Response[v1.ForecastResponse], error) {
	place := strings.TrimSpace(req.Msg.GetPlace())
	if place == "" {
		return nil, invalid("place is required")
	}
	if len(place) > maxPlaceLength {
		return nil, invalid("place is too long")
	}
	days := int(req.Msg.GetDays())
	if days == 0 {
		days = maxDays
	}
	if days < 1 || days > maxDays {
		return nil, invalid("days must be between 1 and 7")
	}

	matches, err := s.geocode(ctx, place)
	if err != nil {
		return nil, err
	}
	if len(matches) == 0 {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("place not found"))
	}
	chosen := matches[0]
	daily, err := s.forecast(ctx, chosen, days)
	if err != nil {
		return nil, err
	}

	alternatives := make([]string, 0, maxAlternates)
	seen := map[string]bool{placeLabel(chosen): true}
	for _, match := range matches[1:] {
		label := placeLabel(match)
		if seen[label] {
			continue
		}
		seen[label] = true
		alternatives = append(alternatives, label)
		if len(alternatives) == maxAlternates {
			break
		}
	}

	return connect.NewResponse(&v1.ForecastResponse{
		Place:        placeLabel(chosen),
		Country:      chosen.Country,
		Latitude:     chosen.Latitude,
		Longitude:    chosen.Longitude,
		Daily:        daily,
		Alternatives: alternatives,
	}), nil
}

type geocodeResult struct {
	Name      string  `json:"name"`
	Country   string  `json:"country"`
	Admin1    string  `json:"admin1"`
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
}

type geocodeResponse struct {
	Results []geocodeResult `json:"results"`
}

func (s *Service) geocode(ctx context.Context, place string) ([]geocodeResult, error) {
	q := url.Values{}
	q.Set("name", place)
	q.Set("count", "5")
	q.Set("language", "en")
	q.Set("format", "json")
	target := s.geocodingURL + "/v1/search?" + q.Encode()
	var out geocodeResponse
	if err := upstream.GetJSON(ctx, s.http, target, &out); err != nil {
		return nil, upstreamError(err, "geocoding")
	}
	return out.Results, nil
}

type forecastResponse struct {
	Daily struct {
		Time             []string  `json:"time"`
		TemperatureMax   []float64 `json:"temperature_2m_max"`
		TemperatureMin   []float64 `json:"temperature_2m_min"`
		PrecipitationSum []float64 `json:"precipitation_sum"`
	} `json:"daily"`
}

func (s *Service) forecast(ctx context.Context, place geocodeResult, days int) ([]*v1.DailyForecast, error) {
	q := url.Values{}
	q.Set("latitude", strconv.FormatFloat(place.Latitude, 'f', 6, 64))
	q.Set("longitude", strconv.FormatFloat(place.Longitude, 'f', 6, 64))
	q.Set("daily", "temperature_2m_max,temperature_2m_min,precipitation_sum")
	q.Set("timezone", "auto")
	q.Set("forecast_days", strconv.Itoa(days))
	target := s.baseURL + "/v1/forecast?" + q.Encode()

	var out forecastResponse
	if err := upstream.GetJSON(ctx, s.http, target, &out); err != nil {
		return nil, upstreamError(err, "forecast")
	}
	count := len(out.Daily.Time)
	if len(out.Daily.TemperatureMax) < count {
		count = len(out.Daily.TemperatureMax)
	}
	if len(out.Daily.TemperatureMin) < count {
		count = len(out.Daily.TemperatureMin)
	}
	if len(out.Daily.PrecipitationSum) < count {
		count = len(out.Daily.PrecipitationSum)
	}
	if count == 0 {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("forecast returned no days"))
	}
	if count > days {
		count = days
	}
	daily := make([]*v1.DailyForecast, 0, count)
	for i := 0; i < count; i++ {
		daily = append(daily, &v1.DailyForecast{
			Date:            out.Daily.Time[i],
			TemperatureMaxC: out.Daily.TemperatureMax[i],
			TemperatureMinC: out.Daily.TemperatureMin[i],
			PrecipitationMm: out.Daily.PrecipitationSum[i],
		})
	}
	return daily, nil
}

func placeLabel(place geocodeResult) string {
	if place.Country == "" {
		return place.Name
	}
	return place.Name + ", " + place.Country
}

func parseBaseURL(raw, name string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("weather: %s URL: %w", name, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("weather: %s URL must be http or https", name)
	}
	if u.Host == "" {
		return "", fmt.Errorf("weather: %s URL has no host", name)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func invalid(reason string) error {
	return connect.NewError(connect.CodeInvalidArgument, errors.New(reason))
}

func upstreamError(err error, source string) error {
	if upstream.IsTimeout(err) {
		return connect.NewError(connect.CodeDeadlineExceeded, fmt.Errorf("weather %s upstream timed out", source))
	}
	return connect.NewError(connect.CodeUnavailable, fmt.Errorf("weather %s upstream unavailable", source))
}

// MCP adapts the Connect implementation to the generated MCP server
// interface, so both endpoints run the same code.
func MCP(s *Service) toolsv1mcp.WeatherServiceServer { return mcpServer{s} }

type mcpServer struct{ *Service }

func (m mcpServer) Forecast(ctx context.Context, req *v1.ForecastRequest) (*v1.ForecastResponse, error) {
	res, err := m.Service.Forecast(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}
