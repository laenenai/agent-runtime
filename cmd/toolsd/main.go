// Command toolsd serves the runtime's small utility tools both as Connect RPCs
// and as MCP tools. Each tool is one protobuf service method; the Connect
// handlers and the MCP registration are generated from the same proto, and
// both are backed by the same service implementation, so the API's view and
// the agent's view cannot drift.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/redpanda-data/protoc-gen-go-mcp/pkg/runtime/gosdk"

	"github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1/toolsv1connect"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1/toolsv1mcp"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/toolauth"
	"github.com/laenenai/agent-runtime/internal/toolsd/clock"
	"github.com/laenenai/agent-runtime/internal/toolsd/fx"
	"github.com/laenenai/agent-runtime/internal/toolsd/holidays"
	"github.com/laenenai/agent-runtime/internal/toolsd/units"
	"github.com/laenenai/agent-runtime/internal/toolsd/weather"
)

const (
	defaultListen          = ":13002"
	defaultFrankfurterURL  = "https://api.frankfurter.dev"
	defaultNagerURL        = "https://date.nager.at"
	defaultOpenMeteoURL    = "https://api.open-meteo.com"
	defaultOpenMeteoGeoURL = "https://geocoding-api.open-meteo.com"
)

// config is the process's configuration. Tests replace the upstream URLs with
// httptest servers and may supply a shorter HTTP client.
type config struct {
	Listen          string
	FrankfurterURL  string
	NagerURL        string
	OpenMeteoURL    string
	OpenMeteoGeoURL string
	HTTPClient      *http.Client
	// RequireToken refuses a tool call that carries no verified tool token.
	// TOOLSD_REQUIRE_TOKEN is true in compose; a bare curl in development may
	// leave it false, but an invalid token is always refused.
	RequireToken bool
	// JWKSURL is the runtime's key set. It is required when RequireToken is
	// true: a server that cannot verify a token must not accept one.
	JWKSURL string
	// Audience is the aud this server accepts. In compose it is the
	// agentgateway target name ("tools"); the code default is "toolsd".
	Audience string
}

func main() {
	if err := run(); err != nil {
		slog.Error("toolsd: exit", "error", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	shutdownTelemetry, err := telemetry.Setup(ctx, telemetry.Config{
		Service:      "toolsd",
		Version:      os.Getenv("SERVICE_VERSION"),
		DeploymentID: envOr("DEPLOYMENT_ID", "agent-runtime:dev"),
	})
	if err != nil {
		return fmt.Errorf("toolsd: telemetry: %w", err)
	}
	defer func() { _ = shutdownTelemetry(context.Background()) }()
	telemetry.InstallLogger("toolsd")

	cfg := loadConfig()
	handler, err := newHandler(cfg)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	slog.Info("toolsd: listening", "addr", cfg.Listen)

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("toolsd: serve: %w", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			slog.Warn("toolsd: forcing close", "error", err)
			_ = srv.Close()
		}
		return nil
	}
}

func loadConfig() config {
	return config{
		Listen:          envOr("LISTEN", defaultListen),
		FrankfurterURL:  envOr("FRANKFURTER_URL", defaultFrankfurterURL),
		NagerURL:        envOr("NAGER_URL", defaultNagerURL),
		OpenMeteoURL:    envOr("OPEN_METEO_URL", defaultOpenMeteoURL),
		OpenMeteoGeoURL: envOr("OPEN_METEO_GEO_URL", defaultOpenMeteoGeoURL),
		RequireToken:    envBool("TOOLSD_REQUIRE_TOKEN"),
		JWKSURL:         os.Getenv("TOOLSD_JWKS_URL"),
		Audience:        envOr("TOOLSD_AUDIENCE", "toolsd"),
	}
}

func newFXService(cfg config) (*fx.Service, error) {
	return fx.New(fx.Config{
		BaseURL: cfg.FrankfurterURL,
		HTTP:    cfg.HTTPClient,
		Clock:   systemClock{},
	})
}

func newHolidaysService(cfg config) (*holidays.Service, error) {
	return holidays.New(holidays.Config{
		BaseURL: cfg.NagerURL,
		HTTP:    cfg.HTTPClient,
		Now:     time.Now,
	})
}

func newWeatherService(cfg config) (*weather.Service, error) {
	return weather.New(weather.Config{
		BaseURL:      cfg.OpenMeteoURL,
		GeocodingURL: cfg.OpenMeteoGeoURL,
		HTTP:         cfg.HTTPClient,
	})
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// newHandler wires the five services into one mux: Connect handlers at their
// generated paths and the MCP streamable-HTTP handler at /mcp.
func newHandler(cfg config) (http.Handler, error) {
	fxSvc, err := newFXService(cfg)
	if err != nil {
		return nil, err
	}
	holidaySvc, err := newHolidaysService(cfg)
	if err != nil {
		return nil, err
	}
	weatherSvc, err := newWeatherService(cfg)
	if err != nil {
		return nil, err
	}
	clockSvc := clock.New(clock.Config{Holidays: holidaySvc, Now: time.Now})
	unitsSvc := units.New()

	rawMCP, mcpServer := gosdk.NewServer("toolsd", "0.1.0")
	toolsv1mcp.RegisterFxServiceHandler(mcpServer, fx.MCP(fxSvc))
	toolsv1mcp.RegisterClockServiceHandler(mcpServer, clock.MCP(clockSvc))
	toolsv1mcp.RegisterHolidaysServiceHandler(mcpServer, holidays.MCP(holidaySvc))
	toolsv1mcp.RegisterWeatherServiceHandler(mcpServer, weather.MCP(weatherSvc))
	toolsv1mcp.RegisterUnitsServiceHandler(mcpServer, units.MCP(unitsSvc))

	mux := http.NewServeMux()
	fxPath, fxHandler := toolsv1connect.NewFxServiceHandler(fxSvc)
	mux.Handle(fxPath, fxHandler)
	clockPath, clockHandler := toolsv1connect.NewClockServiceHandler(clockSvc)
	mux.Handle(clockPath, clockHandler)
	holidaysPath, holidaysHandler := toolsv1connect.NewHolidaysServiceHandler(holidaySvc)
	mux.Handle(holidaysPath, holidaysHandler)
	weatherPath, weatherHandler := toolsv1connect.NewWeatherServiceHandler(weatherSvc)
	mux.Handle(weatherPath, weatherHandler)
	unitsPath, unitsHandler := toolsv1connect.NewUnitsServiceHandler(unitsSvc)
	mux.Handle(unitsPath, unitsHandler)

	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return rawMCP
	}, &mcp.StreamableHTTPOptions{
		SessionTimeout: 10 * time.Minute,
		Logger:         slog.Default(),
	})
	mux.Handle("/mcp", mcpHandler)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	var verifier *toolauth.ToolVerifier
	if cfg.JWKSURL != "" {
		verifier = toolauth.NewToolVerifier(cfg.JWKSURL, cfg.Audience)
	}
	if cfg.RequireToken && verifier == nil {
		return nil, errors.New("toolsd: TOOLSD_JWKS_URL is required when TOOLSD_REQUIRE_TOKEN is set")
	}
	return tokenMiddleware(cfg.RequireToken, verifier, mux), nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// envBool reads a boolean environment flag. Unset is false (the development
// default). A malformed value is treated as true and logged: silently losing
// the trusted-context requirement because of a typo would be the unsafe
// failure.
func envBool(key string) bool {
	raw := os.Getenv(key)
	if raw == "" {
		return false
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		slog.Warn("toolsd: malformed boolean environment value; using true", "key", key)
		return true
	}
	return v
}
