package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	lognoop "go.opentelemetry.io/otel/log/noop"
	noopmetric "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/semconv/v1.37.0"
	"go.opentelemetry.io/otel/trace/noop"
)

// Config identifies one runtime binary in the shared backend.
type Config struct {
	Service      string
	Version      string
	DeploymentID string
	Env          string
}

const (
	envEndpoint    = "OTEL_EXPORTER_OTLP_ENDPOINT"
	envRuntime     = "RUNTIME_ENV"
	envSampler     = "OTEL_TRACES_SAMPLER_ARG"
	prodEnv        = "production"
	prodSampleRate = 0.1
	devSampleRate  = 1.0
)

// Setup configures the global tracer, meter and propagator from the standard
// OTEL_* environment. Endpoint and credentials come only from the environment;
// the headers value is never read, logged or returned by this package.
//
// With OTEL_EXPORTER_OTLP_ENDPOINT unset, the providers are explicit no-ops and
// shutdown is a nil-returning no-op, so tests and plain dev are unaffected.
func Setup(ctx context.Context, cfg Config) (shutdown func(context.Context) error, err error) {
	otel.SetTextMapPropagator(propagation.TraceContext{})
	otel.SetErrorHandler(safeErrors{})

	env := cfg.Env
	if env == "" {
		env = os.Getenv(envRuntime)
	}
	endpoint := strings.TrimSpace(os.Getenv(envEndpoint))
	logsEnabled := strings.EqualFold(strings.TrimSpace(os.Getenv(envLogsExporter)), logsExporterOTLP)
	if endpoint == "" {
		otel.SetTracerProvider(noop.NewTracerProvider())
		otel.SetMeterProvider(noopmetric.NewMeterProvider())
		if logsEnabled {
			otel.SetLoggerProvider(lognoop.NewLoggerProvider())
		}
		return func(context.Context) error { return nil }, nil
	}
	if env == prodEnv && !endpointAllowed(endpoint) {
		return nil, errors.New("telemetry: production OTLP endpoint must use TLS or be loopback")
	}

	res, err := newResource(ctx, cfg, env)
	if err != nil {
		return nil, err
	}
	ratio, err := samplerRatio(env)
	if err != nil {
		return nil, err
	}

	traceExp, err := otlptracehttp.New(ctx)
	if err != nil {
		return nil, fmt.Errorf("telemetry: trace exporter: %w", err)
	}
	metricExp, err := otlpmetrichttp.New(ctx)
	if err != nil {
		_ = traceExp.Shutdown(ctx)
		return nil, fmt.Errorf("telemetry: metric exporter: %w", err)
	}

	var logProv *sdklog.LoggerProvider
	if logsEnabled {
		logExp, err := otlploghttp.New(ctx)
		if err != nil {
			_ = traceExp.Shutdown(ctx)
			_ = metricExp.Shutdown(ctx)
			return nil, fmt.Errorf("telemetry: log exporter: %w", err)
		}
		logProv = sdklog.NewLoggerProvider(
			sdklog.WithResource(res),
			sdklog.WithProcessor(sdklog.NewBatchProcessor(logExp)),
		)
		otel.SetLoggerProvider(logProv)
	}

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(NewFilteringExporter(traceExp)),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(ratio))),
	)
	mp := sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(metricExp)),
	)
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)

	return func(ctx context.Context) error {
		errs := []error{tp.Shutdown(ctx), mp.Shutdown(ctx)}
		if logProv != nil {
			errs = append(errs, logProv.Shutdown(ctx))
		}
		return errors.Join(errs...)
	}, nil
}

func newResource(ctx context.Context, cfg Config, env string) (*resource.Resource, error) {
	res, err := resource.New(ctx,
		resource.WithTelemetrySDK(),
		resource.WithAttributes(
			semconv.ServiceNameKey.String("agent-runtime-"+cfg.Service),
			semconv.ServiceVersionKey.String(cfg.Version),
			semconv.DeploymentEnvironmentNameKey.String(env),
			attribute.String(AttrDeploymentID, cfg.DeploymentID),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("telemetry: resource: %w", err)
	}
	return res, nil
}

// samplerRatio reads OTEL_TRACES_SAMPLER_ARG, defaulting to 1.0 outside
// production and 0.1 in production.
func samplerRatio(env string) (float64, error) {
	raw := strings.TrimSpace(os.Getenv(envSampler))
	if raw == "" {
		if env == prodEnv {
			return prodSampleRate, nil
		}
		return devSampleRate, nil
	}
	r, err := strconv.ParseFloat(raw, 64)
	if err != nil || r < 0 || r > 1 {
		return 0, errors.New("telemetry: OTEL_TRACES_SAMPLER_ARG must be between 0 and 1")
	}
	return r, nil
}

// endpointAllowed refuses a plain-http OTLP endpoint in production unless it is
// loopback. An endpoint without a scheme is left to the exporter, which defaults
// to https.
func endpointAllowed(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return true
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// safeErrors replaces the global OTel error handler so an exporter failure is
// never printed with its endpoint or headers. The export itself still drops.
type safeErrors struct{}

func (safeErrors) Handle(error) {
	slog.Default().Debug("telemetry export failed")
}
