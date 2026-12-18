package telemetry

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	noopmetric "go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

// PipelineOptions optionally replaces the OTLP exporters with caller-supplied
// ones. Tests use it to inject in-memory exporters; production leaves it zero
// and the exporters read the standard OTEL_* environment.
type PipelineOptions struct {
	TraceExporter  sdktrace.SpanExporter
	MetricExporter sdkmetric.Exporter
}

// Pipeline is the process-wide exporter pipeline shared by every component in a
// serve process. Components keep their own service.name resource through their
// own providers, which share this pipeline's exporters.
type Pipeline struct {
	endpoint string
	trace    sdktrace.SpanExporter
	metrics  sdkmetric.Exporter
}

// OpenPipeline creates the process-wide exporter pipeline. With no endpoint (and
// no test exporter) it returns an inactive pipeline whose providers are no-ops.
func OpenPipeline(ctx context.Context, opts PipelineOptions) (*Pipeline, error) {
	endpoint := strings.TrimSpace(os.Getenv(envEndpoint))
	traceExp := opts.TraceExporter
	metricExp := opts.MetricExporter
	if traceExp == nil && endpoint != "" {
		exp, err := otlptracehttp.New(ctx)
		if err != nil {
			return nil, fmt.Errorf("telemetry: trace exporter: %w", err)
		}
		traceExp = exp
	}
	if metricExp == nil && endpoint != "" {
		exp, err := otlpmetrichttp.New(ctx)
		if err != nil {
			if traceExp != opts.TraceExporter {
				_ = traceExp.Shutdown(ctx)
			}
			return nil, fmt.Errorf("telemetry: metric exporter: %w", err)
		}
		metricExp = exp
	}
	return &Pipeline{endpoint: endpoint, trace: traceExp, metrics: metricExp}, nil
}

// Shutdown releases the shared exporters. Callers shut down the per-component
// providers first so their queued spans and metrics are flushed.
func (p *Pipeline) Shutdown(ctx context.Context) error {
	if p == nil {
		return nil
	}
	var errs []error
	if p.trace != nil {
		errs = append(errs, p.trace.Shutdown(ctx))
	}
	if p.metrics != nil {
		errs = append(errs, p.metrics.Shutdown(ctx))
	}
	return errors.Join(errs...)
}

// Providers is one component's tracer and meter providers. They carry the
// component's own service.name resource and share the process-wide exporters.
type Providers struct {
	Tracer   trace.TracerProvider
	Meter    metric.MeterProvider
	shutdown func(context.Context) error
}

// Shutdown flushes and stops the component's providers. The shared exporters
// remain open for the other components until the pipeline is shut down.
func (p *Providers) Shutdown(ctx context.Context) error {
	if p == nil || p.shutdown == nil {
		return nil
	}
	return p.shutdown(ctx)
}

// NewProviders builds providers with cfg's service.name resource over the
// shared exporters. When the pipeline is inactive the providers are no-ops.
func (p *Pipeline) NewProviders(ctx context.Context, cfg Config) (*Providers, error) {
	env := cfg.Env
	if env == "" {
		env = os.Getenv(envRuntime)
	}
	if p == nil || (p.trace == nil && p.metrics == nil) {
		return &Providers{Tracer: noop.NewTracerProvider(), Meter: noopmetric.NewMeterProvider()}, nil
	}
	if p.endpoint != "" && env == prodEnv && !endpointAllowed(p.endpoint) {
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

	var tracerProvider trace.TracerProvider = noop.NewTracerProvider()
	var tracerShutdown func(context.Context) error
	if p.trace != nil {
		tp := sdktrace.NewTracerProvider(
			sdktrace.WithBatcher(&noShutdownSpanExporter{next: NewFilteringExporter(p.trace)}),
			sdktrace.WithResource(res),
			sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(ratio))),
		)
		tracerProvider = tp
		tracerShutdown = tp.Shutdown
	}
	var meterProvider metric.MeterProvider = noopmetric.NewMeterProvider()
	var meterShutdown func(context.Context) error
	if p.metrics != nil {
		mp := sdkmetric.NewMeterProvider(
			sdkmetric.WithResource(res),
			sdkmetric.WithReader(sdkmetric.NewPeriodicReader(&noShutdownMetricExporter{next: p.metrics})),
		)
		meterProvider = mp
		meterShutdown = mp.Shutdown
	}
	return &Providers{
		Tracer: tracerProvider,
		Meter:  meterProvider,
		shutdown: func(ctx context.Context) error {
			var errs []error
			if tracerShutdown != nil {
				errs = append(errs, tracerShutdown(ctx))
			}
			if meterShutdown != nil {
				errs = append(errs, meterShutdown(ctx))
			}
			return errors.Join(errs...)
		},
	}, nil
}

// noShutdownSpanExporter forwards span batches to the shared exporter but does
// not shut it down: one component's provider shutdown must not close the
// exporter the other components still use.
type noShutdownSpanExporter struct {
	next sdktrace.SpanExporter
}

func (e *noShutdownSpanExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	return e.next.ExportSpans(ctx, spans)
}

func (e *noShutdownSpanExporter) Shutdown(context.Context) error { return nil }

// noShutdownMetricExporter forwards metric batches to the shared exporter but
// does not shut it down, for the same reason.
type noShutdownMetricExporter struct {
	next sdkmetric.Exporter
}

func (e *noShutdownMetricExporter) Temporality(k sdkmetric.InstrumentKind) metricdata.Temporality {
	return e.next.Temporality(k)
}

func (e *noShutdownMetricExporter) Aggregation(k sdkmetric.InstrumentKind) sdkmetric.Aggregation {
	return e.next.Aggregation(k)
}

func (e *noShutdownMetricExporter) Export(ctx context.Context, rm *metricdata.ResourceMetrics) error {
	return e.next.Export(ctx, rm)
}

func (e *noShutdownMetricExporter) ForceFlush(ctx context.Context) error {
	return e.next.ForceFlush(ctx)
}

func (e *noShutdownMetricExporter) Shutdown(context.Context) error { return nil }
