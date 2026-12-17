package telemetry

import (
	"context"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// InstallTestExporter installs a synchronous span pipeline wrapped by the
// allow-list and the W3C trace-context propagator. It returns a function that
// restores both. Tests in other packages use it instead of a live OTLP
// endpoint; production binaries call Setup.
func InstallTestExporter(exp sdktrace.SpanExporter) (restore func()) {
	prevProvider := otel.GetTracerProvider()
	prevPropagator := otel.GetTextMapPropagator()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(NewFilteringExporter(exp)))
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	return func() {
		_ = tp.Shutdown(context.Background())
		otel.SetTracerProvider(prevProvider)
		otel.SetTextMapPropagator(prevPropagator)
	}
}

// InstallTestMeter installs a manual reader as the global meter provider and
// returns a count of agentruntime.telemetry.redacted for one signal value,
// plus a restore function. Tests outside this package use it so the metric SDK
// stays wired only here.
func InstallTestMeter() (redacted func(signal string) int64, restore func()) {
	reader := sdkmetric.NewManualReader()
	previous := otel.GetMeterProvider()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	otel.SetMeterProvider(provider)

	redacted = func(signal string) int64 {
		var rm metricdata.ResourceMetrics
		if err := reader.Collect(context.Background(), &rm); err != nil {
			return 0
		}
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				if m.Name != "agentruntime.telemetry.redacted" {
					continue
				}
				sum, ok := m.Data.(metricdata.Sum[int64])
				if !ok {
					return 0
				}
				var total int64
				for _, dp := range sum.DataPoints {
					if v, ok := dp.Attributes.Value(attribute.Key("signal")); ok && v.AsString() == signal {
						total += dp.Value
					}
				}
				return total
			}
		}
		return 0
	}
	return redacted, func() {
		_ = provider.Shutdown(context.Background())
		otel.SetMeterProvider(previous)
	}
}
