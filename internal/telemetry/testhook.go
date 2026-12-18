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

// TestMetricPoint is one collected data point. Value is a counter's sum or a
// histogram's observation count.
type TestMetricPoint struct {
	Name   string
	Unit   string
	Labels map[string]string
	Value  int64
}

// InstallTestMetricReader installs a manual reader as the global meter provider
// and returns a snapshot of every counter and histogram data point collected so
// far, plus a restore function. Tests outside this package use it instead of
// importing the metric SDK themselves.
func InstallTestMetricReader() (collect func() []TestMetricPoint, restore func()) {
	reader := sdkmetric.NewManualReader()
	previous := otel.GetMeterProvider()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	otel.SetMeterProvider(provider)

	collect = func() []TestMetricPoint {
		var rm metricdata.ResourceMetrics
		if err := reader.Collect(context.Background(), &rm); err != nil {
			return nil
		}
		var out []TestMetricPoint
		add := func(m metricdata.Metrics, attrs attribute.Set, v int64) {
			labels := make(map[string]string, attrs.Len())
			for _, kv := range attrs.ToSlice() {
				labels[string(kv.Key)] = kv.Value.String()
			}
			out = append(out, TestMetricPoint{Name: m.Name, Unit: m.Unit, Labels: labels, Value: v})
		}
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				switch data := m.Data.(type) {
				case metricdata.Sum[int64]:
					for _, dp := range data.DataPoints {
						add(m, dp.Attributes, dp.Value)
					}
				case metricdata.Histogram[float64]:
					for _, dp := range data.DataPoints {
						add(m, dp.Attributes, int64(dp.Count)) //nolint:gosec // a test count
					}
				case metricdata.Histogram[int64]:
					for _, dp := range data.DataPoints {
						add(m, dp.Attributes, int64(dp.Count)) //nolint:gosec // a test count
					}
				case metricdata.Gauge[int64]:
					for _, dp := range data.DataPoints {
						add(m, dp.Attributes, dp.Value)
					}
				case metricdata.Gauge[float64]:
					for _, dp := range data.DataPoints {
						add(m, dp.Attributes, int64(dp.Value)) //nolint:gosec // a test gauge value
					}
				}
			}
		}
		return out
	}
	restore = func() {
		_ = provider.Shutdown(context.Background())
		otel.SetMeterProvider(previous)
	}
	return collect, restore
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
