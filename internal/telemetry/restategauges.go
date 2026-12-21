package telemetry

import (
	"context"
	"errors"
	"regexp"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// RestateHandler is the {service, handler} label pair of
// agentruntime.restate.invocations.paused. The exporter bounds both to the
// runtime's registered handler set (restatex.HandlerSet.Labels) before they
// get here.
type RestateHandler struct {
	Service string
	Handler string
}

// restateOther is the label value of a service or handler outside the known
// set.
const restateOther = "other"

// restateName is the shape of a Restate service or handler name the runtime
// registers. A label value of any other shape (a URL, a space, an empty
// string) is reported as other, a second line behind the exporter's bound.
var restateName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)

func restateLabel(v string) string {
	if !restateName.MatchString(v) || LooksLikeID(v) {
		return restateOther
	}
	return v
}

// RestateSnapshot is one reading of the restate exporter's gauges (R3 Task
// 16e).
type RestateSnapshot struct {
	// Paused is agentruntime.restate.invocations.paused: paused invocations
	// per handler at the last successful scrape. It stays at those values
	// while scrapes fail; ScrapeAge shows how old they are.
	Paused map[RestateHandler]int64
	// Up is agentruntime.restate.exporter.up: 1 when the last scrape
	// succeeded, 0 otherwise.
	Up bool
	// ScrapeAge is agentruntime.restate.exporter.scrape_age: seconds since
	// the last successful scrape (or since the exporter started, before the
	// first one).
	ScrapeAge float64
}

// RegisterRestateGauges registers the restate exporter's observable gauges on
// mp (the global meter provider when nil); one callback reads source at each
// collection. The returned function unregisters the callback.
func RegisterRestateGauges(mp metric.MeterProvider, source func() RestateSnapshot) (func(), error) {
	if source == nil {
		return nil, errors.New("telemetry: restate gauges need a source")
	}
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	m := mp.Meter(metricMeterName)
	paused, err1 := m.Int64ObservableGauge("agentruntime.restate.invocations.paused",
		metric.WithDescription("Paused Restate invocations by service and handler; any is an alert."))
	up, err2 := m.Int64ObservableGauge("agentruntime.restate.exporter.up",
		metric.WithDescription("1 when the restate exporter's last scrape succeeded, 0 otherwise."))
	age, err3 := m.Float64ObservableGauge("agentruntime.restate.exporter.scrape_age",
		metric.WithDescription("Seconds since the restate exporter's last successful scrape."), metric.WithUnit("s"))
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, err
	}
	reg, err := m.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		snap := source()
		// Two raw pairs may bound to the same labels; sum them so one series
		// is observed once.
		bounded := make(map[RestateHandler]int64, len(snap.Paused))
		for k, n := range snap.Paused {
			svc, h := restateLabel(k.Service), restateLabel(k.Handler)
			if svc == restateOther {
				h = restateOther
			}
			bounded[RestateHandler{Service: svc, Handler: h}] += n
		}
		for k, n := range bounded {
			o.ObserveInt64(paused, n, metric.WithAttributes(
				attribute.String("service", k.Service),
				attribute.String("handler", k.Handler),
			))
		}
		var v int64
		if snap.Up {
			v = 1
		}
		o.ObserveInt64(up, v)
		o.ObserveFloat64(age, snap.ScrapeAge)
		return nil
	}, paused, up, age)
	if err != nil {
		return nil, err
	}
	return func() { _ = reg.Unregister() }, nil
}

// QueryProxyRefusal is the reason label of
// agentruntime.restate.query_proxy.refused.
type QueryProxyRefusal string

// The proxy's refusal reasons: a Host header other than the bound address
// (a DNS-rebinding guard), a missing or wrong client token, a content type
// other than application/json, a method other than POST, a path other than
// /query, a body that is not exactly one allowed query id request, or an
// unknown query id.
const (
	QueryProxyRefusedHost        QueryProxyRefusal = "host"
	QueryProxyRefusedAuth        QueryProxyRefusal = "auth"
	QueryProxyRefusedContentType QueryProxyRefusal = "content_type"
	QueryProxyRefusedMethod      QueryProxyRefusal = "method"
	QueryProxyRefusedPath        QueryProxyRefusal = "path"
	QueryProxyRefusedBody        QueryProxyRefusal = "body"
	QueryProxyRefusedQueryID     QueryProxyRefusal = "query_id"
	QueryProxyRefusedOther       QueryProxyRefusal = "other"
)

// QueryProxyRefusals returns every refusal reason label value.
func QueryProxyRefusals() []QueryProxyRefusal {
	return []QueryProxyRefusal{
		QueryProxyRefusedHost, QueryProxyRefusedAuth, QueryProxyRefusedContentType,
		QueryProxyRefusedMethod, QueryProxyRefusedPath, QueryProxyRefusedBody,
		QueryProxyRefusedQueryID, QueryProxyRefusedOther,
	}
}

// QueryProxyRefusedCounter records agentruntime.restate.query_proxy.refused.
type QueryProxyRefusedCounter struct{ c metric.Int64Counter }

// NewQueryProxyRefusedCounter returns the counter on mp (the global meter
// provider when nil).
func NewQueryProxyRefusedCounter(mp metric.MeterProvider) QueryProxyRefusedCounter {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	return QueryProxyRefusedCounter{c: counter(mp.Meter(metricMeterName),
		"agentruntime.restate.query_proxy.refused",
		"Requests the restate query proxy refused, by reason.")}
}

// Add records one refused request. A reason outside QueryProxyRefusals() is
// recorded as other.
func (m QueryProxyRefusedCounter) Add(ctx context.Context, reason QueryProxyRefusal) {
	if m.c == nil {
		return
	}
	known := false
	for _, r := range QueryProxyRefusals() {
		if r == reason {
			known = true
		}
	}
	if !known {
		reason = QueryProxyRefusedOther
	}
	m.c.Add(ctx, 1, metric.WithAttributes(attribute.String("reason", string(reason))))
}

// RestateScrapeFailure is the reason label of
// agentruntime.restate.exporter.scrape_failures.
type RestateScrapeFailure string

// The exporter's scrape failure reasons: the proxy unreachable (request), an
// answer other than 200 (status) or 403 (forbidden: the proxy refused the
// exporter, usually a token mismatch), or an answer that is not the expected
// rows (decode).
const (
	RestateScrapeRequest   RestateScrapeFailure = "request"
	RestateScrapeStatus    RestateScrapeFailure = "status"
	RestateScrapeForbidden RestateScrapeFailure = "forbidden"
	RestateScrapeDecode    RestateScrapeFailure = "decode"
)

// RestateScrapeFailures returns every scrape failure reason label value.
func RestateScrapeFailures() []RestateScrapeFailure {
	return []RestateScrapeFailure{RestateScrapeRequest, RestateScrapeStatus, RestateScrapeForbidden, RestateScrapeDecode}
}

// RestateScrapeFailuresCounter records
// agentruntime.restate.exporter.scrape_failures.
type RestateScrapeFailuresCounter struct{ c metric.Int64Counter }

// NewRestateScrapeFailuresCounter returns the counter on mp (the global meter
// provider when nil).
func NewRestateScrapeFailuresCounter(mp metric.MeterProvider) RestateScrapeFailuresCounter {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	return RestateScrapeFailuresCounter{c: counter(mp.Meter(metricMeterName),
		"agentruntime.restate.exporter.scrape_failures",
		"Failed restate exporter scrapes, by reason.")}
}

// Add records one failed scrape. A reason outside RestateScrapeFailures() is
// recorded as request.
func (m RestateScrapeFailuresCounter) Add(ctx context.Context, reason RestateScrapeFailure) {
	if m.c == nil {
		return
	}
	known := false
	for _, r := range RestateScrapeFailures() {
		if r == reason {
			known = true
		}
	}
	if !known {
		reason = RestateScrapeRequest
	}
	m.c.Add(ctx, 1, metric.WithAttributes(attribute.String("reason", string(reason))))
}

// IngressGuardRefusal is the reason label of
// agentruntime.restate.ingress_guard.refused.
type IngressGuardRefusal string

// The ingress guard's refusal reasons (R3 Task 16h): a method other than
// POST, a path outside its routes (every /restate/* route included), a
// repeated forwarded header, an unreadable body, a body over the size limit,
// or no free request slot.
const (
	IngressGuardRefusedMethod IngressGuardRefusal = "method"
	IngressGuardRefusedPath   IngressGuardRefusal = "path"
	IngressGuardRefusedHeader IngressGuardRefusal = "header"
	IngressGuardRefusedBody   IngressGuardRefusal = "body"
	IngressGuardRefusedSize   IngressGuardRefusal = "body_too_large"
	IngressGuardRefusedBusy   IngressGuardRefusal = "busy"
	IngressGuardRefusedOther  IngressGuardRefusal = "other"
)

// IngressGuardRefusals returns every refusal reason label value.
func IngressGuardRefusals() []IngressGuardRefusal {
	return []IngressGuardRefusal{
		IngressGuardRefusedMethod, IngressGuardRefusedPath, IngressGuardRefusedHeader,
		IngressGuardRefusedBody, IngressGuardRefusedSize, IngressGuardRefusedBusy, IngressGuardRefusedOther,
	}
}

// IngressGuardRefusedCounter records agentruntime.restate.ingress_guard.refused.
type IngressGuardRefusedCounter struct{ c metric.Int64Counter }

// NewIngressGuardRefusedCounter returns the counter on mp (the global meter
// provider when nil).
func NewIngressGuardRefusedCounter(mp metric.MeterProvider) IngressGuardRefusedCounter {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	return IngressGuardRefusedCounter{c: counter(mp.Meter(metricMeterName),
		"agentruntime.restate.ingress_guard.refused",
		"Requests the restate ingress guard refused, by reason.")}
}

// Add records one refused request. A reason outside IngressGuardRefusals()
// is recorded as other.
func (m IngressGuardRefusedCounter) Add(ctx context.Context, reason IngressGuardRefusal) {
	if m.c == nil {
		return
	}
	known := false
	for _, r := range IngressGuardRefusals() {
		if r == reason {
			known = true
		}
	}
	if !known {
		reason = IngressGuardRefusedOther
	}
	m.c.Add(ctx, 1, metric.WithAttributes(attribute.String("reason", string(reason))))
}
