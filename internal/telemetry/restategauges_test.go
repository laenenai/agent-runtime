package telemetry_test

import (
	"context"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// restateSnapshot is one data point for each restate exporter gauge.
func restateSnapshot() telemetry.RestateSnapshot {
	return telemetry.RestateSnapshot{
		Paused: map[telemetry.RestateHandler]int64{
			{Service: "Thread", Handler: "Send"}: 2,
		},
		Up:        true,
		ScrapeAge: 7,
	}
}

// registerRestate registers the restate exporter gauges over snap on the
// global meter, and records one proxy refusal, for the test's lifetime.
func registerRestate(t *testing.T, snap telemetry.RestateSnapshot) {
	t.Helper()
	unregister, err := telemetry.RegisterRestateGauges(nil, func() telemetry.RestateSnapshot { return snap })
	if err != nil {
		t.Fatalf("RegisterRestateGauges: %v", err)
	}
	t.Cleanup(unregister)
	telemetry.NewQueryProxyRefusedCounter(nil).Add(context.Background(), telemetry.QueryProxyRefusedPath)
	telemetry.NewRestateScrapeFailuresCounter(nil).Add(context.Background(), telemetry.RestateScrapeForbidden)
	telemetry.NewIngressGuardRefusedCounter(nil).Add(context.Background(), telemetry.IngressGuardRefusedPath)
}

// TestRestateGauges (R3 Task 16e): the exporter's gauges carry only the
// bounded service and handler labels; a label value that is not a plain
// Restate name is reported as other; up is 0 or 1; the refusal counter
// carries only a reason from its closed set.
func TestRestateGauges(t *testing.T) {
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	snap := telemetry.RestateSnapshot{
		Paused: map[telemetry.RestateHandler]int64{
			{Service: "Thread", Handler: "Send"}:            2,
			{Service: "Run", Handler: "Run"}:                0,
			{Service: "http://evil/x", Handler: "a b"}:      5,
			{Service: "", Handler: ""}:                      9,
			{Service: "other", Handler: "other"}:            1,
			{Service: "Thread", Handler: "tn_0123456789ab"}: 4,
		},
		Up:        false,
		ScrapeAge: 125,
	}
	unregister, err := telemetry.RegisterRestateGauges(nil, func() telemetry.RestateSnapshot { return snap })
	if err != nil {
		t.Fatalf("RegisterRestateGauges: %v", err)
	}
	t.Cleanup(unregister)
	refused := telemetry.NewQueryProxyRefusedCounter(nil)
	refused.Add(context.Background(), telemetry.QueryProxyRefusedMethod)
	refused.Add(context.Background(), telemetry.QueryProxyRefusal("made-up"))
	for _, r := range []telemetry.QueryProxyRefusal{
		telemetry.QueryProxyRefusedAuth, telemetry.QueryProxyRefusedHost, telemetry.QueryProxyRefusedContentType,
	} {
		refused.Add(context.Background(), r)
	}
	failures := telemetry.NewRestateScrapeFailuresCounter(nil)
	for _, r := range []telemetry.RestateScrapeFailure{
		telemetry.RestateScrapeRequest, telemetry.RestateScrapeStatus, telemetry.RestateScrapeForbidden,
		telemetry.RestateScrapeDecode, telemetry.RestateScrapeFailure("made-up"),
	} {
		failures.Add(context.Background(), r)
	}

	paused := map[string]int64{}
	var up, age, refusedOther, refusedMethod int64 = -1, -1, 0, 0
	refusedNew := map[string]int64{}
	failed := map[string]int64{}
	for _, p := range collect() {
		switch p.Name {
		case "agentruntime.restate.invocations.paused":
			if len(p.Labels) != 2 {
				t.Errorf("paused labels = %v, want service and handler", p.Labels)
			}
			paused[p.Labels["service"]+"/"+p.Labels["handler"]] += p.Value
		case "agentruntime.restate.exporter.up":
			if len(p.Labels) != 0 {
				t.Errorf("up labels = %v, want none", p.Labels)
			}
			up = p.Value
		case "agentruntime.restate.exporter.scrape_age":
			if p.Unit != "s" {
				t.Errorf("scrape_age unit = %q, want s", p.Unit)
			}
			age = p.Value
		case "agentruntime.restate.query_proxy.refused":
			switch p.Labels["reason"] {
			case "method":
				refusedMethod += p.Value
			case "other":
				refusedOther += p.Value
			case "auth", "host", "content_type":
				refusedNew[p.Labels["reason"]] += p.Value
			default:
				t.Errorf("refused reason = %q", p.Labels["reason"])
			}
		case "agentruntime.restate.exporter.scrape_failures":
			if len(p.Labels) != 1 {
				t.Errorf("scrape_failures labels = %v, want reason", p.Labels)
			}
			failed[p.Labels["reason"]] += p.Value
		}
	}
	want := map[string]int64{"Thread/Send": 2, "Run/Run": 0, "other/other": 1 + 5 + 9, "Thread/other": 4}
	if len(paused) != len(want) {
		t.Errorf("paused = %v, want %v", paused, want)
	}
	for k, v := range want {
		if paused[k] != v {
			t.Errorf("paused[%s] = %d, want %d (all %v)", k, paused[k], v, paused)
		}
	}
	if up != 0 {
		t.Errorf("up = %d, want 0", up)
	}
	if age != 125 {
		t.Errorf("scrape_age = %d, want 125", age)
	}
	if refusedMethod != 1 || refusedOther != 1 {
		t.Errorf("refused method=%d other=%d, want 1 and 1", refusedMethod, refusedOther)
	}
	if refusedNew["auth"] != 1 || refusedNew["host"] != 1 || refusedNew["content_type"] != 1 {
		t.Errorf("refused auth/host/content_type = %v, want 1 each", refusedNew)
	}
	// An unknown failure reason is counted as request, never as a new label.
	wantFailed := map[string]int64{"request": 2, "status": 1, "forbidden": 1, "decode": 1}
	if len(failed) != len(wantFailed) {
		t.Errorf("scrape_failures = %v, want %v", failed, wantFailed)
	}
	for k, v := range wantFailed {
		if failed[k] != v {
			t.Errorf("scrape_failures{reason=%s} = %d, want %d", k, failed[k], v)
		}
	}
}

// TestRestateGaugesKeepRegisteredHandlers: no registered handler name is
// mistaken for an id or a malformed name and folded into other.
func TestRestateGaugesKeepRegisteredHandlers(t *testing.T) {
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	snap := telemetry.RestateSnapshot{Paused: map[telemetry.RestateHandler]int64{}}
	for _, pair := range restatex.RegisteredHandlers().Pairs() {
		svc, h, _ := strings.Cut(pair, "/")
		snap.Paused[telemetry.RestateHandler{Service: svc, Handler: h}] = 1
	}
	unregister, err := telemetry.RegisterRestateGauges(nil, func() telemetry.RestateSnapshot { return snap })
	if err != nil {
		t.Fatalf("RegisterRestateGauges: %v", err)
	}
	t.Cleanup(unregister)
	seen := 0
	for _, p := range collect() {
		if p.Name != "agentruntime.restate.invocations.paused" {
			continue
		}
		seen++
		if p.Labels["service"] == "other" || p.Labels["handler"] == "other" || p.Value != 1 {
			t.Errorf("registered handler folded: %v = %d", p.Labels, p.Value)
		}
	}
	if seen != len(snap.Paused) {
		t.Errorf("%d series for %d registered handlers", seen, len(snap.Paused))
	}
}
