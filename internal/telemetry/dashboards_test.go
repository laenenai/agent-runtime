package telemetry_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// dashboardsDir holds the OpenObserve dashboards scripts/observe-dashboards.sh
// loads.
const dashboardsDir = "../../deploy/observe/dashboards"

// serviceFilter is the one non-runtime matcher a dashboard may carry: the
// service.name prefix the dev launcher sets.
const serviceFilter = `service_name=~"agent-runtime.*"`

// dashboardQuery is one panel query of a dashboard.
type dashboardQuery struct {
	dashboard string
	query     string
	stream    string
}

// loadDashboards parses every dashboard and returns its panel queries.
func loadDashboards(t *testing.T) (map[string][]byte, []dashboardQuery) {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dashboardsDir, "*.json"))
	if err != nil {
		t.Fatalf("glob dashboards: %v", err)
	}
	if len(paths) == 0 {
		t.Fatalf("no dashboards under %s", dashboardsDir)
	}
	raw := map[string][]byte{}
	var queries []dashboardQuery
	for _, p := range paths {
		data, err := os.ReadFile(p) //nolint:gosec // a fixed test directory
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		raw[filepath.Base(p)] = data
		var doc struct {
			Title string `json:"title"`
			Tabs  []struct {
				Panels []struct {
					QueryType string `json:"queryType"`
					Queries   []struct {
						Query  string `json:"query"`
						Fields struct {
							Stream     string `json:"stream"`
							StreamType string `json:"stream_type"`
						} `json:"fields"`
					} `json:"queries"`
				} `json:"panels"`
			} `json:"tabs"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatalf("parse %s: %v", p, err)
		}
		if !strings.HasPrefix(doc.Title, "agent-runtime") {
			t.Errorf("%s title %q does not start with agent-runtime", p, doc.Title)
		}
		for _, tab := range doc.Tabs {
			for _, panel := range tab.Panels {
				if panel.QueryType != "promql" {
					t.Errorf("%s: panel query type %q, want promql", p, panel.QueryType)
				}
				for _, q := range panel.Queries {
					if q.Fields.StreamType != "metrics" {
						t.Errorf("%s: stream type %q, want metrics", p, q.Fields.StreamType)
					}
					queries = append(queries, dashboardQuery{dashboard: filepath.Base(p), query: q.Query, stream: q.Fields.Stream})
				}
			}
		}
	}
	if len(queries) == 0 {
		t.Fatal("the dashboards hold no queries")
	}
	return raw, queries
}

// metricStreams maps every OpenObserve stream name an instrument produces (dots
// become underscores; a histogram adds _bucket, _sum and _count) to its
// instrument name.
func metricStreams() map[string]string {
	out := map[string]string{}
	for _, name := range telemetry.MetricNames() {
		base := strings.ReplaceAll(name, ".", "_")
		for _, suffix := range []string{"", "_bucket", "_sum", "_count"} {
			out[base+suffix] = name
		}
	}
	return out
}

var (
	metricToken   = regexp.MustCompile(`agentruntime_[a-z0-9_]+`)
	matcherBlock  = regexp.MustCompile(`\{([^}]*)\}`)
	matcherLabel  = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)\s*(=~|!~|!=|=)`)
	groupingBlock = regexp.MustCompile(`\b(?:by|without)\s*\(([^)]*)\)`)
)

// queryLabels returns every label a query filters (inside {...}) or groups by
// (by/without (...)).
func queryLabels(query string) []string {
	var out []string
	for _, m := range matcherBlock.FindAllStringSubmatch(query, -1) {
		for _, l := range matcherLabel.FindAllStringSubmatch(m[1], -1) {
			out = append(out, l[1])
		}
	}
	for _, m := range groupingBlock.FindAllStringSubmatch(query, -1) {
		for _, l := range strings.Split(m[1], ",") {
			if l = strings.TrimSpace(l); l != "" {
				out = append(out, l)
			}
		}
	}
	return out
}

// TestDashboardMetricsExist proves every metric a dashboard query names is an
// instrument in telemetry.MetricNames(), and every label it filters or groups
// by is on the metric allow-list (le, the histogram bucket bound, and the
// service_name filter excepted).
func TestDashboardMetricsExist(t *testing.T) {
	raw, queries := loadDashboards(t)
	streams := metricStreams()
	used := map[string]bool{}
	// The signals dashboard and the overview's stuck-work panels (Task 14b)
	// are required, and must name these instruments.
	required := map[string][]string{
		"signals.json": {
			"agentruntime.signals.attempts", "agentruntime.signals.backlog",
			"agentruntime.signals.oldest_age", "agentruntime.controls.active",
			"agentruntime.signals.stalled", "agentruntime.ops.scan_age",
			"agentruntime.signals.stalled_unconfirmed", "agentruntime.ops.confirm_backlog",
			"agentruntime.ops.leader",
		},
		"overview.json": {
			"agentruntime.runs.in_progress", "agentruntime.approvals.pending",
			"agentruntime.runs.held",
		},
		// The paused-invocation exporter and its query proxy (R3 Task 16e).
		"restate.json": {
			"agentruntime.restate.invocations.paused", "agentruntime.restate.exporter.up",
			"agentruntime.restate.exporter.scrape_age", "agentruntime.restate.query_proxy.refused",
			"agentruntime.restate.exporter.scrape_failures",
		},
	}
	byDashboard := map[string]map[string]bool{}
	for name := range required {
		if _, ok := raw[name]; !ok {
			t.Errorf("dashboard %s is missing", name)
		}
	}
	for _, q := range queries {
		tokens := metricToken.FindAllString(q.query, -1)
		if len(tokens) == 0 {
			t.Errorf("%s: query %q names no agentruntime metric", q.dashboard, q.query)
		}
		for _, tok := range tokens {
			name, ok := streams[tok]
			if !ok {
				t.Errorf("%s: query names %q, which is no instrument in MetricNames()", q.dashboard, tok)
				continue
			}
			used[name] = true
			if byDashboard[q.dashboard] == nil {
				byDashboard[q.dashboard] = map[string]bool{}
			}
			byDashboard[q.dashboard][name] = true
		}
		if _, ok := streams[q.stream]; !ok {
			t.Errorf("%s: panel stream %q is no instrument in MetricNames()", q.dashboard, q.stream)
		}
		for _, label := range queryLabels(q.query) {
			switch label {
			case "le", "service_name":
				continue
			}
			if !telemetry.Allowed(telemetry.SignalMetrics, label) {
				t.Errorf("%s: query uses label %q, which is not on the metric allow-list", q.dashboard, label)
			}
		}
	}
	for dashboard, names := range required {
		for _, name := range names {
			if !byDashboard[dashboard][name] {
				t.Errorf("%s: no query names %s", dashboard, name)
			}
		}
	}
	var unused []string
	for _, name := range telemetry.MetricNames() {
		if !used[name] {
			unused = append(unused, name)
		}
	}
	sort.Strings(unused)
	if len(unused) > 0 {
		t.Logf("instruments on no dashboard yet: %v", unused)
	}
}

// TestDashboardsNeutral proves no dashboard names a stream, org, host or
// service outside agent-runtime*: every query filters on the service prefix
// and nothing else that is not a runtime label, so the dashboards load into
// any OpenObserve.
func TestDashboardsNeutral(t *testing.T) {
	raw, queries := loadDashboards(t)
	for _, q := range queries {
		if !strings.Contains(q.query, serviceFilter) {
			t.Errorf("%s: query %q does not filter on %s", q.dashboard, q.query, serviceFilter)
		}
		for _, m := range matcherBlock.FindAllStringSubmatch(q.query, -1) {
			for _, part := range strings.Split(m[1], ",") {
				part = strings.TrimSpace(part)
				if strings.HasPrefix(part, "service_name") && part != serviceFilter {
					t.Errorf("%s: service matcher %q is not %s", q.dashboard, part, serviceFilter)
				}
			}
		}
		if !strings.HasPrefix(q.stream, "agentruntime_") {
			t.Errorf("%s: stream %q is not one of the runtime's", q.dashboard, q.stream)
		}
	}
	forbidden := regexp.MustCompile(`(?i)https?://|localhost|127\.0\.0\.1|\b15080\b|\bkin\b|"org(_id|Id)?"\s*:|"stream_name"|"host"`)
	for name, data := range raw {
		if loc := forbidden.FindIndex(data); loc != nil {
			t.Errorf("%s names a host, org or foreign stream: %q", name, data[loc[0]:loc[1]])
		}
	}
}

// TestDashboardOpsGaugesMaxAcrossInstances proves every dashboard query over an
// ops gauge takes the max across instances: each runtime instance scans the
// whole store and reports the same value, so a sum would multiply it by the
// number of replicas.
func TestDashboardOpsGaugesMaxAcrossInstances(t *testing.T) {
	_, queries := loadDashboards(t)
	gauges := map[string]bool{}
	for _, name := range telemetry.OpsGaugeNames() {
		gauges[strings.ReplaceAll(name, ".", "_")] = true
	}
	// ops.leader is a per-instance flag, not a per-store value: its sum is the
	// number of lease holders (0 and 2 are both faults), so it is exempt.
	delete(gauges, "agentruntime_ops_leader")
	checked := 0
	for _, q := range queries {
		onGauge := false
		for _, tok := range metricToken.FindAllString(q.query, -1) {
			if gauges[tok] {
				onGauge = true
			}
		}
		if !onGauge {
			continue
		}
		checked++
		if !strings.HasPrefix(strings.TrimSpace(q.query), "max by") || regexp.MustCompile(`\b(sum|count|avg)\b`).MatchString(q.query) {
			t.Errorf("%s: query %q over an ops gauge must be a max by (...) with no sum, count or avg", q.dashboard, q.query)
		}
	}
	if checked == 0 {
		t.Fatal("no dashboard query reads an ops gauge")
	}
}

// TestDashboardShowsLeaseHolderCount proves the signals dashboard sums
// agentruntime.ops.leader across instances, so both "no holder" (0) and "two
// holders" (2) show.
func TestDashboardShowsLeaseHolderCount(t *testing.T) {
	_, queries := loadDashboards(t)
	for _, q := range queries {
		if q.dashboard == "signals.json" && strings.HasPrefix(q.query, "sum(agentruntime_ops_leader{") {
			return
		}
	}
	t.Fatal("signals.json has no sum(agentruntime_ops_leader{...}) panel")
}
