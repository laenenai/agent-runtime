package events_test

import (
	"encoding/json"
	"testing"

	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// TestEventJSONFields proves the four id fields marshal under their JSON names,
// and that an empty field is omitted except event_id, which is always present.
func TestEventJSONFields(t *testing.T) {
	t.Parallel()

	full := events.Event{
		TenantKey:     tenancy.KeyFor("https://tests.example", "t1"),
		RunID:         "r1",
		EventID:       "ev-1",
		CorrelationID: "corr-1",
		CausationID:   "cause-1",
		TraceID:       "trace-1",
		Type:          events.RunStarted,
	}
	b, err := json.Marshal(full)
	if err != nil {
		t.Fatalf("marshal full event: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal full event: %v", err)
	}
	for key, want := range map[string]string{
		"event_id":       "ev-1",
		"correlation_id": "corr-1",
		"causation_id":   "cause-1",
		"trace_id":       "trace-1",
	} {
		if got[key] != want {
			t.Errorf("full event %s = %v, want %q", key, got[key], want)
		}
	}

	empty := events.Event{TenantKey: tenancy.KeyFor("https://tests.example", "t1"), RunID: "r1", Type: events.RunStarted}
	b, err = json.Marshal(empty)
	if err != nil {
		t.Fatalf("marshal empty event: %v", err)
	}
	got = map[string]any{}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal empty event: %v", err)
	}
	if _, ok := got["event_id"]; !ok {
		t.Errorf("empty event omits event_id: %s", b)
	}
	for _, key := range []string{"correlation_id", "causation_id", "trace_id"} {
		if _, ok := got[key]; ok {
			t.Errorf("empty event includes %s: %s", key, b)
		}
	}
}
