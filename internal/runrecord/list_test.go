package runrecord_test

import (
	"context"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestListSkipsAndCountsMalformedRecords proves one bad record from any tenant
// cannot break the whole scan: List skips it, returns the good records, and
// counts each skipped record on agentruntime.app.refusals with app unknown.
func TestListSkipsAndCountsMalformedRecords(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	good := runrecord.Record{
		TenantKey: tk,
		IssuerKey: tenancy.IssuerKeyFor("iss-a"),
		AT:        "at_1",
		MJTI:      "mjti_1",
		State:     runrecord.StateHeld,
	}
	if err := store.Put(ctx, "run-good", good); err != nil {
		t.Fatalf("Put good: %v", err)
	}
	kv, err := js.KeyValue(ctx, runrecord.BucketRuns)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	// One record that is not JSON at all, from another tenant.
	badKey, err := runrecord.Key(tenancy.KeyFor("iss-b", "tenant-2"), "run-bad")
	if err != nil {
		t.Fatalf("runrecord.Key: %v", err)
	}
	if _, err := kv.Put(ctx, badKey, []byte("{not-json")); err != nil {
		t.Fatalf("put malformed record: %v", err)
	}
	// One decodable record whose pending approval violates the id contract.
	invalidApproval := `{"tenant_key":"` + tk.String() + `","issuer_key":"` + tenancy.IssuerKeyFor("iss-a").String() + `","at":"at_1","mjti":"mjti_1","state":"held","pending_approval":"not a valid id"}`
	invalidKey, err := runrecord.Key(tk, "run-invalid")
	if err != nil {
		t.Fatalf("runrecord.Key invalid: %v", err)
	}
	if _, err := kv.Put(ctx, invalidKey, []byte(invalidApproval)); err != nil {
		t.Fatalf("put invalid-approval record: %v", err)
	}

	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	entries, err := store.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 1 || entries[0].Run != "run-good" {
		t.Fatalf("List = %+v, want only run-good", entries)
	}
	var count int64
	for _, p := range collect() {
		if p.Name != "agentruntime.app.refusals" || p.Labels["reason"] != "record_undecodable" {
			continue
		}
		if p.Labels["app"] != "unknown" || p.Labels["typ"] != "run" {
			t.Errorf("record_undecodable labels = %v, want app=unknown typ=run", p.Labels)
		}
		count += p.Value
	}
	if count != 2 {
		t.Errorf("skipped records counted = %d, want 2", count)
	}
}

// TestListKeepsLegacyCancelledRecord: a cancelled record written before the
// stop reason was recorded is a valid old record, not a malformed one. List
// returns it with an empty reason and counts no refusal.
func TestListKeepsLegacyCancelledRecord(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	kv, err := js.KeyValue(ctx, runrecord.BucketRuns)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	key, err := runrecord.Key(tk, "run-old")
	if err != nil {
		t.Fatalf("runrecord.Key: %v", err)
	}
	legacy := `{"tenant_key":"` + tk.String() + `","issuer_key":"` + tenancy.IssuerKeyFor("iss-a").String() + `","at":"at_1","mjti":"mjti_1","state":"cancelled"}`
	if _, err := kv.Put(ctx, key, []byte(legacy)); err != nil {
		t.Fatalf("put legacy record: %v", err)
	}

	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	entries, err := store.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 1 || entries[0].Run != "run-old" ||
		entries[0].Record.State != runrecord.StateCancelled || entries[0].Record.StopReason != "" {
		t.Fatalf("List = %+v, want the legacy cancelled record with no reason", entries)
	}
	for _, p := range collect() {
		if p.Name == "agentruntime.app.refusals" && p.Labels["reason"] == "record_undecodable" && p.Value != 0 {
			t.Fatalf("legacy record counted as undecodable: %v", p.Value)
		}
	}
}
