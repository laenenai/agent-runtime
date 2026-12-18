package appcontrols

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

func TestEndThreadTombstoneKeyAndEnded(t *testing.T) {
	store, js, _ := openRecordsStore(t)
	ctx := recordsContext(t)
	issuer := tenancy.IssuerKeyFor(testIssuer)
	const at = "at_01JTENDTHREAD000000000000001"
	now := time.Now().UTC().Truncate(time.Second)

	ended, err := store.Ended(ctx, issuer, at)
	if err != nil || ended {
		t.Fatalf("Ended before end_thread = %v, %v; want false, nil", ended, err)
	}
	key, err := EndKey(issuer, at)
	if err != nil {
		t.Fatalf("EndKey: %v", err)
	}
	wantKey := "appended." + issuer.String() + "." + at
	if key != wantKey {
		t.Fatalf("EndKey = %q, want %q", key, wantKey)
	}
	if strings.Contains(key, testTenant) {
		t.Fatalf("tombstone key carries tenant data: %q", key)
	}

	if res, err := store.MarkEnded(ctx, issuer, at, now); err != nil || res != Applied {
		t.Fatalf("MarkEnded = %v, %v; want applied", res, err)
	}
	ended, err = store.Ended(ctx, issuer, at)
	if err != nil || !ended {
		t.Fatalf("Ended after end_thread = %v, %v; want true, nil", ended, err)
	}

	kv, err := js.KeyValue(ctx, natsx.KVThreadEnds)
	if err != nil {
		t.Fatalf("KeyValue(%s): %v", natsx.KVThreadEnds, err)
	}
	st, err := kv.Status(ctx)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if st.History() != 1 {
		t.Errorf("threadends history = %d, want 1", st.History())
	}
	if st.TTL() != 0 {
		t.Errorf("threadends TTL = %s, want 0 (never expired)", st.TTL())
	}
	entry, err := kv.Get(ctx, key)
	if err != nil {
		t.Fatalf("Get(%q): %v", key, err)
	}
	var raw map[string]any
	if err := json.Unmarshal(entry.Value(), &raw); err != nil {
		t.Fatalf("tombstone value is not JSON: %v", err)
	}
	if len(raw) != 1 || raw["ended_at"] != float64(now.Unix()) {
		t.Fatalf("tombstone value = %v, want only {ended_at: %d}", raw, now.Unix())
	}
	if strings.Contains(string(entry.Value()), testTenant) || strings.Contains(string(entry.Value()), testIssuer) {
		t.Fatalf("tombstone value carries tenant or issuer data: %s", entry.Value())
	}

	// A re-signed copy (same target, fresh command) answers stale and leaves the
	// first tombstone in place.
	if res, err := store.MarkEnded(ctx, issuer, at, now.Add(time.Second)); err != nil || res != Stale {
		t.Fatalf("second MarkEnded = %v, %v; want stale", res, err)
	}
	entry, err = kv.Get(ctx, key)
	if err != nil {
		t.Fatalf("Get after re-sign: %v", err)
	}
	if err := json.Unmarshal(entry.Value(), &raw); err != nil || raw["ended_at"] != float64(now.Unix()) {
		t.Fatalf("tombstone changed on a stale copy: %s", entry.Value())
	}

	// The tombstone is keyed by issuer and thread: another thread of the same
	// issuer, and the same thread id under another issuer, are not ended. The
	// derived thread id is issuer-scoped, and the tenant key never reaches the
	// tombstone (plan: appended.<issuer key>.<at>).
	if ended, err := store.Ended(ctx, issuer, "at_01JTENDTHREAD000000000000002"); err != nil || ended {
		t.Errorf("Ended for another thread = %v, %v; want false", ended, err)
	}
	otherIssuer := tenancy.IssuerKeyFor("https://other.example")
	if ended, err := store.Ended(ctx, otherIssuer, at); err != nil || ended {
		t.Errorf("Ended for another issuer = %v, %v; want false", ended, err)
	}
	otherKey, err := EndKey(otherIssuer, at)
	if err != nil {
		t.Fatalf("EndKey for other issuer: %v", err)
	}
	if otherKey == key {
		t.Errorf("tombstone key is not issuer-scoped: both %q", key)
	}
	if res, err := store.MarkEnded(ctx, otherIssuer, at, now); err != nil || res != Applied {
		t.Errorf("MarkEnded for other issuer = %v, %v; want applied", res, err)
	}
	if ended, err := store.Ended(ctx, issuer, at); err != nil || !ended {
		t.Errorf("Ended for the original issuer after ending the other = %v, %v; want true", ended, err)
	}

	// The tombstone survives reopening the store.
	restarted, err := Open(ctx, js)
	if err != nil {
		t.Fatalf("Open after restart: %v", err)
	}
	if ended, err := restarted.Ended(ctx, issuer, at); err != nil || !ended {
		t.Errorf("Ended after restart = %v, %v; want true", ended, err)
	}
}

func TestEndThreadTombstoneValidates(t *testing.T) {
	store, _, _ := openRecordsStore(t)
	ctx := recordsContext(t)
	issuer := tenancy.IssuerKeyFor(testIssuer)
	now := time.Now().UTC()

	bad := []struct {
		name   string
		issuer tenancy.IssuerKey
		at     string
	}{
		{"zero issuer", tenancy.IssuerKey{}, "at_1"},
		{"invalid issuer", func() tenancy.IssuerKey { k, _ := tenancy.ParseIssuerKey("not-a-key"); return k }(), "at_1"},
		{"empty thread", issuer, ""},
		{"invalid thread", issuer, "bad.thread"},
		{"overlong thread", issuer, strings.Repeat("a", 65)},
	}
	for _, tc := range bad {
		if _, err := EndKey(tc.issuer, tc.at); err == nil {
			t.Errorf("%s: EndKey accepted the target", tc.name)
		}
		if _, err := store.MarkEnded(ctx, tc.issuer, tc.at, now); err == nil {
			t.Errorf("%s: MarkEnded accepted the target", tc.name)
		}
		if _, err := store.Ended(ctx, tc.issuer, tc.at); err == nil {
			t.Errorf("%s: Ended accepted the target", tc.name)
		}
	}
	if _, err := store.MarkEnded(ctx, issuer, "at_1", time.Unix(0, 0)); err == nil {
		t.Error("MarkEnded accepted a zero time")
	}
}

func TestEndThreadTombstoneUndecodableFailsClosed(t *testing.T) {
	store, js, _ := openRecordsStore(t)
	ctx := recordsContext(t)
	issuer := tenancy.IssuerKeyFor(testIssuer)
	const at = "at_01JTENDTHREAD000000000000003"
	key, err := EndKey(issuer, at)
	if err != nil {
		t.Fatalf("EndKey: %v", err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVThreadEnds)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	if _, err := kv.Put(ctx, key, []byte("not a tombstone")); err != nil {
		t.Fatalf("Put corrupt tombstone: %v", err)
	}
	if _, err := store.Ended(ctx, issuer, at); err == nil {
		t.Fatal("Ended accepted an undecodable tombstone")
	}
	if _, err := store.MarkEnded(ctx, issuer, at, time.Now().UTC()); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("MarkEnded on an undecodable tombstone error = %v, want ErrInvalidRecord", err)
	}
}
