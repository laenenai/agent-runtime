package appcontrols

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

func TestSpaceAndTenantStopsAreSeparateTargets(t *testing.T) {
	store, js, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	decided := now.Unix()

	spaceTarget := appauth.ControlTarget{Kind: "skill", Name: "org/guarded", Space: "spc_1"}
	tenantTarget := appauth.ControlTarget{Kind: "skill", Name: "org/guarded"}
	spaceKey := StopKey(k, "skill", "org/guarded", "", "spc_1")
	tenantKey := StopKey(k, "skill", "org/guarded", "", "")
	if spaceKey == tenantKey {
		t.Fatal("space-scoped and tenant-wide stops share a key")
	}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(10, spaceTarget, decided, 0, "space"), now); err != nil || got != Applied {
		t.Fatalf("space stop = %v, %v", got, err)
	}
	// Separate targets have separate seq spaces: seq 1 is not stale here.
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(1, tenantTarget, decided, 0, "tenant"), now); err != nil || got != Applied {
		t.Fatalf("tenant-wide stop after space seq 10 = %v, %v; want applied", got, err)
	}
	spaceRec := readStoredRecord(ctx, t, js, k, "skill", "org/guarded", "", "spc_1")
	tenantRec := readStoredRecord(ctx, t, js, k, "skill", "org/guarded", "", "")
	if spaceRec.Seq != 10 || tenantRec.Seq != 1 {
		t.Fatalf("records = space %+v tenant %+v, want seq 10 and 1", spaceRec, tenantRec)
	}
}

func TestSpaceStopsPerSpace(t *testing.T) {
	store, _, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	target := appauth.ControlTarget{Kind: "skill", Name: "org/guarded", Space: "spc_1"}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(1, target, now.Unix(), 0, "space stop"), now); err != nil || got != Applied {
		t.Fatalf("ApplyStop = %v, %v", got, err)
	}
	base := RunScope{
		TK: k, AT: "at_1", Run: "run-1", SpaceKnown: true,
		Skills: []SkillRef{{Name: "org/guarded", Hash: "sha256:abc"}},
	}
	inSpace := base
	inSpace.Space = "spc_1"
	if _, stopped, err := store.CheckRun(ctx, inSpace, now); err != nil || !stopped {
		t.Fatalf("run in spc_1 = stopped %v, err %v; want stopped", stopped, err)
	}
	otherSpace := base
	otherSpace.Space = "spc_2"
	if _, stopped, err := store.CheckRun(ctx, otherSpace, now); err != nil || stopped {
		t.Fatalf("run in spc_2 = stopped %v, err %v; want not stopped", stopped, err)
	}
}

func TestSpaceStopNeverMatchesEmptySpace(t *testing.T) {
	store, _, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	target := appauth.ControlTarget{Kind: "skill", Name: "org/guarded", Space: "spc_1"}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(1, target, now.Unix(), 0, "space stop"), now); err != nil || got != Applied {
		t.Fatalf("ApplyStop = %v, %v", got, err)
	}
	sc := RunScope{
		TK: k, AT: "at_1", Run: "run-1", Space: "", SpaceKnown: true,
		Skills: []SkillRef{{Name: "org/guarded", Hash: "sha256:abc"}},
	}
	if _, stopped, err := store.CheckRun(ctx, sc, now); err != nil || stopped {
		t.Fatalf("space stop matched a run with no space: stopped %v, err %v", stopped, err)
	}
}

func TestSpaceUnknownFailsClosed(t *testing.T) {
	store, _, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	sc := RunScope{TK: k, AT: "at_1", Run: "run-1", SpaceKnown: false}
	if _, stopped, err := store.CheckRun(ctx, sc, now); err != nil {
		t.Fatalf("CheckRun: %v", err)
	} else if !stopped {
		t.Fatal("CheckRun with an unknown space did not fail closed")
	}
}

func TestSpaceStopThreeThreadKinds(t *testing.T) {
	store, _, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	decided := now.Unix()
	skill := appauth.ControlTarget{Kind: "skill", Name: "org/guarded", Space: "spc_1"}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(1, skill, decided, 0, "space stop"), now); err != nil || got != Applied {
		t.Fatalf("space stop = %v, %v", got, err)
	}
	threads := []struct {
		name     string
		space    string
		known    bool
		wantStop bool
	}{
		{"space conversation", "spc_1", true, true},
		{"private assistant under a space", "spc_1", true, true},
		{"direct conversation", "", true, false},
		{"private assistant under a direct conversation", "", true, false},
	}
	for i, tc := range threads {
		sc := RunScope{
			TK: k, AT: "at_thread_" + string(rune('a'+i)), Run: "run-" + string(rune('a'+i)),
			Space: tc.space, SpaceKnown: tc.known,
			Skills: []SkillRef{{Name: "org/guarded", Hash: "sha256:abc"}},
		}
		if _, stopped, err := store.CheckRun(ctx, sc, now); err != nil || stopped != tc.wantStop {
			t.Errorf("%s: stopped=%v err=%v, want %v", tc.name, stopped, err, tc.wantStop)
		}
	}

	tenant := appauth.ControlTarget{Kind: "tenant"}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(1, tenant, decided, 0, "tenant stop"), now); err != nil || got != Applied {
		t.Fatalf("tenant stop = %v, %v", got, err)
	}
	for i, tc := range threads {
		sc := RunScope{
			TK: k, AT: "at_thread_" + string(rune('a'+i)), Run: "run-" + string(rune('a'+i)),
			Space: tc.space, SpaceKnown: tc.known,
		}
		if _, stopped, err := store.CheckRun(ctx, sc, now); err != nil || !stopped {
			t.Errorf("tenant stop did not stop %s: stopped=%v err=%v", tc.name, stopped, err)
		}
	}
}

func TestPinnedVersionStop(t *testing.T) {
	store, _, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	decided := now.Unix()
	const hashA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const hashB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	pinned := appauth.ControlTarget{Kind: "skill", Name: "org/guarded", Hash: hashA}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(1, pinned, decided, 0, "bad version"), now); err != nil || got != Applied {
		t.Fatalf("pinned stop = %v, %v", got, err)
	}
	scope := func(hash string) RunScope {
		return RunScope{
			TK: k, AT: "at_1", Run: "run-1", SpaceKnown: true,
			Skills: []SkillRef{{Name: "org/guarded", Hash: hash}},
		}
	}
	if _, stopped, err := store.CheckRun(ctx, scope(hashA), now); err != nil || !stopped {
		t.Fatalf("pinned stop did not stop hashA: %v, %v", stopped, err)
	}
	if _, stopped, err := store.CheckRun(ctx, scope(hashB), now); err != nil || stopped {
		t.Fatalf("pinned stop stopped hashB: %v, %v", stopped, err)
	}
	// A stop without a hash stops every version.
	unpinned := appauth.ControlTarget{Kind: "skill", Name: "org/guarded"}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(1, unpinned, decided, 0, "all versions"), now); err != nil || got != Applied {
		t.Fatalf("unpinned stop = %v, %v", got, err)
	}
	for _, hash := range []string{hashA, hashB} {
		if _, stopped, err := store.CheckRun(ctx, scope(hash), now); err != nil || !stopped {
			t.Fatalf("unpinned stop did not stop %s: %v, %v", hash, stopped, err)
		}
	}
}

// TestThreadStopSurvivesSpaceMove proves a thread stop is keyed by the thread
// alone: after the thread moves to another space the stop still applies.
func TestThreadStopSurvivesSpaceMove(t *testing.T) {
	store, _, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	at := appauth.InternalThreadID(testIssuer, "s1")
	target := appauth.ControlTarget{Kind: "thread", ID: "s1", Space: "spc_1"}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(1, target, now.Unix(), 0, "thread stop"), now); err != nil || got != Applied {
		t.Fatalf("ApplyStop thread with space = %v, %v; want applied", got, err)
	}
	sc := RunScope{TK: k, AT: at, Run: "run-1", Space: "spc_2", SpaceKnown: true}
	stop, stopped, err := store.CheckRun(ctx, sc, now)
	if err != nil || !stopped || stop.Kind != "thread" {
		t.Fatalf("CheckRun in moved space = %+v, %v, %v; want thread stop", stop, stopped, err)
	}
}

// TestThreadStopSurvivesClearedSpace proves a thread stop still applies after
// the thread's space is cleared.
func TestThreadStopSurvivesClearedSpace(t *testing.T) {
	store, _, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	at := appauth.InternalThreadID(testIssuer, "s1")
	target := appauth.ControlTarget{Kind: "thread", ID: "s1", Space: "spc_1"}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(1, target, now.Unix(), 0, "thread stop"), now); err != nil || got != Applied {
		t.Fatalf("ApplyStop thread with space = %v, %v; want applied", got, err)
	}
	sc := RunScope{TK: k, AT: at, Run: "run-1", Space: "", SpaceKnown: true}
	stop, stopped, err := store.CheckRun(ctx, sc, now)
	if err != nil || !stopped || stop.Kind != "thread" {
		t.Fatalf("CheckRun with cleared space = %+v, %v, %v; want thread stop", stop, stopped, err)
	}
}

// TestThreadStopResumeSeqOneRecord proves a thread stop with a space and a
// later resume without one share one record and one seq space.
func TestThreadStopResumeSeqOneRecord(t *testing.T) {
	store, js, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	decided := now.Unix()
	at := appauth.InternalThreadID(testIssuer, "s1")
	stopTarget := appauth.ControlTarget{Kind: "thread", ID: "s1", Space: "spc_1"}
	resumeTarget := appauth.ControlTarget{Kind: "thread", ID: "s1"}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(5, stopTarget, decided, 0, "thread stop"), now); err != nil || got != Applied {
		t.Fatalf("stop seq 5 = %v, %v; want applied", got, err)
	}
	if got, _, err := store.ApplyStop(ctx, k, resumeCmd(6, resumeTarget, decided), now); err != nil || got != Applied {
		t.Fatalf("resume seq 6 = %v, %v; want applied", got, err)
	}
	rec := readStoredRecord(ctx, t, js, k, "thread", at, "", "")
	if rec.Seq != 6 || rec.State != StateResumed || rec.Version != 2 {
		t.Fatalf("record = %+v, want seq 6 resumed version 2", rec)
	}
	// A different-space resume does not create a second record: seq 4 is stale
	// against the single record's seq 6.
	otherSpace := appauth.ControlTarget{Kind: "thread", ID: "s1", Space: "spc_2"}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(4, otherSpace, decided, 0, "old stop"), now); err != nil || got != Stale {
		t.Fatalf("older stop with another space = %v, %v; want stale", got, err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	keys, err := kv.Keys(ctx)
	if err != nil {
		t.Fatalf("Keys: %v", err)
	}
	prefix := "app." + k.String() + "."
	count := 0
	for _, key := range keys {
		if len(key) >= len(prefix) && key[:len(prefix)] == prefix {
			count++
			if key != StopKey(k, "thread", at, "", "") {
				t.Fatalf("unexpected app key %q", key)
			}
		}
	}
	if count != 1 {
		t.Fatalf("tenant app keys = %d, want exactly one thread record", count)
	}
}

// TestThreadCheckDropsLegacySpaceCandidate proves CheckRun no longer looks for
// a (thread, space) key: space on a thread target is a check, not part of the
// target, so a legacy record keyed with the space has no effect.
func TestThreadCheckDropsLegacySpaceCandidate(t *testing.T) {
	store, js, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	at := appauth.InternalThreadID(testIssuer, "s1")
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	legacy := Record{Seq: 1, State: StateStopped, Decided: now.Unix(), Version: 1, ReasonPresent: true, Reason: "legacy"}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatalf("encode legacy: %v", err)
	}
	if _, err := kv.Put(ctx, StopKey(k, "thread", at, "", "spc_1"), raw); err != nil {
		t.Fatalf("put legacy record: %v", err)
	}
	sc := RunScope{TK: k, AT: at, Run: "run-1", Space: "spc_1", SpaceKnown: true}
	if _, stopped, err := store.CheckRun(ctx, sc, now); err != nil || stopped {
		t.Fatalf("CheckRun = stopped %v, err %v; want the legacy (thread, space) record ignored", stopped, err)
	}
}

// recordingKV records which listing and read calls CheckRun makes.
type recordingKV struct {
	jetstream.KeyValue
	keysCalled int
	filters    [][]string
	gets       []string
}

func (r *recordingKV) Keys(context.Context, ...jetstream.WatchOpt) ([]string, error) {
	r.keysCalled++
	return nil, context.DeadlineExceeded
}

func (r *recordingKV) ListKeysFiltered(ctx context.Context, filters ...string) (jetstream.KeyLister, error) {
	r.filters = append(r.filters, append([]string(nil), filters...))
	return r.KeyValue.ListKeysFiltered(ctx, filters...)
}

func (r *recordingKV) Get(ctx context.Context, key string) (jetstream.KeyValueEntry, error) {
	r.gets = append(r.gets, key)
	return r.KeyValue.Get(ctx, key)
}

// TestCheckRunListsOnlyTenantKeys proves CheckRun lists only the tenant's app
// and appcancel keys, never the whole controls bucket, and never reads another
// tenant's records.
func TestCheckRunListsOnlyTenantKeys(t *testing.T) {
	store, js, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	other := tenancy.KeyFor(testIssuer, "t2")
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	// Another tenant's malformed record must neither be read nor fail this
	// tenant's check closed.
	if _, err := kv.Put(ctx, StopKey(other, "tool", "other", "", ""), []byte("{not-json")); err != nil {
		t.Fatalf("put other tenant record: %v", err)
	}
	target := appauth.ControlTarget{Kind: "tool", Name: "guarded"}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(1, target, now.Unix(), 0, "tool stop"), now); err != nil || got != Applied {
		t.Fatalf("ApplyStop = %v, %v; want applied", got, err)
	}
	rec := &recordingKV{KeyValue: store.kv}
	store.kv = rec
	cancels := &recordingKV{KeyValue: store.cancels}
	store.cancels = cancels
	sc := RunScope{TK: k, AT: "at_1", Run: "run-1", SpaceKnown: true, Tools: []string{"guarded"}}
	stop, stopped, err := store.CheckRun(ctx, sc, now)
	if err != nil || !stopped || stop.Kind != "tool" {
		t.Fatalf("CheckRun = %+v, %v, %v; want the tenant's tool stop", stop, stopped, err)
	}
	if rec.keysCalled != 0 || cancels.keysCalled != 0 {
		t.Fatalf("CheckRun used the unfiltered Keys listing %d times", rec.keysCalled+cancels.keysCalled)
	}
	wantApp := "app." + k.String() + ".>"
	wantCancel := "appcancel." + k.String() + ".>"
	if len(rec.filters) != 1 || len(rec.filters[0]) != 1 || rec.filters[0][0] != wantApp {
		t.Errorf("controls filters = %v, want [[%q]]", rec.filters, wantApp)
	}
	if len(cancels.filters) != 1 || len(cancels.filters[0]) != 1 || cancels.filters[0][0] != wantCancel {
		t.Errorf("app_cancels filters = %v, want [[%q]]", cancels.filters, wantCancel)
	}
	for _, key := range append(rec.gets, cancels.gets...) {
		if tk, ok := TenantKeyOfKey(key); !ok || tk != k {
			t.Errorf("CheckRun read another tenant's key %q", key)
		}
	}
}

func TestUnknownSpaceAccepted(t *testing.T) {
	store, js, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	target := appauth.ControlTarget{Kind: "skill", Name: "org/guarded", Space: "spc_unknown"}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(1, target, now.Unix(), 0, "unknown space"), now); err != nil || got != Applied {
		t.Fatalf("unknown-space stop = %v, %v; want accepted", got, err)
	}
	rec := readStoredRecord(ctx, t, js, k, "skill", "org/guarded", "", "spc_unknown")
	if rec.Seq != 1 || rec.State != StateStopped {
		t.Fatalf("stored = %+v, want stopped seq 1", rec)
	}
}

func TestAppRecordUndecodableFailsClosed(t *testing.T) {
	k := tenancy.KeyFor(testIssuer, testTenant)
	cases := []struct {
		name   string
		key    string
		bucket string
	}{
		{"app record", StopKey(k, "tool", "other", "", ""), natsx.KVControls},
		{"appcancel record", "appcancel." + k.String() + ".at_1.mjti_1", natsx.KVAppCancels},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			collect, restore := telemetry.InstallTestMetricReader()
			defer restore()
			store, js, k := openRecordsStore(t)
			ctx := recordsContext(t)
			now := time.Now().UTC()
			kv, err := js.KeyValue(ctx, tc.bucket)
			if err != nil {
				t.Fatalf("KeyValue: %v", err)
			}
			if _, err := kv.Put(ctx, tc.key, []byte("{not-json")); err != nil {
				t.Fatalf("put bad record: %v", err)
			}
			sc := RunScope{TK: k, AT: "at_1", Run: "run-1", SpaceKnown: true, App: "app"}
			stop, stopped, err := store.CheckRun(ctx, sc, now)
			if err != nil || !stopped {
				t.Fatalf("CheckRun with undecodable record = %+v, %v, %v; want stopped", stop, stopped, err)
			}
			// Without a registry name the run still fails closed, and nothing
			// is recorded: no metric carries an empty app.
			unnamed := sc
			unnamed.App = ""
			if stop, stopped, err := store.CheckRun(ctx, unnamed, now); err != nil || !stopped {
				t.Fatalf("CheckRun without an app = %+v, %v, %v; want stopped", stop, stopped, err)
			}
			var count int64
			for _, p := range collect() {
				if p.Name != "agentruntime.app.refusals" {
					continue
				}
				if p.Labels["app"] != "app" {
					t.Errorf("refusal app = %q, want the run's registry name app", p.Labels["app"])
				}
				if p.Labels["reason"] == "record_undecodable" {
					count += p.Value
				}
			}
			if count != 1 {
				t.Fatalf("record_undecodable refusals = %d, want 1 (the named run's)", count)
			}
		})
	}
}

var _ = context.Background
