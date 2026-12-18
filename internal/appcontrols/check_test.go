package appcontrols

import (
	"context"
	"testing"
	"time"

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
	if got, err := store.ApplyStop(ctx, k, stopCmd(10, spaceTarget, decided, 0, "space"), now); err != nil || got != Applied {
		t.Fatalf("space stop = %v, %v", got, err)
	}
	// Separate targets have separate seq spaces: seq 1 is not stale here.
	if got, err := store.ApplyStop(ctx, k, stopCmd(1, tenantTarget, decided, 0, "tenant"), now); err != nil || got != Applied {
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
	if got, err := store.ApplyStop(ctx, k, stopCmd(1, target, now.Unix(), 0, "space stop"), now); err != nil || got != Applied {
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
	if got, err := store.ApplyStop(ctx, k, stopCmd(1, target, now.Unix(), 0, "space stop"), now); err != nil || got != Applied {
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
	if got, err := store.ApplyStop(ctx, k, stopCmd(1, skill, decided, 0, "space stop"), now); err != nil || got != Applied {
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
	if got, err := store.ApplyStop(ctx, k, stopCmd(1, tenant, decided, 0, "tenant stop"), now); err != nil || got != Applied {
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
	if got, err := store.ApplyStop(ctx, k, stopCmd(1, pinned, decided, 0, "bad version"), now); err != nil || got != Applied {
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
	if got, err := store.ApplyStop(ctx, k, stopCmd(1, unpinned, decided, 0, "all versions"), now); err != nil || got != Applied {
		t.Fatalf("unpinned stop = %v, %v", got, err)
	}
	for _, hash := range []string{hashA, hashB} {
		if _, stopped, err := store.CheckRun(ctx, scope(hash), now); err != nil || !stopped {
			t.Fatalf("unpinned stop did not stop %s: %v, %v", hash, stopped, err)
		}
	}
}

func TestUnknownSpaceAccepted(t *testing.T) {
	store, js, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	target := appauth.ControlTarget{Kind: "skill", Name: "org/guarded", Space: "spc_unknown"}
	if got, err := store.ApplyStop(ctx, k, stopCmd(1, target, now.Unix(), 0, "unknown space"), now); err != nil || got != Applied {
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
		name string
		key  string
	}{
		{"app record", StopKey(k, "tool", "other", "", "")},
		{"appcancel record", "appcancel." + k.String() + ".at_1.mjti_1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			collect, restore := telemetry.InstallTestMetricReader()
			defer restore()
			store, js, k := openRecordsStore(t)
			ctx := recordsContext(t)
			now := time.Now().UTC()
			kv, err := js.KeyValue(ctx, natsx.KVControls)
			if err != nil {
				t.Fatalf("KeyValue: %v", err)
			}
			if _, err := kv.Put(ctx, tc.key, []byte("{not-json")); err != nil {
				t.Fatalf("put bad record: %v", err)
			}
			sc := RunScope{TK: k, AT: "at_1", Run: "run-1", SpaceKnown: true}
			stop, stopped, err := store.CheckRun(ctx, sc, now)
			if err != nil || !stopped {
				t.Fatalf("CheckRun with undecodable record = %+v, %v, %v; want stopped", stop, stopped, err)
			}
			var count int64
			for _, p := range collect() {
				if p.Name == "agentruntime.app.refusals" && p.Labels["reason"] == "record_undecodable" {
					count += p.Value
				}
			}
			if count == 0 {
				t.Fatal("record_undecodable refusal was not counted")
			}
		})
	}
}

var _ = context.Background
