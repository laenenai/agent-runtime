package appcontrols

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

const (
	testIssuer = "https://app.example"
	testTenant = "t1"
)

func recordsContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func openRecordsStore(t *testing.T) (*Store, jetstream.JetStream, tenancy.Key) {
	t.Helper()
	_, js := testenv.NATS(t)
	ctx := recordsContext(t)
	store, err := Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return store, js, tenancy.KeyFor(testIssuer, testTenant)
}

func stopCmd(seq uint64, target appauth.ControlTarget, decided, duration int64, reason string) appauth.ControlCommand {
	return appauth.ControlCommand{
		Iss:             testIssuer,
		Tenant:          testTenant,
		Action:          "stop",
		Reason:          reason,
		JTI:             "jti-" + string(rune('a'+seq%26)),
		Target:          target,
		Seq:             seq,
		Decided:         decided,
		DurationSeconds: duration,
	}
}

func resumeCmd(seq uint64, target appauth.ControlTarget, decided int64) appauth.ControlCommand {
	cmd := stopCmd(seq, target, decided, 0, "")
	cmd.Action = "resume"
	return cmd
}

func readStoredRecord(ctx context.Context, t *testing.T, js jetstream.JetStream, tk tenancy.Key, kind, name, hash, space string) Record {
	t.Helper()
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	key := StopKey(tk, kind, name, hash, space)
	entry, err := kv.Get(ctx, key)
	if err != nil {
		t.Fatalf("Get(%q): %v", key, err)
	}
	var rec Record
	if err := json.Unmarshal(entry.Value(), &rec); err != nil {
		t.Fatalf("decode %q: %v", key, err)
	}
	return rec
}

func TestApplyStale(t *testing.T) {
	store, js, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	target := appauth.ControlTarget{Kind: "skill", Name: "org/guarded"}
	decided := now.Unix()

	if got, _, err := store.ApplyStop(ctx, k, stopCmd(2, target, decided, 0, "newer"), now); err != nil || got != Applied {
		t.Fatalf("ApplyStop seq 2 = %v, %v; want applied", got, err)
	}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(1, target, decided, 0, "older"), now); err != nil || got != Stale {
		t.Fatalf("ApplyStop stale seq 1 = %v, %v; want stale", got, err)
	}
	rec := readStoredRecord(ctx, t, js, k, "skill", "org/guarded", "", "")
	if rec.Seq != 2 || rec.State != StateStopped {
		t.Fatalf("record = %+v, want seq 2 stopped", rec)
	}
}

func TestApplySameSeqNewJTI(t *testing.T) {
	store, _, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	target := appauth.ControlTarget{Kind: "skill", Name: "org/guarded"}
	first := stopCmd(3, target, now.Unix(), 0, "one")
	second := stopCmd(3, target, now.Unix(), 0, "two")
	second.JTI = "different-jti"
	if got, _, err := store.ApplyStop(ctx, k, first, now); err != nil || got != Applied {
		t.Fatalf("first ApplyStop = %v, %v; want applied", got, err)
	}
	if got, _, err := store.ApplyStop(ctx, k, second, now); err != nil || got != Repeat {
		t.Fatalf("same-seq new-jti ApplyStop = %v, %v; want repeat", got, err)
	}
}

// TestApplyStopReturnsGoverningRecord proves the returned record is the stored
// decision, not the claims on the retry being processed.
func TestApplyStopReturnsGoverningRecord(t *testing.T) {
	store, js, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	decided := now.Add(-time.Minute).Unix()
	target := appauth.ControlTarget{Kind: "skill", Name: "org/guarded"}

	result, stored, err := store.ApplyStop(ctx, k, stopCmd(3, target, decided, 60, "stored"), now)
	if err != nil || result != Applied {
		t.Fatalf("first ApplyStop = %v, %v; want applied", result, err)
	}
	want := Record{Seq: 3, State: StateStopped, Decided: decided, DurationSeconds: 60, ReasonPresent: true, Reason: "stored", Version: 1}
	if stored != want {
		t.Fatalf("applied record = %+v, want just-written %+v", stored, want)
	}

	retry := resumeCmd(3, target, decided+10)
	retry.Reason = "retry claims"
	result, stored, err = store.ApplyStop(ctx, k, retry, now)
	if err != nil || result != Repeat {
		t.Fatalf("same-seq ApplyStop = %v, %v; want repeat", result, err)
	}
	if stored != want {
		t.Errorf("repeat record = %+v, want stored decision %+v", stored, want)
	}

	result, stored, err = store.ApplyStop(ctx, k, stopCmd(2, target, decided, 0, "stale"), now)
	if err != nil || result != Stale {
		t.Fatalf("lower-seq ApplyStop = %v, %v; want stale", result, err)
	}
	if stored != (Record{}) {
		t.Errorf("stale record = %+v, want zero", stored)
	}

	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	if err := kv.Delete(ctx, StopKey(k, "skill", "org/guarded", "", "")); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	result, stored, err = store.ApplyStop(ctx, k, retry, now)
	if err != nil || result != Repeat {
		t.Fatalf("same-seq after delete = %v, %v; want repeat", result, err)
	}
	restored := readStoredRecord(ctx, t, js, k, "skill", "org/guarded", "", "")
	if stored != restored {
		t.Errorf("tombstone repeat record = %+v, want restored record %+v", stored, restored)
	}
}

func TestStopsSurviveRestart(t *testing.T) {
	store, js, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	target := appauth.ControlTarget{Kind: "skill", Name: "org/guarded"}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(1, target, now.Unix(), 0, "incident"), now); err != nil || got != Applied {
		t.Fatalf("ApplyStop = %v, %v; want applied", got, err)
	}
	restarted, err := Open(ctx, js)
	if err != nil {
		t.Fatalf("Open after restart: %v", err)
	}
	sc := RunScope{
		TK:         k,
		AT:         "at_1",
		Run:        "run-1",
		SpaceKnown: true,
		Skills:     []SkillRef{{Name: "org/guarded", Hash: "sha256:abc"}},
	}
	stop, stopped, err := restarted.CheckRun(ctx, sc, now)
	if err != nil {
		t.Fatalf("CheckRun after restart: %v", err)
	}
	if !stopped || stop.Kind != "skill" || stop.Name != "org/guarded" {
		t.Fatalf("CheckRun after restart = %+v, %v; want skill stop", stop, stopped)
	}
}

func TestTimedStopEndsAtDecided(t *testing.T) {
	store, _, k := openRecordsStore(t)
	ctx := recordsContext(t)
	const decided int64 = 1_800_000_000
	target := appauth.ControlTarget{Kind: "skill", Name: "org/guarded"}
	lateDelivery := time.Unix(decided+120, 0).UTC()
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(1, target, decided, 60, "timed"), lateDelivery); err != nil || got != Applied {
		t.Fatalf("late timed ApplyStop = %v, %v; want applied", got, err)
	}
	sc := RunScope{
		TK: k, AT: "at_1", Run: "run-1", SpaceKnown: true,
		Skills: []SkillRef{{Name: "org/guarded", Hash: "sha256:abc"}},
	}
	if _, stopped, err := store.CheckRun(ctx, sc, time.Unix(decided+59, 0).UTC()); err != nil || !stopped {
		t.Fatalf("CheckRun at decided+59 = stopped %v, err %v; want stopped", stopped, err)
	}
	if _, stopped, err := store.CheckRun(ctx, sc, time.Unix(decided+60, 0).UTC()); err != nil || stopped {
		t.Fatalf("CheckRun at decided+60 = stopped %v, err %v; want not stopped", stopped, err)
	}
}

func TestResumeExactTarget(t *testing.T) {
	store, _, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	decided := now.Unix()
	skill := appauth.ControlTarget{Kind: "skill", Name: "org/guarded"}
	tenant := appauth.ControlTarget{Kind: "tenant"}

	// CTL-5: resuming the skill leaves the tenant-level stop in force.
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(1, skill, decided, 0, "skill"), now); err != nil || got != Applied {
		t.Fatalf("stop skill = %v, %v", got, err)
	}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(1, tenant, decided, 0, "tenant"), now); err != nil || got != Applied {
		t.Fatalf("stop tenant = %v, %v", got, err)
	}
	if got, _, err := store.ApplyStop(ctx, k, resumeCmd(2, skill, decided), now); err != nil || got != Applied {
		t.Fatalf("resume skill = %v, %v", got, err)
	}
	sc := RunScope{
		TK: k, AT: "at_1", Run: "run-1", SpaceKnown: true,
		Skills: []SkillRef{{Name: "org/guarded", Hash: "sha256:abc"}},
	}
	stop, stopped, err := store.CheckRun(ctx, sc, now)
	if err != nil || !stopped || stop.Kind != "tenant" {
		t.Fatalf("after skill resume CheckRun = %+v, %v, %v; want tenant stop", stop, stopped, err)
	}

	// CTL-6: resuming the tenant leaves an unrelated skill-level stop in force.
	other := appauth.ControlTarget{Kind: "skill", Name: "org/other"}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(1, other, decided, 0, "other skill"), now); err != nil || got != Applied {
		t.Fatalf("stop other skill = %v, %v", got, err)
	}
	if got, _, err := store.ApplyStop(ctx, k, resumeCmd(2, tenant, decided), now); err != nil || got != Applied {
		t.Fatalf("resume tenant = %v, %v", got, err)
	}
	scOther := RunScope{
		TK: k, AT: "at_2", Run: "run-2", SpaceKnown: true,
		Skills: []SkillRef{{Name: "org/other", Hash: "sha256:def"}},
	}
	stop, stopped, err = store.CheckRun(ctx, scOther, now)
	if err != nil || !stopped || stop.Kind != "skill" || stop.Name != "org/other" {
		t.Fatalf("after tenant resume CheckRun = %+v, %v, %v; want other skill stop", stop, stopped, err)
	}
	// A resume lifts only the target it names: the first skill is now free.
	scGuarded := RunScope{
		TK: k, AT: "at_1", Run: "run-1", SpaceKnown: true,
		Skills: []SkillRef{{Name: "org/guarded", Hash: "sha256:abc"}},
	}
	if _, stopped, err := store.CheckRun(ctx, scGuarded, now); err != nil || stopped {
		t.Fatalf("resumed skill still stopped: %v, %v", stopped, err)
	}
}

func TestAppResumeLeavesOperatorStop(t *testing.T) {
	store, js, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	decided := now.Unix()
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	operatorKey := "tenant." + k.String() + ".tool.guarded"
	operatorValue, err := json.Marshal(map[string]any{
		"state": "stopped", "reason": "operator incident", "by": "operator",
		"at": now.Format(time.RFC3339),
	})
	if err != nil {
		t.Fatalf("encode operator switch: %v", err)
	}
	if _, err := kv.Put(ctx, operatorKey, operatorValue); err != nil {
		t.Fatalf("put operator switch: %v", err)
	}
	target := appauth.ControlTarget{Kind: "tool", Name: "guarded"}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(1, target, decided, 0, "app incident"), now); err != nil || got != Applied {
		t.Fatalf("app stop = %v, %v", got, err)
	}
	if got, _, err := store.ApplyStop(ctx, k, resumeCmd(2, target, decided), now); err != nil || got != Applied {
		t.Fatalf("app resume = %v, %v", got, err)
	}
	entry, err := kv.Get(ctx, operatorKey)
	if err != nil {
		t.Fatalf("operator switch was removed by the app resume: %v", err)
	}
	if string(entry.Value()) != string(operatorValue) {
		t.Fatalf("operator switch changed: %s", entry.Value())
	}
	sc := RunScope{TK: k, AT: "at_1", Run: "run-1", SpaceKnown: true, Tools: []string{"guarded"}}
	if _, stopped, err := store.CheckRun(ctx, sc, now); err != nil || stopped {
		t.Fatalf("app resume left an app stop: %v, %v", stopped, err)
	}
}

func TestApplyConcurrentStopResume(t *testing.T) {
	_, js := testenv.NATS(t)
	ctx := recordsContext(t)
	storeA, err := Open(ctx, js)
	if err != nil {
		t.Fatalf("Open A: %v", err)
	}
	storeB, err := Open(ctx, js)
	if err != nil {
		t.Fatalf("Open B: %v", err)
	}
	k := tenancy.KeyFor(testIssuer, testTenant)
	now := time.Now().UTC()
	decided := now.Unix()
	target := appauth.ControlTarget{Kind: "skill", Name: "org/guarded"}
	if got, _, err := storeA.ApplyStop(ctx, k, stopCmd(1, target, decided, 0, "seed"), now); err != nil || got != Applied {
		t.Fatalf("seed stop seq 1 = %v, %v; want applied", got, err)
	}

	stopRead := make(chan struct{})
	resumeDone := make(chan struct{})
	var once sync.Once
	recordHook = func(seq uint64) {
		if seq == 5 {
			once.Do(func() { close(stopRead) })
			<-resumeDone
		}
	}
	t.Cleanup(func() { recordHook = nil })

	stopResult := make(chan struct {
		res Result
		err error
	}, 1)
	go func() {
		res, _, err := storeA.ApplyStop(ctx, k, stopCmd(5, target, decided, 0, "stop"), now)
		stopResult <- struct {
			res Result
			err error
		}{res, err}
	}()
	<-stopRead
	if got, _, err := storeB.ApplyStop(ctx, k, resumeCmd(6, target, decided), now); err != nil || got != Applied {
		close(resumeDone)
		t.Fatalf("resume seq 6 = %v, %v; want applied", got, err)
	}
	close(resumeDone)
	gotStop := <-stopResult
	if gotStop.err != nil || gotStop.res != Stale {
		t.Fatalf("concurrent stop seq 5 = %v, %v; want stale after seq 6 won", gotStop.res, gotStop.err)
	}
	rec := readStoredRecord(ctx, t, js, k, "skill", "org/guarded", "", "")
	if rec.State != StateResumed || rec.Seq != 6 {
		t.Fatalf("final record = %+v, want resumed seq 6", rec)
	}
}

func TestOneRecordPerTarget(t *testing.T) {
	store, js, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	decided := now.Unix()
	target := appauth.ControlTarget{Kind: "skill", Name: "org/guarded"}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(1, target, decided, 0, "stop"), now); err != nil || got != Applied {
		t.Fatalf("stop = %v, %v", got, err)
	}
	if got, _, err := store.ApplyStop(ctx, k, resumeCmd(2, target, decided), now); err != nil || got != Applied {
		t.Fatalf("resume = %v, %v", got, err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	keys, err := kv.Keys(ctx)
	if err != nil {
		t.Fatalf("Keys: %v", err)
	}
	var appKeys []string
	for _, key := range keys {
		if len(key) > 4 && key[:4] == "app." {
			appKeys = append(appKeys, key)
		}
	}
	want := StopKey(k, "skill", "org/guarded", "", "")
	if len(appKeys) != 1 || appKeys[0] != want {
		t.Fatalf("app keys = %v, want exactly %q", appKeys, want)
	}
	rec := readStoredRecord(ctx, t, js, k, "skill", "org/guarded", "", "")
	if rec.Seq != 2 || rec.State != StateResumed || rec.Version != 2 {
		t.Fatalf("record = %+v, want seq 2 resumed version 2", rec)
	}
}

// TestStopKeyEscapesDistinctTargets proves each segment is escaped and the
// absent marker can never collide with a literal value, so two distinct targets
// cannot share a KV key.
func TestStopKeyEscapesDistinctTargets(t *testing.T) {
	k := tenancy.KeyFor(testIssuer, testTenant)
	prefix := "app." + k.String() + "."
	cases := []struct {
		name string
		got  string
		want string
	}{
		{
			"qualified name slash and dot",
			StopKey(k, "skill", "a_b.c", "", ""),
			prefix + "skill.a_x5fb_x2ec._._",
		},
		{
			"tool name slash",
			StopKey(k, "tool", "app/guarded", "", ""),
			prefix + "tool.app_x2fguarded._._",
		},
		{
			"literal underscore space",
			StopKey(k, "tool", "app/guarded", "", "_"),
			prefix + "tool.app_x2fguarded._._x5f",
		},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s: StopKey = %q, want %q", tc.name, tc.got, tc.want)
		}
	}
	keys := []string{
		StopKey(k, "tool", "app/guarded", "", "_"),
		StopKey(k, "tool", "app/guarded", "", ""),
		StopKey(k, "skill", "a.b", "c", ""),
		StopKey(k, "skill", "a", "b.c", ""),
		StopKey(k, "skill", "a_b.c", "", ""),
		StopKey(k, "skill", "a_x5fb_x2ec", "", ""),
	}
	seen := make(map[string]int, len(keys))
	for i, key := range keys {
		if prev, ok := seen[key]; ok {
			t.Errorf("targets %d and %d share key %q", prev, i, key)
		}
		seen[key] = i
	}
}

// TestOlderCommandCannotWinAfterDelete proves a deleted record leaves its last
// seq behind as a tombstone: an older command stays stale and cannot replace a
// newer decision after the key's value is gone.
func TestOlderCommandCannotWinAfterDelete(t *testing.T) {
	store, js, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	decided := now.Unix()
	target := appauth.ControlTarget{Kind: "skill", Name: "org/guarded"}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(5, target, decided, 0, "newer"), now); err != nil || got != Applied {
		t.Fatalf("stop seq 5 = %v, %v; want applied", got, err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	st, err := kv.Status(ctx)
	if err != nil {
		t.Fatalf("controls bucket status: %v", err)
	}
	if st.History() != 10 {
		t.Fatalf("controls bucket history = %d, want 10 from natsx.EnsureStreams", st.History())
	}
	key := StopKey(k, "skill", "org/guarded", "", "")
	if err := kv.Delete(ctx, key); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(3, target, decided, 0, "older"), now); err != nil || got != Stale {
		t.Fatalf("older stop seq 3 after delete = %v, %v; want stale", got, err)
	}
	rec := readStoredRecord(ctx, t, js, k, "skill", "org/guarded", "", "")
	if rec.Seq != 5 {
		t.Fatalf("tombstone record = %+v, want it to keep the last seq 5", rec)
	}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(6, target, decided, 0, "newer still"), now); err != nil || got != Applied {
		t.Fatalf("stop seq 6 after delete = %v, %v; want applied", got, err)
	}
	rec = readStoredRecord(ctx, t, js, k, "skill", "org/guarded", "", "")
	if rec.Seq != 6 || rec.State != StateStopped {
		t.Fatalf("record = %+v, want seq 6 stopped", rec)
	}
}

// TestSameSeqAfterDeleteRestoresAndRepeats proves the deleted-record branch is
// also a same-seq retry: it restores ordering history, then lets the caller
// finish its remaining idempotent steps.
func TestSameSeqAfterDeleteRestoresAndRepeats(t *testing.T) {
	store, js, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	target := appauth.ControlTarget{Kind: "skill", Name: "org/guarded"}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(5, target, now.Unix(), 0, "newer"), now); err != nil || got != Applied {
		t.Fatalf("stop seq 5 = %v, %v; want applied", got, err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	key := StopKey(k, "skill", "org/guarded", "", "")
	if err := kv.Delete(ctx, key); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(5, target, now.Unix(), 0, "newer"), now); err != nil || got != Repeat {
		t.Fatalf("same-seq stop after delete = %v, %v; want repeat", got, err)
	}
	rec := readStoredRecord(ctx, t, js, k, "skill", "org/guarded", "", "")
	if rec.Seq != 5 {
		t.Fatalf("restored record = %+v, want seq 5", rec)
	}
}

// TestApplyStopValidatesTargets proves every target kind's required fields are
// checked before a record is written.
func TestApplyStopValidatesTargets(t *testing.T) {
	store, js, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	decided := now.Unix()
	cases := []struct {
		name   string
		target appauth.ControlTarget
	}{
		{"thread empty id", appauth.ControlTarget{Kind: "thread"}},
		{"thread invalid id", appauth.ControlTarget{Kind: "thread", ID: "bad/id"}},
		{"run empty id", appauth.ControlTarget{Kind: "run"}},
		{"run invalid id", appauth.ControlTarget{Kind: "run", ID: "bad.run"}},
		{"space empty id", appauth.ControlTarget{Kind: "space"}},
		{"skill empty name", appauth.ControlTarget{Kind: "skill"}},
		{"tool empty name", appauth.ControlTarget{Kind: "tool"}},
		{"unsupported kind", appauth.ControlTarget{Kind: "person", Person: "idn_person1"}},
	}
	for i, tc := range cases {
		cmd := stopCmd(uint64(i+1), tc.target, decided, 0, "reason")
		if _, _, err := store.ApplyStop(ctx, k, cmd, now); err == nil {
			t.Errorf("%s: ApplyStop accepted target %+v", tc.name, tc.target)
		}
	}
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	if keys, err := kv.Keys(ctx); err == nil && len(keys) != 0 {
		t.Fatalf("invalid targets wrote %v", keys)
	}
}

// TestApplyStopTargetKinds proves each supported target kind maps onto the exact
// stop key shape the contract defines.
func TestApplyStopTargetKinds(t *testing.T) {
	store, js, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	decided := now.Unix()
	const hash = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cases := []struct {
		name   string
		target appauth.ControlTarget
		want   string
	}{
		{
			"tenant",
			appauth.ControlTarget{Kind: "tenant"},
			StopKey(k, "tenant", "", "", ""),
		},
		{
			"space",
			appauth.ControlTarget{Kind: "space", ID: "spc_1"},
			StopKey(k, "space", "spc_1", "", ""),
		},
		{
			"thread",
			appauth.ControlTarget{Kind: "thread", ID: "s1"},
			StopKey(k, "thread", appauth.InternalThreadID(testIssuer, "s1"), "", ""),
		},
		{
			"run",
			appauth.ControlTarget{Kind: "run", ID: "r1"},
			StopKey(k, "run", "r1", "", ""),
		},
		{
			"skill",
			appauth.ControlTarget{Kind: "skill", Name: "org/guarded", Hash: hash, Space: "spc_1"},
			StopKey(k, "skill", "org/guarded", hash, "spc_1"),
		},
		{
			"tool",
			appauth.ControlTarget{Kind: "tool", Name: "app/guarded", Space: "spc_1"},
			StopKey(k, "tool", "app/guarded", "", "spc_1"),
		},
	}
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	for _, tc := range cases {
		if got, _, err := store.ApplyStop(ctx, k, stopCmd(1, tc.target, decided, 0, "reason"), now); err != nil || got != Applied {
			t.Fatalf("%s: ApplyStop = %v, %v; want applied", tc.name, got, err)
		}
		entry, err := kv.Get(ctx, tc.want)
		if err != nil {
			t.Fatalf("%s: expected key %q was not written: %v", tc.name, tc.want, err)
		}
		var rec Record
		if err := json.Unmarshal(entry.Value(), &rec); err != nil {
			t.Fatalf("%s: decode %q: %v", tc.name, tc.want, err)
		}
		if rec.Seq != 1 || rec.State != StateStopped {
			t.Errorf("%s: stored %+v, want seq 1 stopped", tc.name, rec)
		}
	}
}
