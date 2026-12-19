package apigw_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

func (f *controlAppFixture) cancelCommand(mjti string, seq uint64, claims map[string]any) string {
	f.t.Helper()
	f.seq++
	now := time.Now()
	doc := map[string]any{
		"tenant":           "t1",
		"action":           "cancel_run",
		"reason":           "",
		"seq":              seq,
		"decided":          now.Unix(),
		"duration_seconds": 0,
		"jti":              fmt.Sprintf("cancel-jti-%d-%d", now.UnixNano(), f.seq),
		"iat":              now.Unix(),
		"exp":              now.Unix() + 300,
		"target":           map[string]any{"kind": "thread", "id": "s1", "mjti": mjti},
	}
	for k, v := range claims {
		doc[k] = v
	}
	return f.app.SignControl(doc)
}

func cancelThreadSettings() map[string]appauth.Settings {
	key := threadSettingsKey(controlAppIssuer, "t1", "s1")
	return map[string]appauth.Settings{
		key: {Iss: controlAppIssuer, Tenant: "t1", Thread: "s1", Space: "spc_1"},
	}
}

func TestApplyAppControlCancelRoutesToAppControl(t *testing.T) {
	ctx := controlTestContext(t)
	f := newControlAppFixture(t, controlAppOpts{settings: cancelThreadSettings()})
	f.sender.appCancelResult = appcontrols.Applied
	res, err := applyControl(ctx, f.clientWith(nil), f.cancelCommand("mjti1", 4, nil))
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel_run = %v, %v; want applied", res, err)
	}
	if len(f.sender.cancelCalls) != 1 {
		t.Fatalf("AppControl calls = %d, want 1", len(f.sender.cancelCalls))
	}
	call := f.sender.cancelCalls[0]
	if call.service != "AppControl" || call.key != "" || call.handler != "Cancel" {
		t.Errorf("call = %s/%q/%s, want AppControl//Cancel", call.service, call.key, call.handler)
	}
	wantTK := tenancy.KeyFor(controlAppIssuer, "t1")
	if call.input.TK != wantTK ||
		call.input.AT != appauth.InternalThreadID(controlAppIssuer, "s1") ||
		call.input.MJTI != "mjti1" ||
		call.input.Command.Action != "cancel_run" ||
		call.input.Command.Seq != 4 ||
		call.input.Command.Target.MJTI != "mjti1" {
		t.Errorf("AppControl input = %+v, want the verified cancel command bound to its tenant and thread", call.input)
	}
	if call.remaining <= 0 || call.remaining > 11*time.Second {
		t.Errorf("cancel call timeout = %s, want a bounded 10 s wait", call.remaining)
	}
	if keys := appControlKeys(ctx, t, f.js); len(keys) != 0 {
		t.Fatalf("gateway wrote %v; cancel_run records are written only by AppControl", keys)
	}

	f.sender.appCancelResult = appcontrols.Stale
	res, err = applyControl(ctx, f.clientWith(nil), f.cancelCommand("mjti1", 4, nil))
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("stale cancel_run = %v, %v; want stale", res, err)
	}
	if len(f.sender.cancelCalls) != 2 {
		t.Errorf("AppControl calls = %d, want 2", len(f.sender.cancelCalls))
	}
}

func TestCancelRestateDownNotApplied(t *testing.T) {
	ctx := controlTestContext(t)
	f := newControlAppFixture(t, controlAppOpts{settings: cancelThreadSettings()})
	f.sender.appCancelErr = errors.New("restate ingress unreachable")
	_, err := applyControl(ctx, f.clientWith(nil), f.cancelCommand("mjti1", 1, nil))
	if connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("code = %v, want Unavailable when Restate is unreachable (err: %v)", connect.CodeOf(err), err)
	}
	if len(f.sender.cancelCalls) != 1 {
		t.Errorf("AppControl calls = %d, want 1", len(f.sender.cancelCalls))
	}
	if keys := appControlKeys(ctx, t, f.js); len(keys) != 0 {
		t.Fatalf("a failed cancel wrote %v", keys)
	}
}

func TestCancelPermanentErrorsNotUnavailable(t *testing.T) {
	ctx := controlTestContext(t)
	f := newControlAppFixture(t, controlAppOpts{settings: cancelThreadSettings()})
	cases := []struct {
		name string
		err  error
		want connect.Code
	}{
		{
			name: "bad ids",
			err:  &restatex.HTTPError{Status: 400, Body: `{"code":400,"message":"bad ids"}`},
			want: connect.CodeInvalidArgument,
		},
		{
			name: "terminal bad request",
			err:  restate.ToTerminalError(errors.New("bad ids"), restate.WithErrorCode(400)),
			want: connect.CodeInvalidArgument,
		},
		{
			name: "purged or undecodable record",
			err:  &restatex.HTTPError{Status: 409, Body: `{"code":409,"message":"record cannot be ordered"}`},
			want: connect.CodeFailedPrecondition,
		},
		{
			name: "unprocessable record",
			err:  &restatex.HTTPError{Status: 422, Body: `{"code":422,"message":"bad record"}`},
			want: connect.CodeFailedPrecondition,
		},
		{
			name: "restate unavailable",
			err:  &restatex.HTTPError{Status: 503, Body: `{"code":503,"message":"unavailable"}`},
			want: connect.CodeUnavailable,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.sender.appCancelErr = tc.err
			before := len(f.sender.cancelCalls)
			_, err := applyControl(ctx, f.clientWith(nil), f.cancelCommand("mjti-perm", 10+uint64(before), nil))
			if got := connect.CodeOf(err); got != tc.want {
				t.Fatalf("code = %v, want %v (err: %v)", got, tc.want, err)
			}
			if got := len(f.sender.cancelCalls); got != before+1 {
				t.Errorf("AppControl calls = %d, want %d", got, before+1)
			}
		})
	}
}

func TestCancelHandlerEmptyResultNotApplied(t *testing.T) {
	ctx := controlTestContext(t)
	f := newControlAppFixture(t, controlAppOpts{settings: cancelThreadSettings()})
	f.sender.appCancelResult = ""
	_, err := applyControl(ctx, f.clientWith(nil), f.cancelCommand("mjti1", 1, nil))
	if connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("code = %v, want Unavailable for an unknown handler result (err: %v)", connect.CodeOf(err), err)
	}
}

// failingRunsJS makes the runs KV open fail while every other bucket still
// works, so a test can fail just the mjti index write in appSend.
type failingRunsJS struct {
	jetstream.JetStream
}

func (f failingRunsJS) CreateOrUpdateKeyValue(ctx context.Context, cfg jetstream.KeyValueConfig) (jetstream.KeyValue, error) {
	if cfg.Bucket == runrecord.BucketRuns {
		return nil, errors.New("runs store unavailable")
	}
	return f.JetStream.CreateOrUpdateKeyValue(ctx, cfg)
}

func TestIndexWriteFailureNoRun(t *testing.T) {
	_, js := testenv.NATS(t)
	msgs := []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}}
	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
	f := newAppSendFixture(t, failingRunsJS{JetStream: js}, stored)
	ctx, cancel := appTestContext(t)
	defer cancel()
	token := f.message("s1", "t1", 1, "", msgs...)
	_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId: "s1",
		Messages: msgs,
	}))
	if connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("index write failure code = %v, want Unavailable (err: %v)", connect.CodeOf(err), err)
	}
	if got := f.sender.sendCount(); got != 0 {
		t.Errorf("Thread/Send calls = %d, want 0: no run may start when the index write fails", got)
	}
}

// expiredThreadOwners seeds only the ThreadIndex owner of app A's thread s1:
// the Thread object's settings are gone, as after threadStateTTL of idleness.
func expiredThreadOwners() map[string]agent.ThreadOwner {
	return map[string]agent.ThreadOwner{
		appauth.InternalThreadID(controlAppIssuer, "s1"): {Tenant: "t1", Thread: "s1"},
	}
}

// TestThreadTargetControlsAfterStateExpired proves cancel_run and end_thread
// find a thread through its ThreadIndex owner, which never expires, after the
// Thread object's settings were cleared. Without this an idle thread answers
// not found and end_thread never writes its tombstone.
func TestThreadTargetControlsAfterStateExpired(t *testing.T) {
	ctx := controlTestContext(t)
	f := newControlAppFixture(t, controlAppOpts{owners: expiredThreadOwners()})
	f.sender.appCancelResult = appcontrols.Applied
	client := f.clientWith(nil)

	res, err := applyControl(ctx, client, f.cancelCommand("mjti1", 1, nil))
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel_run on an expired thread = %v, %v; want applied", res, err)
	}
	if len(f.sender.cancelCalls) != 1 {
		t.Fatalf("AppControl/Cancel calls = %d, want 1", len(f.sender.cancelCalls))
	}

	end := f.command(f.app, map[string]any{
		"action": "end_thread", "reason": "", "seq": 1,
		"target": map[string]any{"kind": "thread", "id": "s1"},
	})
	res, err = applyControl(ctx, client, end)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("end_thread on an expired thread = %v, %v; want applied", res, err)
	}
	if len(f.sender.endThreadCalls) != 1 {
		t.Fatalf("AppControl/EndThread calls = %d, want 1", len(f.sender.endThreadCalls))
	}
	if got := f.sender.endThreadCalls[0]; got.TK != tenancy.KeyFor(controlAppIssuer, "t1") ||
		got.AT != appauth.InternalThreadID(controlAppIssuer, "s1") {
		t.Errorf("EndThread input = %+v, want app A's tenant key and thread", got)
	}
}

// TestThreadTargetIndexOwnerIsolation proves the ThreadIndex ownership check
// keeps tenant isolation: another tenant of the same app, an index owned by
// another tenant and another app's command all answer not found, exactly as
// an absent thread does, and nothing reaches AppControl.
func TestThreadTargetIndexOwnerIsolation(t *testing.T) {
	at := appauth.InternalThreadID(controlAppIssuer, "s1")
	cases := []struct {
		name   string
		owners map[string]agent.ThreadOwner
		sign   func(f *controlAppFixture, action string) string
	}{
		{
			name:   "same app, other tenant",
			owners: expiredThreadOwners(),
			sign: func(f *controlAppFixture, action string) string {
				return f.threadCommand(f.app, "t2", action)
			},
		},
		{
			name:   "index owned by another tenant",
			owners: map[string]agent.ThreadOwner{at: {Tenant: "t2", Thread: "s1"}},
			sign: func(f *controlAppFixture, action string) string {
				return f.threadCommand(f.app, "t1", action)
			},
		},
		{
			name:   "index names another raw thread",
			owners: map[string]agent.ThreadOwner{at: {Tenant: "t1", Thread: "s2"}},
			sign: func(f *controlAppFixture, action string) string {
				return f.threadCommand(f.app, "t1", action)
			},
		},
		{
			name:   "no index entry for the same app and tenant",
			owners: map[string]agent.ThreadOwner{},
			sign: func(f *controlAppFixture, action string) string {
				return f.threadCommand(f.app, "t1", action)
			},
		},
		{
			name:   "another app",
			owners: expiredThreadOwners(),
			sign: func(f *controlAppFixture, action string) string {
				return f.threadCommand(f.appB, "t1", action)
			},
		},
	}
	for _, tc := range cases {
		for _, action := range []string{"cancel_run", "end_thread"} {
			t.Run(tc.name+"/"+action, func(t *testing.T) {
				ctx := controlTestContext(t)
				f := newControlAppFixture(t, controlAppOpts{withOtherApp: true, owners: tc.owners})
				f.sender.appCancelResult = appcontrols.Applied
				_, err := applyControl(ctx, f.clientWith(nil), tc.sign(f, action))
				if connect.CodeOf(err) != connect.CodeNotFound {
					t.Fatalf("code = %v, want NotFound (err: %v)", connect.CodeOf(err), err)
				}
				if n := len(f.sender.cancelCalls) + len(f.sender.endThreadCalls); n != 0 {
					t.Errorf("AppControl calls = %d, want 0", n)
				}
			})
		}
	}
}

// threadCommand signs a cancel_run or end_thread for thread s1 under tenant.
func (f *controlAppFixture) threadCommand(on *appfake.App, tenant, action string) string {
	f.t.Helper()
	target := map[string]any{"kind": "thread", "id": "s1"}
	if action == "cancel_run" {
		target["mjti"] = "mjti1"
	}
	return f.command(on, map[string]any{
		"tenant": tenant, "action": action, "reason": "", "seq": 1, "target": target,
	})
}

// seedExpiredRun writes run r1 of app A's tenant t1 on thread s1, whose Thread
// settings are absent (expired) in the fixture.
func seedExpiredRun(ctx context.Context, t *testing.T, f *controlAppFixture) {
	t.Helper()
	records, err := runrecord.Open(ctx, f.js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	if err := records.Put(ctx, "r1", runrecord.Record{
		TenantKey: tenancy.KeyFor(controlAppIssuer, "t1"),
		IssuerKey: tenancy.IssuerKeyFor(controlAppIssuer),
		AT:        appauth.InternalThreadID(controlAppIssuer, "s1"),
		MJTI:      "mjti1",
		State:     runrecord.StateRunning,
	}); err != nil {
		t.Fatalf("runrecord.Put: %v", err)
	}
}

// TestRunTargetSpaceAfterStateExpired proves a run target carrying a space is
// accepted on the ThreadIndex proof once its thread's settings expired, and
// that a missing or foreign index owner still answers not found and writes
// nothing.
func TestRunTargetSpaceAfterStateExpired(t *testing.T) {
	at := appauth.InternalThreadID(controlAppIssuer, "s1")
	cases := []struct {
		name    string
		owners  map[string]agent.ThreadOwner
		applied bool
	}{
		{"owner present", expiredThreadOwners(), true},
		{"no index entry", map[string]agent.ThreadOwner{}, false},
		{"index owned by another tenant", map[string]agent.ThreadOwner{at: {Tenant: "t2", Thread: "s1"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := controlTestContext(t)
			f := newControlAppFixture(t, controlAppOpts{owners: tc.owners})
			seedExpiredRun(ctx, t, f)
			raw := f.command(f.app, map[string]any{
				"target": map[string]any{"kind": "run", "id": "r1", "space": "spc_1"},
			})
			res, err := applyControl(ctx, f.clientWith(nil), raw)
			if tc.applied {
				if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
					t.Fatalf("run target with space = %v, %v; want applied", res, err)
				}
				return
			}
			if connect.CodeOf(err) != connect.CodeNotFound {
				t.Fatalf("code = %v, want NotFound (err: %v)", connect.CodeOf(err), err)
			}
			if keys := appControlKeys(ctx, t, f.js); len(keys) != 0 {
				t.Fatalf("refused run target wrote %v", keys)
			}
		})
	}
}
