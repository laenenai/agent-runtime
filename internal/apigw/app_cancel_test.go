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
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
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
