package apigw_test

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

var appControlAuditMessageIDPattern = regexp.MustCompile(`^appcontrol/[0-9a-f]{32}$`)

// TestApplyAppControlPublishesStopResumeAudit proves each applied app switch
// is recorded with the app issuer as actor, its JTI as opaque causation data,
// and a message ID derived from the stored command identity.
func TestApplyAppControlPublishesStopResumeAudit(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		action string
		jti    string
		reason string
	}{
		{name: "stop with contract punctuation in jti", action: audit.ActionStop, jti: "a.b:c", reason: "incident"},
		{name: "resume with long jti", action: audit.ActionResume, jti: strings.Repeat("j", 100), reason: ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newControlAppFixture(t, controlAppOpts{})
			ctx := controlTestContext(t)
			raw := f.command(f.app, map[string]any{
				"action": tt.action, "reason": tt.reason, "jti": tt.jti,
				"target": map[string]any{"kind": "tool", "name": "app/guarded"},
			})
			res, err := applyControl(ctx, f.clientWith(nil), raw)
			if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
				t.Fatalf("ApplyAppControl = %v, %v; want applied", res, err)
			}
			key := tenancy.KeyFor(controlAppIssuer, "t1")
			msgs := appAuditMessagesOn(ctx, t, f.js, audit.ControlSubject(key))
			if len(msgs) != 1 {
				t.Fatalf("control audit records = %d, want exactly one", len(msgs))
			}
			if !appControlAuditMessageIDPattern.MatchString(msgs[0].msgID) {
				t.Errorf("Nats-Msg-Id = %q, want appcontrol/<32 lowercase hex>", msgs[0].msgID)
			}
			var rec audit.ControlRecord
			if err := json.Unmarshal(msgs[0].data, &rec); err != nil {
				t.Fatalf("decode control audit record: %v", err)
			}
			if rec.Schema != audit.ControlSchema || rec.Action != tt.action || rec.Kind != "tool" || rec.Name != "app/guarded" || rec.TenantKey != key {
				t.Errorf("record scope = %+v, want %s tool/app/guarded under %s", rec, tt.action, key)
			}
			if wantBy := "app:" + controlAppIssuer; rec.By != wantBy {
				t.Errorf("by = %q, want %q", rec.By, wantBy)
			}
			if rec.Reason != tt.reason || rec.At.IsZero() {
				t.Errorf("record reason/at = %q/%v, want %q and the applied time", rec.Reason, rec.At, tt.reason)
			}
			if rec.CausationID != tt.jti {
				t.Errorf("causation id = %q, want publishing command jti %q", rec.CausationID, tt.jti)
			}
		})
	}
}

// TestApplyAppControlRepeatDedupesAudit proves a same-seq re-signed retry
// publishes its unfinished steps but still answers STALE, and JetStream
// dedupes the retry when the first publish already landed.
func TestApplyAppControlRepeatDedupesAudit(t *testing.T) {
	t.Parallel()
	f := newControlAppFixture(t, controlAppOpts{})
	ctx := controlTestContext(t)
	decided := time.Now().Unix()
	command := func(jti string) string {
		return f.command(f.app, map[string]any{
			"jti": jti, "seq": 7, "decided": decided,
			"target": map[string]any{"kind": "tool", "name": "app/guarded"},
		})
	}
	first, err := applyControl(ctx, f.clientWith(nil), command("app-repeat-first"))
	if err != nil || first.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("first ApplyAppControl = %v, %v; want applied", first, err)
	}
	second, err := applyControl(ctx, f.clientWith(nil), command("app.repeat:retry"))
	if err != nil || second.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("same-seq ApplyAppControl = %v, %v; want stale", second, err)
	}
	key := tenancy.KeyFor(controlAppIssuer, "t1")
	msgs := appAuditMessagesOn(ctx, t, f.js, audit.ControlSubject(key))
	if len(msgs) != 1 {
		t.Fatalf("control audit records = %d after same-seq retry, want one", len(msgs))
	}
	var rec audit.ControlRecord
	if err := json.Unmarshal(msgs[0].data, &rec); err != nil {
		t.Fatalf("decode control audit record: %v", err)
	}
	if rec.CausationID != "app-repeat-first" {
		t.Errorf("causation id = %q, want first publishing command", rec.CausationID)
	}
}

// TestApplyAppControlStalePublishesNoAdditionalAudit proves a lower-seq
// ordering refusal performs no publish and leaves only the newer record.
func TestApplyAppControlStalePublishesNoAdditionalAudit(t *testing.T) {
	t.Parallel()
	f := newControlAppFixture(t, controlAppOpts{})
	ctx := controlTestContext(t)
	command := func(jti string, seq uint64) string {
		return f.command(f.app, map[string]any{
			"jti": jti, "seq": seq, "target": map[string]any{"kind": "tool", "name": "app/guarded"},
		})
	}
	first, err := applyControl(ctx, f.clientWith(nil), command("app-stale-first", 2))
	if err != nil || first.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("first ApplyAppControl = %v, %v; want applied", first, err)
	}
	second, err := applyControl(ctx, f.clientWith(nil), command("app-stale-older", 1))
	if err != nil || second.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("lower-seq ApplyAppControl = %v, %v; want stale", second, err)
	}
	key := tenancy.KeyFor(controlAppIssuer, "t1")
	msgs := appAuditMessagesOn(ctx, t, f.js, audit.ControlSubject(key))
	if len(msgs) != 1 {
		t.Fatalf("control audit records = %d after lower-seq stale command, want one", len(msgs))
	}
}

// TestApplyAppControlCrashRetryPublishesMissingAudit proves a same-seq retry
// finishes an audit publish that failed after the first attempt wrote its CAS.
func TestApplyAppControlCrashRetryPublishesMissingAudit(t *testing.T) {
	t.Parallel()
	f := newControlAppFixture(t, controlAppOpts{})
	ctx := controlTestContext(t)
	decided := time.Now().Unix()
	command := func(jti string) string {
		return f.command(f.app, map[string]any{
			"jti": jti, "seq": 9, "decided": decided,
			"target": map[string]any{"kind": "tool", "name": "app/guarded"},
		})
	}
	if err := f.js.DeleteStream(ctx, natsx.StreamAuditEvents); err != nil {
		t.Fatalf("delete audit stream: %v", err)
	}
	first, err := applyControl(ctx, f.clientWith(nil), command("app-crash-first"))
	if err != nil || first.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("first ApplyAppControl with unavailable audit = %v, %v; want applied", first, err)
	}
	if err := natsx.EnsureStreams(ctx, f.js, 1); err != nil {
		t.Fatalf("restore audit stream: %v", err)
	}
	second, err := applyControl(ctx, f.clientWith(nil), command("app.crash:retry"))
	if err != nil || second.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("same-seq crash retry = %v, %v; want stale", second, err)
	}
	key := tenancy.KeyFor(controlAppIssuer, "t1")
	msgs := appAuditMessagesOn(ctx, t, f.js, audit.ControlSubject(key))
	if len(msgs) != 1 {
		t.Fatalf("control audit records = %d after crash retry, want exactly one", len(msgs))
	}
	var rec audit.ControlRecord
	if err := json.Unmarshal(msgs[0].data, &rec); err != nil {
		t.Fatalf("decode control audit record: %v", err)
	}
	if rec.CausationID != "app.crash:retry" {
		t.Errorf("causation id = %q, want retry command that published the record", rec.CausationID)
	}
}

// TestApplyAppControlAuditFailureStillApplied proves the already-written app
// switch is not reported as unapplied when its audit sink is unavailable.
func TestApplyAppControlAuditFailureStillApplied(t *testing.T) {
	t.Parallel()
	f := newControlAppFixture(t, controlAppOpts{})
	ctx := controlTestContext(t)
	if err := f.js.DeleteStream(ctx, natsx.StreamAuditEvents); err != nil {
		t.Fatalf("delete audit stream: %v", err)
	}
	raw := f.command(f.app, map[string]any{
		"jti": "app-audit-unavailable", "target": map[string]any{"kind": "tool", "name": "app/guarded"},
	})
	res, err := applyControl(ctx, f.clientWith(nil), raw)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("ApplyAppControl with unavailable audit = %v, %v; want applied", res, err)
	}
}

// TestApplyAppControlBackfillUsesStoredDecision proves a validly signed retry
// cannot rewrite the stored action or reason while repairing a failed publish.
func TestApplyAppControlBackfillUsesStoredDecision(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		retryAction   string
		retryReason   string
		wantCausation string
	}{
		{name: "different action", retryAction: audit.ActionResume, retryReason: "retry claims resume", wantCausation: "stored-stop-retry-action"},
		{name: "different reason", retryAction: audit.ActionStop, retryReason: "retry reason", wantCausation: "stored-stop-retry-reason"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newControlAppFixture(t, controlAppOpts{})
			ctx := controlTestContext(t)
			decided := time.Now().Add(-time.Minute).Unix()
			command := func(jti, action, reason string) string {
				return f.command(f.app, map[string]any{
					"jti": jti, "action": action, "reason": reason, "seq": 9, "decided": decided,
					"target": map[string]any{"kind": "tool", "name": "app/guarded"},
				})
			}
			if err := f.js.DeleteStream(ctx, natsx.StreamAuditEvents); err != nil {
				t.Fatalf("delete audit stream: %v", err)
			}
			first, err := applyControl(ctx, f.clientWith(nil), command(tc.wantCausation+"-first", audit.ActionStop, "stored reason"))
			if err != nil || first.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
				t.Fatalf("first ApplyAppControl = %v, %v; want applied", first, err)
			}
			if err := natsx.EnsureStreams(ctx, f.js, 1); err != nil {
				t.Fatalf("restore audit stream: %v", err)
			}
			second, err := applyControl(ctx, f.clientWith(nil), command(tc.wantCausation, tc.retryAction, tc.retryReason))
			if err != nil || second.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
				t.Fatalf("same-seq retry = %v, %v; want stale", second, err)
			}
			key := tenancy.KeyFor(controlAppIssuer, "t1")
			msgs := appAuditMessagesOn(ctx, t, f.js, audit.ControlSubject(key))
			if len(msgs) != 1 {
				t.Fatalf("backfilled control audit records = %d, want one", len(msgs))
			}
			var rec audit.ControlRecord
			if err := json.Unmarshal(msgs[0].data, &rec); err != nil {
				t.Fatalf("decode control audit record: %v", err)
			}
			if rec.Action != audit.ActionStop || rec.Reason != "stored reason" {
				t.Errorf("backfilled action/reason = %q/%q, want stored stop/stored reason", rec.Action, rec.Reason)
			}
			if wantAt := time.Unix(decided, 0).UTC(); !rec.At.Equal(wantAt) {
				t.Errorf("backfilled at = %v, want stored decision time %v", rec.At, wantAt)
			}
			if rec.CausationID != tc.wantCausation {
				t.Errorf("causation id = %q, want publishing retry %q", rec.CausationID, tc.wantCausation)
			}
		})
	}
}

// TestApplyAppControlAuditTargetIdentity covers every stop/resume target kind
// in §10. ID-kind targets use their IDs, including a thread's internal ID.
func TestApplyAppControlAuditTargetIdentity(t *testing.T) {
	t.Parallel()
	decided := time.Now().Add(-time.Minute).Unix()
	const hash = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, tc := range []struct {
		kind                string
		target              map[string]any
		wantName            string
		wantHash, wantSpace string
	}{
		{kind: "tool", target: map[string]any{"kind": "tool", "name": "app/guarded", "space": "spc_1"}, wantName: "app/guarded", wantSpace: "spc_1"},
		{kind: "skill", target: map[string]any{"kind": "skill", "name": "org/guarded", "hash": hash, "space": "spc_1"}, wantName: "org/guarded", wantHash: hash, wantSpace: "spc_1"},
		{kind: "thread", target: map[string]any{"kind": "thread", "id": "s1"}, wantName: appauth.InternalThreadID(controlAppIssuer, "s1")},
		{kind: "run", target: map[string]any{"kind": "run", "id": "r1"}, wantName: "r1"},
		{kind: "space", target: map[string]any{"kind": "space", "id": "spc_1"}, wantName: "spc_1"},
		{kind: "tenant", target: map[string]any{"kind": "tenant"}, wantName: "t1"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			opts := controlAppOpts{}
			if tc.kind == "thread" {
				settings := appauth.Settings{Iss: controlAppIssuer, Tenant: "t1", Thread: "s1", Space: "spc_1"}
				opts.settings = map[string]appauth.Settings{threadSettingsKey(controlAppIssuer, "t1", "s1"): settings}
			}
			f := newControlAppFixture(t, opts)
			ctx := controlTestContext(t)
			if tc.kind == "run" {
				seedExpiredRun(ctx, t, f)
			}
			raw := f.command(f.app, map[string]any{"target": tc.target, "decided": decided})
			res, err := applyControl(ctx, f.clientWith(nil), raw)
			if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
				t.Fatalf("ApplyAppControl = %v, %v; want applied", res, err)
			}
			key := tenancy.KeyFor(controlAppIssuer, "t1")
			msgs := appAuditMessagesOn(ctx, t, f.js, audit.ControlSubject(key))
			if len(msgs) != 1 {
				t.Fatalf("control audit records = %d, want one", len(msgs))
			}
			var rec struct {
				Action string    `json:"action"`
				Kind   string    `json:"kind"`
				Name   string    `json:"name"`
				Hash   string    `json:"hash"`
				Space  string    `json:"space"`
				At     time.Time `json:"at"`
			}
			if err := json.Unmarshal(msgs[0].data, &rec); err != nil {
				t.Fatalf("decode control audit record: %v", err)
			}
			if rec.Action != audit.ActionStop || rec.Kind != tc.kind || rec.Name == "" || rec.Name != tc.wantName {
				t.Errorf("record target = %s %s %q, want non-empty %s %q", rec.Action, rec.Kind, rec.Name, tc.kind, tc.wantName)
			}
			if rec.Hash != tc.wantHash || rec.Space != tc.wantSpace {
				t.Errorf("record hash/space = %q/%q, want %q/%q", rec.Hash, rec.Space, tc.wantHash, tc.wantSpace)
			}
			if wantAt := time.Unix(decided, 0).UTC(); !rec.At.Equal(wantAt) {
				t.Errorf("record at = %v, want decision time %v", rec.At, wantAt)
			}
		})
	}
}

// TestApplyAppControlAuditUsesDecisionTimes separates decision time from
// delivery time and preserves only a timed stop's expiry.
func TestApplyAppControlAuditUsesDecisionTimes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		action     string
		duration   int64
		untilAfter int64
	}{
		{name: "timed stop", action: audit.ActionStop, duration: 90, untilAfter: 90},
		{name: "indefinite stop", action: audit.ActionStop},
		{name: "resume", action: audit.ActionResume},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newControlAppFixture(t, controlAppOpts{})
			ctx := controlTestContext(t)
			decided := time.Now().Add(-time.Minute).Unix()
			reason := "incident"
			if tc.action == audit.ActionResume {
				reason = ""
			}
			raw := f.command(f.app, map[string]any{
				"action": tc.action, "reason": reason, "decided": decided, "duration_seconds": tc.duration,
				"target": map[string]any{"kind": "tool", "name": "app/guarded"},
			})
			res, err := applyControl(ctx, f.clientWith(nil), raw)
			if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
				t.Fatalf("ApplyAppControl = %v, %v; want applied", res, err)
			}
			key := tenancy.KeyFor(controlAppIssuer, "t1")
			msgs := appAuditMessagesOn(ctx, t, f.js, audit.ControlSubject(key))
			if len(msgs) != 1 {
				t.Fatalf("control audit records = %d, want one", len(msgs))
			}
			var rec audit.ControlRecord
			if err := json.Unmarshal(msgs[0].data, &rec); err != nil {
				t.Fatalf("decode control audit record: %v", err)
			}
			if wantAt := time.Unix(decided, 0).UTC(); !rec.At.Equal(wantAt) {
				t.Errorf("at = %v, want decision time %v", rec.At, wantAt)
			}
			if tc.untilAfter == 0 {
				if rec.Until != nil {
					t.Errorf("until = %v, want none", rec.Until)
				}
			} else {
				wantUntil := time.Unix(decided+tc.untilAfter, 0).UTC()
				if rec.Until == nil || !rec.Until.Equal(wantUntil) {
					t.Errorf("until = %v, want %v", rec.Until, wantUntil)
				}
			}
		})
	}
}
