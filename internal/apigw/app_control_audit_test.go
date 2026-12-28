package apigw_test

import (
	"encoding/json"
	"testing"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// TestApplyAppControlPublishesStopResumeAudit proves each applied app switch
// is recorded once, with the app issuer as actor and the command jti as its
// own JetStream dedupe namespace.
func TestApplyAppControlPublishesStopResumeAudit(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		action string
		jti    string
		reason string
	}{
		{name: "stop", action: audit.ActionStop, jti: "app-stop-jti", reason: "incident"},
		{name: "resume", action: audit.ActionResume, jti: "app-resume-jti", reason: ""},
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
			if want := "appcontrol/" + tt.jti; msgs[0].msgID != want {
				t.Errorf("Nats-Msg-Id = %q, want %q", msgs[0].msgID, want)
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
		})
	}
}

// TestApplyAppControlStalePublishesNoAdditionalAudit proves an ordering refusal
// leaves only the record of the change that was actually applied.
func TestApplyAppControlStalePublishesNoAdditionalAudit(t *testing.T) {
	t.Parallel()
	f := newControlAppFixture(t, controlAppOpts{})
	ctx := controlTestContext(t)
	command := func(jti string) string {
		return f.command(f.app, map[string]any{
			"jti": jti, "target": map[string]any{"kind": "tool", "name": "app/guarded"},
		})
	}
	first, err := applyControl(ctx, f.clientWith(nil), command("app-stale-first"))
	if err != nil || first.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("first ApplyAppControl = %v, %v; want applied", first, err)
	}
	second, err := applyControl(ctx, f.clientWith(nil), command("app-stale-retry"))
	if err != nil || second.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("second ApplyAppControl = %v, %v; want stale", second, err)
	}
	key := tenancy.KeyFor(controlAppIssuer, "t1")
	msgs := appAuditMessagesOn(ctx, t, f.js, audit.ControlSubject(key))
	if len(msgs) != 1 {
		t.Fatalf("control audit records = %d after stale command, want one", len(msgs))
	}
	if msgs[0].msgID != "appcontrol/app-stale-first" {
		t.Errorf("remaining Nats-Msg-Id = %q, want the applied command", msgs[0].msgID)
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
