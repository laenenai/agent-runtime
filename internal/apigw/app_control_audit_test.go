package apigw_test

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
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
