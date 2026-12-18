package appauth_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

const (
	commandTenant   = "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	commandThread   = "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	commandMJTI     = "msg_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	commandRun      = "run_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	commandApproval = "apr_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	commandJTI      = "jit_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	commandApprover = "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	commandHash     = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

// approvalDoc returns a complete, valid approval command payload.
func approvalDoc(now time.Time) map[string]any {
	c := claimsFor(issuerID, deploymentID, now, 300*time.Second)
	c["tenant"] = commandTenant
	c["thread"] = commandThread
	c["mjti"] = commandMJTI
	c["run"] = commandRun
	c["approval"] = commandApproval
	c["action_hash"] = commandHash
	c["approver"] = commandApprover
	c["decision"] = "approve"
	c["confirmation"] = ""
	c["jti"] = commandJTI
	return c
}

// controlDoc returns a complete, valid stop control command payload.
func controlDoc(now time.Time) map[string]any {
	c := claimsFor(issuerID, deploymentID, now, 300*time.Second)
	c["tenant"] = commandTenant
	c["action"] = "stop"
	c["target"] = map[string]any{"kind": "skill", "name": "org/assistant"}
	c["reason"] = "policy"
	c["seq"] = 1
	c["decided"] = now.Unix()
	c["duration_seconds"] = 60
	c["jti"] = commandJTI
	return c
}

func verifyApproval(t *testing.T, r *appauth.Registry, iss *testIssuer, now time.Time, doc map[string]any) (appauth.ApprovalCommand, error) {
	t.Helper()
	return r.VerifyApproval(context.Background(), iss.mint(t, typApproval, iss.kid, doc), now, authn.NewMemoryReplayCache())
}

func verifyControl(t *testing.T, r *appauth.Registry, iss *testIssuer, now time.Time, doc map[string]any) (appauth.ControlCommand, error) {
	t.Helper()
	return r.VerifyControl(context.Background(), iss.mint(t, typControl, iss.kid, doc), now, authn.NewMemoryReplayCache())
}

func TestCommandLifetime(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	t.Run("approval_300_accepted", func(t *testing.T) {
		t.Parallel()
		doc := approvalDoc(now)
		doc["exp"] = now.Add(300 * time.Second).Unix()
		got, err := verifyApproval(t, r, iss, now, doc)
		if err != nil {
			t.Fatalf("VerifyApproval: %v, want success", err)
		}
		if got.ActionHash != commandHash || got.Decision != "approve" || got.Run != commandRun || got.Approval != commandApproval {
			t.Fatalf("approval command = %#v, want the signed fields", got)
		}
	})
	t.Run("approval_301_refused", func(t *testing.T) {
		t.Parallel()
		doc := approvalDoc(now)
		doc["exp"] = now.Add(301 * time.Second).Unix()
		_, err := verifyApproval(t, r, iss, now, doc)
		requireRefused(t, err)
	})
	t.Run("control_300_accepted", func(t *testing.T) {
		t.Parallel()
		doc := controlDoc(now)
		doc["exp"] = now.Add(300 * time.Second).Unix()
		got, err := verifyControl(t, r, iss, now, doc)
		if err != nil {
			t.Fatalf("VerifyControl: %v, want success", err)
		}
		if got.Action != "stop" || got.Reason != "policy" || got.Target.Kind != "skill" || got.Target.Name != "org/assistant" {
			t.Fatalf("control command = %#v, want the signed fields", got)
		}
		if got.Seq != 1 || got.Decided != now.Unix() || got.DurationSeconds != 60 {
			t.Fatalf("control command scalars = seq %d decided %d duration %d, want 1/%d/60",
				got.Seq, got.Decided, got.DurationSeconds, now.Unix())
		}
	})
	t.Run("control_301_refused", func(t *testing.T) {
		t.Parallel()
		doc := controlDoc(now)
		doc["exp"] = now.Add(301 * time.Second).Unix()
		_, err := verifyControl(t, r, iss, now, doc)
		requireRefused(t, err)
	})
}

func TestCommandExpired(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	for name, run := range map[string]func(*testing.T) error{
		"approval": func(t *testing.T) error {
			doc := approvalDoc(now)
			doc["iat"] = now.Add(-200 * time.Second).Unix()
			doc["exp"] = now.Add(-61 * time.Second).Unix()
			_, err := verifyApproval(t, r, iss, now, doc)
			return err
		},
		"control": func(t *testing.T) error {
			doc := controlDoc(now)
			doc["iat"] = now.Add(-200 * time.Second).Unix()
			doc["exp"] = now.Add(-61 * time.Second).Unix()
			_, err := verifyControl(t, r, iss, now, doc)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			requireRefused(t, run(t))
		})
	}
}

func TestCommandIatFuture(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	app := approvalDoc(now)
	app["iat"] = now.Add(61 * time.Second).Unix()
	app["exp"] = now.Add(361 * time.Second).Unix()
	_, err := verifyApproval(t, r, iss, now, app)
	requireRefused(t, err)

	ctl := controlDoc(now)
	ctl["iat"] = now.Add(61 * time.Second).Unix()
	ctl["exp"] = now.Add(361 * time.Second).Unix()
	_, err = verifyControl(t, r, iss, now, ctl)
	requireRefused(t, err)
}

func TestCommandBadSignature(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	attacker := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	app := jsonPayload(t, approvalDoc(now))
	header := jsonHeader(t, map[string]any{"alg": "ES256", "typ": typApproval, "kid": iss.kid})
	raw := attacker.signHeader(t, header, app, nil)
	_, err := r.VerifyApproval(context.Background(), raw, now, authn.NewMemoryReplayCache())
	requireRefused(t, err)

	ctl := jsonPayload(t, controlDoc(now))
	header = jsonHeader(t, map[string]any{"alg": "ES256", "typ": typControl, "kid": iss.kid})
	raw = attacker.signHeader(t, header, ctl, nil)
	_, err = r.VerifyControl(context.Background(), raw, now, authn.NewMemoryReplayCache())
	requireRefused(t, err)
}

func TestCommandAlgNone(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	app := jsonPayload(t, approvalDoc(now))
	header := jsonHeader(t, map[string]any{"alg": "none", "typ": typApproval, "kid": iss.kid})
	raw := iss.signHeader(t, header, app, []byte{})
	_, err := r.VerifyApproval(context.Background(), raw, now, authn.NewMemoryReplayCache())
	requireRefused(t, err)

	ctl := jsonPayload(t, controlDoc(now))
	header = jsonHeader(t, map[string]any{"alg": "none", "typ": typControl, "kid": iss.kid})
	raw = iss.signHeader(t, header, ctl, []byte{})
	_, err = r.VerifyControl(context.Background(), raw, now, authn.NewMemoryReplayCache())
	requireRefused(t, err)
}

func TestCommandWrongDeployment(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	app := approvalDoc(now)
	app["aud"] = "agent-runtime:other"
	_, err := verifyApproval(t, r, iss, now, app)
	requireRefused(t, err)

	ctl := controlDoc(now)
	ctl["aud"] = "agent-runtime:other"
	_, err = verifyControl(t, r, iss, now, ctl)
	requireRefused(t, err)
}

// TestCommandReplayAcrossNodes is REP-2: two nodes share one replay store, so
// a command used at one node is refused at the other.
func TestCommandReplayAcrossNodes(t *testing.T) {
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cache, err := authn.NewNATSReplayCache(ctx, js, 1)
	if err != nil {
		t.Fatalf("NewNATSReplayCache: %v", err)
	}
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	nodeA := newRegistry(t, srv.URL())
	nodeB := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	t.Run("approval", func(t *testing.T) {
		raw := iss.mint(t, typApproval, iss.kid, approvalDoc(now))
		if _, err := nodeA.VerifyApproval(ctx, raw, now, cache); err != nil {
			t.Fatalf("node A VerifyApproval: %v, want success", err)
		}
		if _, err := nodeB.VerifyApproval(ctx, raw, now, cache); !errors.Is(err, appauth.ErrRefused) {
			t.Fatalf("node B VerifyApproval = %v, want ErrRefused", err)
		}
	})
	t.Run("control", func(t *testing.T) {
		doc := controlDoc(now)
		doc["jti"] = "jit_01JFQ7Z8K3M9X2C4V6B8N0P1R4"
		raw := iss.mint(t, typControl, iss.kid, doc)
		if _, err := nodeA.VerifyControl(ctx, raw, now, cache); err != nil {
			t.Fatalf("node A VerifyControl: %v, want success", err)
		}
		if _, err := nodeB.VerifyControl(ctx, raw, now, cache); !errors.Is(err, appauth.ErrRefused) {
			t.Fatalf("node B VerifyControl = %v, want ErrRefused", err)
		}
	})
}

// TestControlAtApprovalEndpointRefused is NAM-2: an app-control+jwt presented
// at the approval endpoint is refused with the same error as an unknown typ.
func TestControlAtApprovalEndpointRefused(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	control := iss.mint(t, typControl, iss.kid, controlDoc(now))
	_, controlErr := r.VerifyApproval(context.Background(), control, now, authn.NewMemoryReplayCache())
	requireRefused(t, controlErr)

	unknown := iss.mint(t, "never-a-known-typ+jwt", iss.kid,
		claimsFor(issuerID, deploymentID, now, 300*time.Second))
	_, unknownErr := r.VerifyApproval(context.Background(), unknown, now, authn.NewMemoryReplayCache())
	requireRefused(t, unknownErr)

	if controlErr.Error() != unknownErr.Error() {
		t.Fatalf("control at approval endpoint error = %q, want byte-identical to unknown typ %q",
			controlErr, unknownErr)
	}
}

// TestControlClaimsValid covers the claim rules of §10 and the proto.
func TestControlClaimsValid(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	target := func(d map[string]any) map[string]any { return d["target"].(map[string]any) }
	table := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"unknown_action", func(d map[string]any) { d["action"] = "pause" }},
		{"stop_without_reason", func(d map[string]any) { delete(d, "reason") }},
		{"stop_empty_reason", func(d map[string]any) { d["reason"] = "" }},
		{"reason_over_200", func(d map[string]any) { d["reason"] = strings.Repeat("a", 201) }},
		{"duration_over_30_days", func(d map[string]any) { d["duration_seconds"] = 2592001 }},
		{"decided_in_future", func(d map[string]any) { d["decided"] = now.Add(61 * time.Second).Unix() }},
		{"seq_zero", func(d map[string]any) { d["seq"] = 0 }},
		{"unknown_member", func(d map[string]any) { d["extra"] = true }},
		{"unknown_target_member", func(d map[string]any) { target(d)["extra"] = true }},
		{"target_missing", func(d map[string]any) { delete(d, "target") }},
	}
	for _, tc := range table {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := controlDoc(now)
			tc.mutate(doc)
			_, err := verifyControl(t, r, iss, now, doc)
			requireRefused(t, err)
		})
	}

	t.Run("valid_resume", func(t *testing.T) {
		t.Parallel()
		doc := controlDoc(now)
		doc["action"] = "resume"
		doc["target"] = map[string]any{"kind": "thread", "id": commandThread}
		delete(doc, "reason")
		doc["duration_seconds"] = 0
		got, err := verifyControl(t, r, iss, now, doc)
		if err != nil {
			t.Fatalf("VerifyControl resume: %v, want success", err)
		}
		if got.Action != "resume" || got.Reason != "" || got.Target.Kind != "thread" || got.Target.ID != commandThread {
			t.Fatalf("resume command = %#v", got)
		}
	})
}

// TestControlTargetShapes is finding 12: each target kind accepts only its own
// fields and each action only its own shape.
func TestControlTargetShapes(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	table := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"space_without_id", func(d map[string]any) {
			d["target"] = map[string]any{"kind": "space"}
		}},
		{"thread_without_id", func(d map[string]any) {
			d["target"] = map[string]any{"kind": "thread"}
		}},
		{"run_without_id", func(d map[string]any) {
			d["target"] = map[string]any{"kind": "run"}
		}},
		{"skill_without_name", func(d map[string]any) {
			d["target"] = map[string]any{"kind": "skill"}
		}},
		{"tool_without_name", func(d map[string]any) {
			d["target"] = map[string]any{"kind": "tool"}
		}},
		{"tenant_with_id", func(d map[string]any) {
			d["target"] = map[string]any{"kind": "tenant", "id": commandTenant}
		}},
		{"tenant_with_name", func(d map[string]any) {
			d["target"] = map[string]any{"kind": "tenant", "name": "org/assistant"}
		}},
		{"cancel_run_wrong_kind", func(d map[string]any) {
			d["action"] = "cancel_run"
			d["target"] = map[string]any{"kind": "run", "id": commandRun, "mjti": commandMJTI}
		}},
		{"cancel_run_without_mjti", func(d map[string]any) {
			d["action"] = "cancel_run"
			d["target"] = map[string]any{"kind": "thread", "id": commandThread}
		}},
		{"stop_with_mjti", func(d map[string]any) {
			d["action"] = "stop"
			d["target"] = map[string]any{"kind": "thread", "id": commandThread, "mjti": commandMJTI}
		}},
		{"resume_with_mjti", func(d map[string]any) {
			d["action"] = "resume"
			d["target"] = map[string]any{"kind": "thread", "id": commandThread, "mjti": commandMJTI}
		}},
		{"hash_on_non_skill", func(d map[string]any) {
			d["target"] = map[string]any{"kind": "tool", "name": "builtin/echo", "hash": commandHash}
		}},
	}
	for _, tc := range table {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := controlDoc(now)
			tc.mutate(doc)
			_, err := verifyControl(t, r, iss, now, doc)
			requireRefused(t, err)
		})
	}
}

// TestControlToolNamePrefix refuses the former kin/ tool prefix: the one
// protocol has no aliases, and qualified tool names use app/ (calltoken.go).
// The qualified app/ form is accepted.
func TestControlToolNamePrefix(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	appDoc := controlDoc(now)
	appDoc["target"] = map[string]any{"kind": "tool", "name": "app/memory_search"}
	got, err := verifyControl(t, r, iss, now, appDoc)
	if err != nil {
		t.Fatalf("VerifyControl app/ tool target: %v, want success", err)
	}
	if got.Target.Kind != "tool" || got.Target.Name != "app/memory_search" {
		t.Fatalf("target = %#v, want tool app/memory_search", got.Target)
	}

	kinDoc := controlDoc(now)
	kinDoc["target"] = map[string]any{"kind": "tool", "name": "kin/memory_search"}
	_, err = verifyControl(t, r, iss, now, kinDoc)
	requireRefused(t, err)
}

// TestApprovalClaimsValid checks the §9 approval claim rules beyond the shared
// envelope checks.
func TestApprovalClaimsValid(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	table := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"bad_decision", func(d map[string]any) { d["decision"] = "maybe" }},
		{"missing_decision", func(d map[string]any) { delete(d, "decision") }},
		{"missing_action_hash", func(d map[string]any) { delete(d, "action_hash") }},
		{"malformed_action_hash", func(d map[string]any) { d["action_hash"] = "sha256:xyz" }},
		{"confirmation_over_200", func(d map[string]any) { d["confirmation"] = strings.Repeat("a", 201) }},
		{"missing_approver", func(d map[string]any) { delete(d, "approver") }},
		{"unknown_member", func(d map[string]any) { d["extra"] = true }},
	}
	for _, tc := range table {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := approvalDoc(now)
			tc.mutate(doc)
			_, err := verifyApproval(t, r, iss, now, doc)
			requireRefused(t, err)
		})
	}

	t.Run("valid_reject_with_confirmation", func(t *testing.T) {
		t.Parallel()
		doc := approvalDoc(now)
		doc["decision"] = "reject"
		doc["confirmation"] = "yes delete it"
		got, err := verifyApproval(t, r, iss, now, doc)
		if err != nil {
			t.Fatalf("VerifyApproval reject: %v, want success", err)
		}
		if got.Decision != "reject" || got.Confirmation != "yes delete it" || got.Approver != commandApprover {
			t.Fatalf("approval command = %#v", got)
		}
	})
}
