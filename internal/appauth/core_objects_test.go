package appauth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/sdk/go/core"
)

// TestSignedObjectsVerifyInRuntime proves every app-signed object the Go SDK
// core builds is accepted by the runtime's verifiers.
func TestSignedObjectsVerifyInRuntime(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ES256 key: %v", err)
	}
	signer, err := core.NewSigner(key, "core-test-kid")
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	jwks, err := json.Marshal(signer.JWKS())
	if err != nil {
		t.Fatalf("marshal core JWKS: %v", err)
	}
	srv := newJWKS(t, jwks)
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)
	ctx := context.Background()

	tenant := "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	thread := "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	space := "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	owner := "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	runActionHash := "sha256:" + strings.Repeat("a", 64)

	t.Run("settings", func(t *testing.T) {
		settings := core.Settings{
			Iss:                 issuerID,
			Aud:                 deploymentID,
			IAT:                 now.Unix(),
			Thread:              thread,
			Tenant:              tenant,
			Space:               space,
			Owner:               owner,
			Version:             1,
			Ceiling:             core.Label{Level: "confidential", Compartments: []string{"hr"}},
			Limits:              core.Limits{ModelCalls: 5, Seconds: 60, MaxApprovalsPerRun: 1, MaxRunSeconds: 120},
			ApprovalWaitSeconds: 30,
			ApprovalHoldSeconds: 60,
			Ctx:                 map[string]string{"project": "prj_01JFQ7Z8K3M9X2C4V6B8N0P1R3"},
			ModelPolicy:         core.ModelPolicy{AllowedClasses: []string{"MODEL_CLASS_LOCAL"}, AllowedModels: []string{}},
		}
		raw, err := signer.Sign(core.TypThreadSettings, settings)
		if err != nil {
			t.Fatalf("Sign settings: %v", err)
		}
		got, err := r.VerifySettings(ctx, raw, now)
		if err != nil {
			t.Fatalf("VerifySettings: %v", err)
		}
		if got.Iss != settings.Iss || got.Aud != settings.Aud || got.Thread != settings.Thread ||
			got.Tenant != settings.Tenant || got.Space != settings.Space || got.Owner != settings.Owner ||
			got.IAT != settings.IAT || got.Version != settings.Version {
			t.Fatalf("verified settings = %+v, want %+v", got, settings)
		}
		wantLimits := appauth.Limits{
			ModelCalls:         settings.Limits.ModelCalls,
			Seconds:            settings.Limits.Seconds,
			MaxApprovalsPerRun: settings.Limits.MaxApprovalsPerRun,
			MaxRunSeconds:      settings.Limits.MaxRunSeconds,
		}
		if got.Limits != wantLimits {
			t.Fatalf("verified limits = %+v, want %+v", got.Limits, wantLimits)
		}
	})

	var msgJTI string
	t.Run("message", func(t *testing.T) {
		messages := []core.DigestMessage{{
			ID:        "m1",
			Role:      "user",
			Content:   "hello",
			ToolCalls: []core.ToolCall{},
		}}
		inputs := []core.InputEntry{{
			Set:    "input",
			Name:   "brief.txt",
			SHA256: strings.Repeat("b", 64),
			Label:  core.Label{Level: "public", Compartments: []string{}},
		}}
		grant := &core.OutputGrant{
			URL:         "https://storage.example/upload",
			Fields:      []core.FormField{{Name: "key", Value: "out/${filename}"}},
			MaxBytes:    1024,
			ExpiresUnix: now.Add(10 * time.Minute).Unix(),
			Recipient:   "age1example",
		}
		msg, err := core.NewMessageToken(core.MessageTokenRequest{
			Iss:             issuerID,
			Aud:             deploymentID,
			Sub:             owner,
			Tenant:          tenant,
			Thread:          thread,
			SettingsVersion: 1,
			Messages:        messages,
			Inputs:          inputs,
			OutputGrant:     grant,
		}, now)
		if err != nil {
			t.Fatalf("NewMessageToken: %v", err)
		}
		msgJTI = msg.JTI
		raw, err := signer.Sign(core.TypMessage, msg)
		if err != nil {
			t.Fatalf("Sign message: %v", err)
		}
		got, err := r.VerifyMessage(ctx, raw, now, authn.NewMemoryReplayCache())
		if err != nil {
			t.Fatalf("VerifyMessage: %v", err)
		}
		if got.Sub != owner || got.Tenant != tenant || got.Thread != thread || got.JTI != msg.JTI {
			t.Fatalf("verified message = %+v, want the signed claims", got)
		}
		wantOutputs, err := core.OutputsDigest(*grant)
		if err != nil {
			t.Fatalf("OutputsDigest: %v", err)
		}
		if got.Outputs == "" || got.Outputs != wantOutputs {
			t.Fatalf("outputs claim = %q, want %q", got.Outputs, wantOutputs)
		}
		wantInputs, err := core.InputsDigest(inputs)
		if err != nil {
			t.Fatalf("InputsDigest: %v", err)
		}
		if got.Inputs != wantInputs {
			t.Fatalf("inputs claim = %q, want %q", got.Inputs, wantInputs)
		}
		wantMessages, err := core.MessagesDigest(messages)
		if err != nil {
			t.Fatalf("MessagesDigest: %v", err)
		}
		if got.Messages != wantMessages {
			t.Fatalf("messages claim = %q, want %q", got.Messages, wantMessages)
		}
	})

	t.Run("approval", func(t *testing.T) {
		approval := core.Approval{
			Iss:          issuerID,
			Aud:          deploymentID,
			Tenant:       tenant,
			Thread:       thread,
			MJTI:         msgJTI,
			Run:          "run_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
			Approval:     "apr_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
			ActionHash:   runActionHash,
			Approver:     owner,
			Decision:     "approve",
			Confirmation: "",
			JTI:          "apv_jti_1",
			IAT:          now.Unix(),
			EXP:          now.Add(5 * time.Minute).Unix(),
		}
		raw, err := signer.Sign(core.TypApproval, approval)
		if err != nil {
			t.Fatalf("Sign approval: %v", err)
		}
		got, err := r.VerifyApproval(ctx, raw, now, authn.NewMemoryReplayCache())
		if err != nil {
			t.Fatalf("VerifyApproval: %v", err)
		}
		if got.Run != approval.Run || got.Approval != approval.Approval ||
			got.ActionHash != approval.ActionHash || got.Decision != approval.Decision {
			t.Fatalf("verified approval = %+v, want the signed claims", got)
		}
	})

	t.Run("control", func(t *testing.T) {
		control := core.Control{
			Iss:    issuerID,
			Aud:    deploymentID,
			Tenant: tenant,
			Action: "stop",
			Target: core.ControlTarget{
				Kind: "skill",
				Name: "org/assistant",
			},
			Reason:          "policy",
			Seq:             1,
			Decided:         now.Unix(),
			DurationSeconds: 60,
			JTI:             "ctl_jti_1",
			IAT:             now.Unix(),
			EXP:             now.Add(5 * time.Minute).Unix(),
		}
		raw, err := signer.Sign(core.TypControl, control)
		if err != nil {
			t.Fatalf("Sign control: %v", err)
		}
		got, err := r.VerifyControl(ctx, raw, now, authn.NewMemoryReplayCache())
		if err != nil {
			t.Fatalf("VerifyControl: %v", err)
		}
		if got.Action != control.Action || got.Target.Kind != control.Target.Kind ||
			got.Target.Name != control.Target.Name || got.Seq != control.Seq {
			t.Fatalf("verified control = %+v, want the signed claims", got)
		}
	})

	t.Run("watch", func(t *testing.T) {
		watch := core.WatchToken{
			Iss:    issuerID,
			Aud:    deploymentID,
			Tenant: tenant,
			Run:    "run_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
			JTI:    "wjt_1",
			IAT:    now.Unix(),
			EXP:    now.Add(60 * time.Second).Unix(),
		}
		raw, err := signer.Sign(core.TypWatch, watch)
		if err != nil {
			t.Fatalf("Sign watch: %v", err)
		}
		got, err := r.VerifyWatch(ctx, raw, now, authn.NewMemoryReplayCache())
		if err != nil {
			t.Fatalf("VerifyWatch: %v", err)
		}
		if got.Tenant != watch.Tenant || got.Run != watch.Run || got.JTI != watch.JTI {
			t.Fatalf("verified watch = %+v, want the signed claims", got)
		}
	})
}

// TestRuntimeMintedCallTokenVerifiesInSDK proves the cross-runtime A-1 contract:
// a runtime-call+jwt minted by internal/appauth.MintCall (app = the issuer's
// ap_ key) verifies in the Go SDK core, while the former iss-URL form is
// refused on both sides.
func TestRuntimeMintedCallTokenVerifiesInSDK(t *testing.T) {
	t.Parallel()
	runtime, _, _ := callSigner(t)
	set := core.JWKSet{}
	if err := json.Unmarshal(runtime.JWKS(), &set); err != nil {
		t.Fatalf("unmarshal runtime JWKS: %v", err)
	}
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

	binding := appauth.RunBinding{
		App:    core.AppKey(issuerID),
		Sub:    "idn_" + ulid,
		Tenant: "org_" + ulid,
		Thread: "thr_" + strings.Repeat("a", 64),
		Space:  "spc_" + ulid,
		MJTI:   "msg_" + ulid,
	}
	const (
		aud   = "kin-skills"
		scope = "threads.settings"
	)
	act := appauth.Act{Kind: "runtime", Name: "agent-runtime"}

	raw, err := appauth.MintCall(runtime, deploymentID, binding, aud, scope, act, now)
	if err != nil {
		t.Fatalf("MintCall: %v", err)
	}
	expect := core.NewCallExpect(issuerID, deploymentID, aud, scope, "runtime")
	got, err := core.VerifyCallToken(raw, set, expect, now)
	if err != nil {
		t.Fatalf("VerifyCallToken: %v", err)
	}
	if got.Iss != deploymentID || got.Aud != aud || got.App != core.AppKey(issuerID) ||
		got.Scope != scope || got.Act.Kind != "runtime" || got.Act.Name != "agent-runtime" {
		t.Fatalf("verified call claims = %+v, want the minted fields", got)
	}

	// The former iss-URL form is refused by the runtime minter.
	urlBinding := binding
	urlBinding.App = issuerID
	if _, err := appauth.MintCall(runtime, deploymentID, urlBinding, aud, scope, act, now); !errors.Is(err, appauth.ErrRefused) {
		t.Fatalf("MintCall with an iss URL as app: %v, want ErrRefused", err)
	}

	// And a call token carrying the iss URL as app is refused by the SDK.
	urlClaims := map[string]any{
		"iss":    deploymentID,
		"aud":    aud,
		"app":    issuerID,
		"sub":    "idn_" + ulid,
		"tenant": "org_" + ulid,
		"space":  "spc_" + ulid,
		"thread": "thr_" + strings.Repeat("a", 64),
		"mjti":   "msg_" + ulid,
		"act":    map[string]any{"kind": "runtime", "name": "agent-runtime", "hash": ""},
		"scope":  scope,
		"jti":    "call_iss_url_jti",
		"iat":    now.Unix(),
		"exp":    now.Add(60 * time.Second).Unix(),
	}
	urlPayload, err := json.Marshal(urlClaims)
	if err != nil {
		t.Fatalf("marshal url claims: %v", err)
	}
	urlToken, err := runtime.SignCompact(core.TypCall, urlPayload)
	if err != nil {
		t.Fatalf("SignCompact: %v", err)
	}
	if _, err := core.VerifyCallToken(urlToken, set, expect, now); !errors.Is(err, core.ErrVerify) {
		t.Fatalf("VerifyCallToken of an iss-URL app: %v, want ErrVerify", err)
	}
}
