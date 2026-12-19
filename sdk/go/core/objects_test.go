package core_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/sdk/go/core"
)

const (
	objIssuer     = "https://app.example"
	objDeployment = "agent-runtime:test"
	objTenant     = "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	objThread     = "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	objPerson     = "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	objRun        = "run_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	objApproval   = "apr_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	objCtxValue   = "prj_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
)

var objNow = time.Unix(1_700_000_000, 0).UTC()

func mustSigner(t *testing.T) *core.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ES256 key: %v", err)
	}
	s, err := core.NewSigner(key, "app-test")
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	return s
}

func decodeToken(t *testing.T, raw string) (map[string]any, map[string]any) {
	t.Helper()
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts, want 3", len(parts))
	}
	decode := func(s string) map[string]any {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("decode part: %v", err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("unmarshal part: %v", err)
		}
		return m
	}
	return decode(parts[0]), decode(parts[1])
}

func TestMessageTokenWithin2KiB(t *testing.T) {
	t.Parallel()
	signer := mustSigner(t)

	messages := []core.DigestMessage{{
		ID:        "m1",
		Role:      "user",
		Content:   "hello",
		ToolCalls: []core.ToolCall{},
	}}
	inputs := []core.InputEntry{{
		Set:    "input",
		Name:   "brief.txt",
		SHA256: strings.Repeat("a", 64),
		Label:  core.Label{Level: "public", Compartments: []string{}},
	}}
	grant := &core.OutputGrant{
		URL:         "https://storage.example/upload",
		Fields:      []core.FormField{{Name: "key", Value: "out/${filename}"}},
		MaxBytes:    1024,
		ExpiresUnix: objNow.Unix() + 600,
		Recipient:   "age1example",
	}
	ctx := map[string]string{
		"k00": objCtxValue,
		"k01": "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"k02": "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"k03": "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"k04": "agt_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"k05": "grt_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
	}

	req := core.MessageTokenRequest{
		Iss:             objIssuer,
		Aud:             objDeployment,
		Sub:             objPerson,
		Tenant:          objTenant,
		Thread:          objThread,
		SettingsVersion: 12,
		Agent:           "agt_" + strings.Repeat("A", 26),
		Grant:           "grt_" + strings.Repeat("B", 26),
		Ctx:             ctx,
		Messages:        messages,
		Inputs:          inputs,
		OutputGrant:     grant,
	}
	msg, err := core.NewMessageToken(req, objNow)
	if err != nil {
		t.Fatalf("NewMessageToken: %v", err)
	}
	if msg.JTI == "" {
		t.Fatal("NewMessageToken left jti empty")
	}
	if msg.IAT != objNow.Unix() || msg.EXP-msg.IAT != 900 {
		t.Fatalf("iat/exp = %d/%d, want %d/%d", msg.IAT, msg.EXP, objNow.Unix(), objNow.Unix()+900)
	}
	wantMessages, err := core.MessagesDigest(messages)
	if err != nil {
		t.Fatalf("MessagesDigest: %v", err)
	}
	wantInputs, err := core.InputsDigest(inputs)
	if err != nil {
		t.Fatalf("InputsDigest: %v", err)
	}
	wantOutputs, err := core.OutputsDigest(*grant)
	if err != nil {
		t.Fatalf("OutputsDigest: %v", err)
	}
	if msg.Messages != wantMessages || msg.Inputs != wantInputs || msg.Outputs != wantOutputs {
		t.Fatalf("digests = %q/%q/%q, want %q/%q/%q",
			msg.Messages, msg.Inputs, msg.Outputs, wantMessages, wantInputs, wantOutputs)
	}

	raw, err := signer.Sign(core.TypMessage, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(raw) > core.MaxTokenBytes {
		t.Fatalf("message token is %d bytes, want at most %d", len(raw), core.MaxTokenBytes)
	}

	t.Run("lifetime_over_15m_refused", func(t *testing.T) {
		bad := req
		bad.Lifetime = 15*time.Minute + time.Second
		if _, err := core.NewMessageToken(bad, objNow); err == nil {
			t.Fatal("NewMessageToken accepted a 15m1s lifetime")
		}
	})
	t.Run("oversized_token_refused", func(t *testing.T) {
		big := req
		big.Ctx = map[string]string{}
		for i := range 16 {
			big.Ctx[fmt.Sprintf("k%02d", i)] = strings.Repeat("a", 128)
		}
		// Build a token directly from a large valid claim to test the 2 KiB cap.
		bigMsg := msg
		bigMsg.Ctx = big.Ctx
		if _, err := signer.Sign(core.TypMessage, bigMsg); !errors.Is(err, core.ErrSign) {
			t.Fatalf("Sign of oversized token error = %v, want ErrSign", err)
		}
	})
}

func TestCommandsCarryNoNbf(t *testing.T) {
	t.Parallel()
	signer := mustSigner(t)
	now := objNow.Unix()

	approval := core.Approval{
		Iss:          objIssuer,
		Aud:          objDeployment,
		Tenant:       objTenant,
		Thread:       objThread,
		MJTI:         "msg_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		Run:          objRun,
		Approval:     objApproval,
		ActionHash:   "sha256:" + strings.Repeat("a", 64),
		Approver:     objPerson,
		Decision:     "approve",
		Confirmation: "",
		JTI:          "apv_jti_1",
		IAT:          now,
		EXP:          now + 300,
	}
	raw, err := signer.Sign(core.TypApproval, approval)
	if err != nil {
		t.Fatalf("Sign approval: %v", err)
	}
	_, claims := decodeToken(t, raw)
	if _, ok := claims["nbf"]; ok {
		t.Fatal("approval command carries nbf")
	}

	control := core.Control{
		Iss:    objIssuer,
		Aud:    objDeployment,
		Tenant: objTenant,
		Action: "stop",
		Target: core.ControlTarget{
			Kind: "skill",
			Name: "org/assistant",
		},
		Reason:          "policy",
		Seq:             1,
		Decided:         now,
		DurationSeconds: 60,
		JTI:             "ctl_jti_1",
		IAT:             now,
		EXP:             now + 300,
	}
	raw, err = signer.Sign(core.TypControl, control)
	if err != nil {
		t.Fatalf("Sign control: %v", err)
	}
	_, claims = decodeToken(t, raw)
	if _, ok := claims["nbf"]; ok {
		t.Fatal("control command carries nbf")
	}

	for _, typ := range []string{core.TypApproval, core.TypControl} {
		if _, err := signer.Sign(typ, map[string]any{
			"iss": objIssuer, "aud": objDeployment, "iat": now, "exp": now + 300,
			"jti": "j1", "nbf": now,
		}); !errors.Is(err, core.ErrSign) {
			t.Fatalf("Sign(%s) with nbf error = %v, want ErrSign", typ, err)
		}
	}
}

func edTestKey(t *testing.T) (ed25519.PrivateKey, core.JWKSet, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	const kid = "runtime-kid"
	jwk := core.JWK{
		Kty: "OKP",
		Crv: "Ed25519",
		Kid: kid,
		Alg: "EdDSA",
		Use: "sig",
		X:   base64.RawURLEncoding.EncodeToString(pub),
	}
	return priv, core.JWKSet{Keys: []core.JWK{jwk}}, kid
}

func signEdJWT(t *testing.T, priv ed25519.PrivateKey, kid, typ string, claims map[string]any) string {
	t.Helper()
	headerJSON, err := json.Marshal(map[string]any{"alg": "EdDSA", "kid": kid, "typ": typ})
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	input := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON)
	sig := ed25519.Sign(priv, []byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func validCallClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss":    objDeployment,
		"aud":    "kin-skills",
		"app":    core.AppKey(objIssuer),
		"sub":    objPerson,
		"tenant": objTenant,
		"space":  "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"thread": objThread,
		"mjti":   "msg_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"act":    map[string]any{"kind": "runtime", "name": "agent-runtime", "hash": ""},
		"scope":  "threads.settings",
		"jti":    "call_jti_1",
		"iat":    now.Unix(),
		"exp":    now.Unix() + 60,
	}
}

func callExpect() core.CallExpect {
	return core.NewCallExpect(objIssuer, objDeployment, "kin-skills", "threads.settings", "runtime")
}

func TestCallTokenAppClaim(t *testing.T) {
	t.Parallel()
	priv, keys, kid := edTestKey(t)
	now := objNow
	expect := callExpect()

	t.Run("valid", func(t *testing.T) {
		raw := signEdJWT(t, priv, kid, core.TypCall, validCallClaims(now))
		got, err := core.VerifyCallToken(raw, keys, expect, now)
		if err != nil {
			t.Fatalf("VerifyCallToken: %v", err)
		}
		if want := core.AppKey(objIssuer); got.App != want {
			t.Fatalf("app = %q, want %q", got.App, want)
		}
	})
	t.Run("APP-1", func(t *testing.T) {
		claims := validCallClaims(now)
		delete(claims, "app")
		raw := signEdJWT(t, priv, kid, core.TypCall, claims)
		_, err := core.VerifyCallToken(raw, keys, expect, now)
		if !errors.Is(err, core.ErrVerify) || !strings.Contains(err.Error(), "app") {
			t.Fatalf("error = %v, want an ErrVerify naming app", err)
		}
	})
	t.Run("APP-2", func(t *testing.T) {
		claims := validCallClaims(now)
		claims["app"] = core.AppKey("https://other.example")
		raw := signEdJWT(t, priv, kid, core.TypCall, claims)
		_, err := core.VerifyCallToken(raw, keys, expect, now)
		if !errors.Is(err, core.ErrVerify) || !strings.Contains(err.Error(), "app") {
			t.Fatalf("error = %v, want an ErrVerify naming app", err)
		}
	})
	t.Run("APP-3", func(t *testing.T) {
		claims := validCallClaims(now)
		claims["app"] = objIssuer
		raw := signEdJWT(t, priv, kid, core.TypCall, claims)
		_, err := core.VerifyCallToken(raw, keys, expect, now)
		if !errors.Is(err, core.ErrVerify) || !strings.Contains(err.Error(), "app") {
			t.Fatalf("error = %v, want an ErrVerify naming app", err)
		}
	})
}

func TestVerifyCallTokenRules(t *testing.T) {
	t.Parallel()
	priv, keys, kid := edTestKey(t)
	now := objNow

	t.Run("valid", func(t *testing.T) {
		raw := signEdJWT(t, priv, kid, core.TypCall, validCallClaims(now))
		got, err := core.VerifyCallToken(raw, keys, callExpect(), now)
		if err != nil {
			t.Fatalf("VerifyCallToken: %v, want success", err)
		}
		if got.Iss != objDeployment || got.Aud != "kin-skills" || got.App != core.AppKey(objIssuer) ||
			got.Sub != objPerson || got.Tenant != objTenant || got.Thread != objThread ||
			got.Scope != "threads.settings" || got.JTI != "call_jti_1" ||
			got.IAT != now.Unix() || got.EXP != now.Unix()+60 {
			t.Fatalf("claims = %+v, want the signed fields", got)
		}
		if got.Act.Kind != "runtime" || got.Act.Name != "agent-runtime" || got.Act.Hash != "" {
			t.Fatalf("act = %+v, want the runtime actor", got.Act)
		}
	})

	cases := []struct {
		name   string
		mutate func(map[string]any)
		rule   string
	}{
		{"wrong_iss", func(c map[string]any) { c["iss"] = "agent-runtime:other" }, "iss"},
		{"wrong_aud", func(c map[string]any) { c["aud"] = "kin-memory" }, "aud"},
		{"wrong_app", func(c map[string]any) { c["app"] = "https://other.example" }, "app"},
		{"wrong_scope", func(c map[string]any) { c["scope"] = "skills.fetch" }, "scope"},
		{"unknown_scope", func(c map[string]any) { c["scope"] = "telemetry.write" }, "scope"},
		{"wrong_act_kind", func(c map[string]any) {
			c["act"] = map[string]any{"kind": "skill", "name": "org/assistant", "hash": "sha256:" + strings.Repeat("b", 64)}
		}, "act"},
		{"runtime_act_wrong_name", func(c map[string]any) {
			c["act"] = map[string]any{"kind": "runtime", "name": "org/assistant", "hash": ""}
		}, "act"},
		{"runtime_act_with_hash", func(c map[string]any) {
			c["act"] = map[string]any{"kind": "runtime", "name": "agent-runtime", "hash": "sha256:" + strings.Repeat("b", 64)}
		}, "act"},
		{"lifetime_61s", func(c map[string]any) { c["exp"] = now.Unix() + 61 }, "exp"},
		{"lifetime_zero", func(c map[string]any) { c["exp"] = now.Unix() }, "exp"},
		{"expired", func(c map[string]any) {
			c["iat"] = now.Unix() - 121
			c["exp"] = now.Unix() - 61
		}, "exp"},
		{"iat_too_far_future", func(c map[string]any) {
			c["iat"] = now.Unix() + 61
			c["exp"] = now.Unix() + 121
		}, "iat"},
		{"unknown_member", func(c map[string]any) { c["extra"] = "x" }, "claims"},
		{"nbf_refused", func(c map[string]any) { c["nbf"] = now.Unix() }, "claims"},
		{"missing_sub", func(c map[string]any) { delete(c, "sub") }, "claims"},
		{"missing_space", func(c map[string]any) { delete(c, "space") }, "claims"},
		{"missing_tenant", func(c map[string]any) { delete(c, "tenant") }, "claims"},
		{"missing_thread", func(c map[string]any) { delete(c, "thread") }, "claims"},
		{"missing_mjti", func(c map[string]any) { delete(c, "mjti") }, "claims"},
		{"missing_jti", func(c map[string]any) { delete(c, "jti") }, "claims"},
		{"bad_tenant", func(c map[string]any) { c["tenant"] = "bad tenant" }, "claims"},
		{"bad_thread", func(c map[string]any) { c["thread"] = "bad/thread" }, "claims"},
		{"bad_jti", func(c map[string]any) { c["jti"] = "" }, "claims"},
		{"grant_without_agent", func(c map[string]any) {
			c["grant"] = "grt_" + strings.Repeat("B", 26)
		}, "claims"},
		{"bad_agent", func(c map[string]any) { c["agent"] = "agent" }, "claims"},
		{"string_iat", func(c map[string]any) { c["iat"] = fmt.Sprint(now.Unix()) }, "claims"},
		{"fraction_iat", func(c map[string]any) { c["iat"] = float64(now.Unix()) + 0.5 }, "claims"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := validCallClaims(now)
			tc.mutate(claims)
			raw := signEdJWT(t, priv, kid, core.TypCall, claims)
			_, err := core.VerifyCallToken(raw, keys, callExpect(), now)
			if err == nil {
				t.Fatal("VerifyCallToken succeeded, want refusal")
			}
			if !errors.Is(err, core.ErrVerify) {
				t.Fatalf("error = %v, want ErrVerify", err)
			}
			if !strings.Contains(err.Error(), tc.rule) {
				t.Fatalf("error = %q, want it to name rule %q", err.Error(), tc.rule)
			}
		})
	}

	t.Run("leeway_accepts_boundaries", func(t *testing.T) {
		// iat in the future by exactly 60 s is inside the leeway.
		claims := validCallClaims(now)
		claims["iat"] = now.Unix() + 60
		claims["exp"] = now.Unix() + 120
		raw := signEdJWT(t, priv, kid, core.TypCall, claims)
		if _, err := core.VerifyCallToken(raw, keys, callExpect(), now); err != nil {
			t.Fatalf("future iat at leeway boundary refused: %v", err)
		}
		// A token expired exactly 60 s ago is still accepted.
		claims = validCallClaims(now)
		claims["iat"] = now.Unix() - 120
		claims["exp"] = now.Unix() - 60
		raw = signEdJWT(t, priv, kid, core.TypCall, claims)
		if _, err := core.VerifyCallToken(raw, keys, callExpect(), now); err != nil {
			t.Fatalf("exp at leeway boundary refused: %v", err)
		}
	})

	t.Run("wrong_typ_refused", func(t *testing.T) {
		raw := signEdJWT(t, priv, kid, "app-message+jwt", validCallClaims(now))
		if _, err := core.VerifyCallToken(raw, keys, callExpect(), now); !errors.Is(err, core.ErrVerify) {
			t.Fatalf("error = %v, want ErrVerify", err)
		}
	})

	t.Run("unknown_kid_refused", func(t *testing.T) {
		raw := signEdJWT(t, priv, "other-kid", core.TypCall, validCallClaims(now))
		if _, err := core.VerifyCallToken(raw, keys, callExpect(), now); !errors.Is(err, core.ErrVerify) {
			t.Fatalf("error = %v, want ErrVerify", err)
		}
	})

	t.Run("bad_signature_refused", func(t *testing.T) {
		raw := signEdJWT(t, priv, kid, core.TypCall, validCallClaims(now))
		parts := strings.Split(raw, ".")
		parts[2] = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
		if _, err := core.VerifyCallToken(strings.Join(parts, "."), keys, callExpect(), now); !errors.Is(err, core.ErrVerify) {
			t.Fatalf("error = %v, want ErrVerify", err)
		}
	})
}

func validToolClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss":    objDeployment,
		"aud":    "kin-tools",
		"app":    core.AppKey(objIssuer),
		"sub":    objPerson,
		"tenant": objTenant,
		"space":  "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"thread": objThread,
		"mjti":   "msg_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"act":    map[string]any{"kind": "tool", "name": "app/search"},
		"scope":  "search",
		"args":   "sha256:" + strings.Repeat("c", 64),
		"label":  map[string]any{"level": "internal", "compartments": []string{"hr"}},
		"jti":    "tool_jti_1",
		"iat":    now.Unix(),
		"exp":    now.Unix() + 60,
	}
}

func validToolListClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss":    objDeployment,
		"aud":    "kin-tools",
		"app":    core.AppKey(objIssuer),
		"tenant": objTenant,
		"act":    map[string]any{"kind": "runtime", "name": "toolgw"},
		"scope":  "tools/list",
		"jti":    "list_jti_1",
		"iat":    now.Unix(),
		"exp":    now.Unix() + 60,
	}
}

func TestVerifyToolTokens(t *testing.T) {
	t.Parallel()
	priv, keys, kid := edTestKey(t)
	now := objNow
	toolExpect := core.ToolExpect{
		Issuer:   objDeployment,
		Audience: "kin-tools",
		App:      core.AppKey(objIssuer),
		Scope:    "search",
	}
	listExpect := core.ToolExpect{
		Issuer:   objDeployment,
		Audience: "kin-tools",
		App:      core.AppKey(objIssuer),
		Scope:    "tools/list",
	}

	t.Run("tool_call_valid", func(t *testing.T) {
		raw := signEdJWT(t, priv, kid, core.TypToolCall, validToolClaims(now))
		got, err := core.VerifyToolCallToken(raw, keys, toolExpect, now)
		if err != nil {
			t.Fatalf("VerifyToolCallToken: %v", err)
		}
		if got.Scope != "search" || got.Act.Kind != "tool" || got.Act.Name != "app/search" ||
			got.Label.Level != "internal" || len(got.Label.Compartments) != 1 || got.Label.Compartments[0] != "hr" {
			t.Fatalf("tool claims = %+v, want the signed fields", got)
		}
	})

	t.Run("tool_list_valid", func(t *testing.T) {
		raw := signEdJWT(t, priv, kid, core.TypToolList, validToolListClaims(now))
		got, err := core.VerifyToolListToken(raw, keys, listExpect, now)
		if err != nil {
			t.Fatalf("VerifyToolListToken: %v", err)
		}
		if got.Scope != "tools/list" || got.Act.Kind != "runtime" || got.Act.Name != "toolgw" {
			t.Fatalf("list claims = %+v, want the signed fields", got)
		}
	})

	t.Run("tool_typs_never_cross", func(t *testing.T) {
		callRaw := signEdJWT(t, priv, kid, core.TypToolCall, validToolClaims(now))
		if _, err := core.VerifyToolListToken(callRaw, keys, listExpect, now); !errors.Is(err, core.ErrVerify) {
			t.Fatalf("tool token accepted as list token: %v", err)
		}
		if _, err := core.VerifyCallToken(callRaw, keys, callExpect(), now); !errors.Is(err, core.ErrVerify) {
			t.Fatalf("tool token accepted as call token: %v", err)
		}
		listRaw := signEdJWT(t, priv, kid, core.TypToolList, validToolListClaims(now))
		if _, err := core.VerifyToolCallToken(listRaw, keys, toolExpect, now); !errors.Is(err, core.ErrVerify) {
			t.Fatalf("list token accepted as tool token: %v", err)
		}
	})

	toolCases := []struct {
		name   string
		mutate func(map[string]any)
		rule   string
	}{
		{"wrong_app_key", func(c map[string]any) { c["app"] = core.AppKey("https://other.example") }, "app"},
		{"wrong_aud", func(c map[string]any) { c["aud"] = "other-aud" }, "aud"},
		{"wrong_scope", func(c map[string]any) { c["scope"] = "other" }, "scope"},
		{"missing_args", func(c map[string]any) { delete(c, "args") }, "claims"},
		{"bad_args", func(c map[string]any) { c["args"] = "sha256:abc" }, "claims"},
		{"wrong_act_kind", func(c map[string]any) {
			c["act"] = map[string]any{"kind": "skill", "name": "app/search", "hash": "sha256:" + strings.Repeat("d", 64)}
		}, "act"},
		{"unsorted_label", func(c map[string]any) {
			c["label"] = map[string]any{"level": "internal", "compartments": []string{"legal", "hr"}}
		}, "claims"},
		{"nbf_refused", func(c map[string]any) { c["nbf"] = now.Unix() }, "claims"},
		{"expired", func(c map[string]any) {
			c["iat"] = now.Unix() - 121
			c["exp"] = now.Unix() - 61
		}, "exp"},
	}
	for _, tc := range toolCases {
		t.Run("tool_call_"+tc.name, func(t *testing.T) {
			claims := validToolClaims(now)
			tc.mutate(claims)
			raw := signEdJWT(t, priv, kid, core.TypToolCall, claims)
			_, err := core.VerifyToolCallToken(raw, keys, toolExpect, now)
			if err == nil || !errors.Is(err, core.ErrVerify) {
				t.Fatalf("error = %v, want ErrVerify", err)
			}
			if !strings.Contains(err.Error(), tc.rule) {
				t.Fatalf("error = %q, want it to name rule %q", err.Error(), tc.rule)
			}
		})
	}

	listCases := []struct {
		name   string
		mutate func(map[string]any)
		rule   string
	}{
		{"wrong_act", func(c map[string]any) {
			c["act"] = map[string]any{"kind": "runtime", "name": "agent-runtime"}
		}, "act"},
		{"extra_sub", func(c map[string]any) { c["sub"] = objPerson }, "claims"},
		{"missing_tenant", func(c map[string]any) { delete(c, "tenant") }, "claims"},
	}
	for _, tc := range listCases {
		t.Run("tool_list_"+tc.name, func(t *testing.T) {
			claims := validToolListClaims(now)
			tc.mutate(claims)
			raw := signEdJWT(t, priv, kid, core.TypToolList, claims)
			_, err := core.VerifyToolListToken(raw, keys, listExpect, now)
			if err == nil || !errors.Is(err, core.ErrVerify) {
				t.Fatalf("error = %v, want ErrVerify", err)
			}
			if !strings.Contains(err.Error(), tc.rule) {
				t.Fatalf("error = %q, want it to name rule %q", err.Error(), tc.rule)
			}
		})
	}
}

func TestNoSecretInErrors(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	signer, err := core.NewSigner(key, "canary-kid")
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	keyMaterial := []string{
		fmt.Sprintf("%x", key.D.Bytes()),
		fmt.Sprintf("%064x", key.D),
		key.D.String(),
		base64.RawURLEncoding.EncodeToString(key.D.Bytes()),
	}

	renderings := map[string]string{
		"String":      signer.String(),
		"fmt_v":       fmt.Sprintf("%v", signer),
		"fmt_plus_v":  fmt.Sprintf("%+v", signer),
		"fmt_sharp_v": fmt.Sprintf("%#v", signer),
		"fmt_s":       fmt.Sprintf("%s", signer),
		"fmt_q":       fmt.Sprintf("%q", signer),
		"fmt_x":       fmt.Sprintf("%x", signer),
		"fmt_d":       fmt.Sprintf("%d", signer),
	}
	if jsonBytes, err := json.Marshal(signer); err != nil {
		t.Fatalf("json.Marshal(signer): %v", err)
	} else {
		renderings["json"] = string(jsonBytes)
	}
	for name, rendered := range renderings {
		if !strings.Contains(rendered, "canary-kid") {
			t.Errorf("%s = %q, want it to carry the key id", name, rendered)
		}
		for _, secret := range keyMaterial {
			if strings.Contains(rendered, secret) {
				t.Errorf("%s = %q leaks private key material", name, rendered)
			}
		}
	}
	for name, rendered := range map[string]string{
		"ptr_sharp_v": fmt.Sprintf("%#v", &signer),
		"ptr_v":       fmt.Sprintf("%v", &signer),
	} {
		for _, secret := range keyMaterial {
			if strings.Contains(rendered, secret) {
				t.Errorf("%s = %q leaks private key material", name, rendered)
			}
		}
	}

	priv, keys, kid := edTestKey(t)
	canaryIss := "https://canary.example/secret-issuer"
	canaryAud := "canary-audience-secret"
	canarySub := "idn_canary_sub_secret"
	claims := validCallClaims(objNow)
	claims["iss"] = canaryIss
	claims["aud"] = canaryAud
	claims["sub"] = canarySub
	raw := signEdJWT(t, priv, kid, core.TypCall, claims)
	wrongExpect := callExpect()
	_, verr := core.VerifyCallToken(raw, keys, wrongExpect, objNow)
	if verr == nil {
		t.Fatal("VerifyCallToken succeeded, want refusal")
	}
	errorRenderings := []string{
		verr.Error(),
		fmt.Sprintf("%v", verr),
		fmt.Sprintf("%#v", verr),
	}
	for _, rendered := range errorRenderings {
		for _, secret := range append(keyMaterial, raw, canaryIss, canaryAud, canarySub) {
			if strings.Contains(rendered, secret) {
				t.Errorf("error %q leaks a secret value", rendered)
			}
		}
	}
}

// TestVerifyCallTokenSignalBinding proves a run.signal token must carry sig
// and sseq (a signal_id and a seq from 1 to 2^53 - 1), and that no other scope
// may carry either (contract §2.5, §17; change P-1).
func TestVerifyCallTokenSignalBinding(t *testing.T) {
	t.Parallel()
	priv, keys, kid := edTestKey(t)
	now := objNow
	sig := "sg_" + strings.Repeat("a", 32)
	signalClaims := func() map[string]any {
		c := validCallClaims(now)
		c["aud"] = "kin-agents"
		c["scope"] = core.ScopeRunSignal
		c["sig"] = sig
		c["sseq"] = 7
		return c
	}
	signalExpect := core.NewCallExpect(objIssuer, objDeployment, "kin-agents", core.ScopeRunSignal, "runtime")

	raw := signEdJWT(t, priv, kid, core.TypCall, signalClaims())
	got, err := core.VerifyCallToken(raw, keys, signalExpect, now)
	if err != nil {
		t.Fatalf("VerifyCallToken: %v, want success", err)
	}
	if got.Sig != sig || got.SSeq != 7 {
		t.Fatalf("sig, sseq = %q, %d, want %q, 7", got.Sig, got.SSeq, sig)
	}
	raw = signEdJWT(t, priv, kid, core.TypCall, func() map[string]any {
		c := signalClaims()
		c["sseq"] = core.MaxSignalSeq
		return c
	}())
	if _, err := core.VerifyCallToken(raw, keys, signalExpect, now); err != nil {
		t.Fatalf("sseq = 2^53 - 1: %v, want success", err)
	}

	refused := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"missing_sig", func(c map[string]any) { delete(c, "sig") }},
		{"missing_sseq", func(c map[string]any) { delete(c, "sseq") }},
		{"bad_sig", func(c map[string]any) { c["sig"] = "sg_" + strings.Repeat("A", 32) }},
		{"zero_sseq", func(c map[string]any) { c["sseq"] = 0 }},
		{"sseq_over_bound", func(c map[string]any) { c["sseq"] = int64(core.MaxSignalSeq) + 1 }},
		{"fraction_sseq", func(c map[string]any) { c["sseq"] = 1.5 }},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			c := signalClaims()
			tc.mutate(c)
			raw := signEdJWT(t, priv, kid, core.TypCall, c)
			if _, err := core.VerifyCallToken(raw, keys, signalExpect, now); !errors.Is(err, core.ErrVerify) {
				t.Fatalf("error = %v, want ErrVerify", err)
			}
		})
	}
	t.Run("sig_on_other_scope", func(t *testing.T) {
		c := validCallClaims(now)
		c["sig"] = sig
		c["sseq"] = 7
		raw := signEdJWT(t, priv, kid, core.TypCall, c)
		if _, err := core.VerifyCallToken(raw, keys, callExpect(), now); !errors.Is(err, core.ErrVerify) {
			t.Fatalf("error = %v, want ErrVerify", err)
		}
	})
}
