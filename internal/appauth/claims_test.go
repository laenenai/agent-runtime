package appauth_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// maxJSONInteger is the largest integer the contract allows in a JSON number:
// 2^53 - 1, so it survives a float64 round trip.
const maxJSONInteger = int64(1)<<53 - 1

// settingsDoc returns a complete, valid thread-settings payload. Tests mutate a
// fresh copy for each refusal.
func settingsDoc(now time.Time) map[string]any {
	return map[string]any{
		"iss":              issuerID,
		"aud":              deploymentID,
		"iat":              now.Unix(),
		"thread":           "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"tenant":           "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"space":            "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"owner":            "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"settings_version": maxJSONInteger,
		"ceiling": map[string]any{
			"level":        "confidential",
			"compartments": []any{"hr", "legal"},
		},
		"limits": map[string]any{
			"model_calls":           20,
			"seconds":               600,
			"max_approvals_per_run": 5,
			"max_run_seconds":       3600,
		},
		"approval_wait_seconds": 300,
		"approval_hold_seconds": 86400,
		"ctx": map[string]any{
			"project": "prj_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		},
		"model_policy": map[string]any{
			"allowed_classes": []any{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
			"allowed_models":  []any{"claude-sonnet", "local/llama"},
		},
	}
}

// ctxDoc returns n context keys whose values are valueLen bytes long, so a
// test can hit the 768-byte compact-JSON bound exactly.
func ctxDoc(n, valueLen int) map[string]any {
	m := make(map[string]any, n)
	for i := range n {
		m[fmt.Sprintf("k%02d", i)] = strings.Repeat("a", valueLen)
	}
	return m
}

func TestSettingsValid(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	doc := settingsDoc(now)
	raw := iss.mint(t, typSettings, iss.kid, doc)
	got, err := r.VerifySettings(context.Background(), raw, now)
	if err != nil {
		t.Fatalf("VerifySettings: %v, want success", err)
	}

	if got.Iss != issuerID || got.Aud != deploymentID {
		t.Fatalf("iss/aud = %q/%q, want %q/%q", got.Iss, got.Aud, issuerID, deploymentID)
	}
	if got.Thread != doc["thread"] || got.Tenant != doc["tenant"] ||
		got.Space != doc["space"] || got.Owner != doc["owner"] {
		t.Fatalf("identities = %q/%q/%q/%q, want the document's",
			got.Thread, got.Tenant, got.Space, got.Owner)
	}
	if got.IAT != now.Unix() {
		t.Fatalf("iat = %d, want %d", got.IAT, now.Unix())
	}
	if got.Version != uint64(maxJSONInteger) {
		t.Fatalf("settings_version = %d, want %d", got.Version, maxJSONInteger)
	}
	wantCeiling := labels.Label{Level: "confidential", Compartments: []string{"hr", "legal"}}
	if !reflect.DeepEqual(got.Ceiling, wantCeiling) {
		t.Fatalf("ceiling = %#v, want %#v", got.Ceiling, wantCeiling)
	}
	wantLimits := appauth.Limits{ModelCalls: 20, Seconds: 600, MaxApprovalsPerRun: 5, MaxRunSeconds: 3600}
	if got.Limits != wantLimits {
		t.Fatalf("limits = %#v, want %#v", got.Limits, wantLimits)
	}
	if got.ApprovalWaitSeconds != 300 || got.ApprovalHoldSeconds != 86400 {
		t.Fatalf("approval seconds = %d/%d, want 300/86400",
			got.ApprovalWaitSeconds, got.ApprovalHoldSeconds)
	}
	if !reflect.DeepEqual(got.Ctx, map[string]string{"project": "prj_01JFQ7Z8K3M9X2C4V6B8N0P1R3"}) {
		t.Fatalf("ctx = %#v, want the document's", got.Ctx)
	}
	wantPolicy := appauth.ModelPolicy{
		AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
		AllowedModels:  []string{"claude-sonnet", "local/llama"},
	}
	if !reflect.DeepEqual(got.ModelPolicy, wantPolicy) {
		t.Fatalf("model_policy = %#v, want %#v", got.ModelPolicy, wantPolicy)
	}
	payload, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal document: %v", err)
	}
	if got.Raw != string(payload) {
		t.Fatalf("raw = %q, want the verified payload %q", got.Raw, payload)
	}
}

// TestSettingsSpaceOptional proves erratum E-4: space is optional and, when
// present, must be well-formed.
func TestSettingsSpaceOptional(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	for _, tc := range []struct {
		name    string
		mutate  func(map[string]any)
		want    string
		refused bool
	}{
		{name: "absent", mutate: func(d map[string]any) { delete(d, "space") }, want: ""},
		{name: "empty", mutate: func(d map[string]any) { d["space"] = "" }, want: ""},
		{name: "malformed", mutate: func(d map[string]any) { d["space"] = "bad space" }, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := settingsDoc(now)
			tc.mutate(doc)
			raw := iss.mint(t, typSettings, iss.kid, doc)
			got, err := r.VerifySettings(context.Background(), raw, now)
			if tc.refused {
				if !errors.Is(err, appauth.ErrRefused) {
					t.Fatalf("VerifySettings = %v, want ErrRefused", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("VerifySettings: %v, want success", err)
			}
			if got.Space != tc.want {
				t.Fatalf("space = %q, want %q", got.Space, tc.want)
			}
		})
	}
}

func TestSettingsRefusals(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	limits := func(d map[string]any) map[string]any { return d["limits"].(map[string]any) }
	policy := func(d map[string]any) map[string]any { return d["model_policy"].(map[string]any) }

	table := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"unknown_top_level", func(d map[string]any) { d["cost"] = 1 }},
		{"unknown_limits_member", func(d map[string]any) { limits(d)["cost"] = 1 }},
		{"cost_limit", func(d map[string]any) { limits(d)["cost_usd"] = 0.5 }},
		{"max_run_below_seconds", func(d map[string]any) {
			limits(d)["seconds"] = 600
			limits(d)["max_run_seconds"] = 599
		}},
		{"model_calls_zero", func(d map[string]any) { limits(d)["model_calls"] = 0 }},
		{"model_calls_over", func(d map[string]any) { limits(d)["model_calls"] = 1001 }},
		{"model_calls_fraction", func(d map[string]any) { limits(d)["model_calls"] = json.RawMessage("1.0") }},
		{"seconds_zero", func(d map[string]any) { limits(d)["seconds"] = 0 }},
		{"seconds_over", func(d map[string]any) { limits(d)["seconds"] = 7201 }},
		{"approvals_negative", func(d map[string]any) { limits(d)["max_approvals_per_run"] = -1 }},
		{"approvals_over", func(d map[string]any) { limits(d)["max_approvals_per_run"] = 101 }},
		{"approval_wait_over", func(d map[string]any) { d["approval_wait_seconds"] = 86401 }},
		{"approval_hold_missing", func(d map[string]any) { delete(d, "approval_hold_seconds") }},
		{"approval_hold_over", func(d map[string]any) { d["approval_hold_seconds"] = 604801 }},
		{"version_zero", func(d map[string]any) { d["settings_version"] = 0 }},
		{"version_2_53", func(d map[string]any) { d["settings_version"] = maxJSONInteger + 1 }},
		{"version_fraction", func(d map[string]any) { d["settings_version"] = json.RawMessage("1.0") }},
		{"version_exponent", func(d map[string]any) { d["settings_version"] = json.RawMessage("1e3") }},
		{"version_string", func(d map[string]any) { d["settings_version"] = "1" }},
		{"version_negative", func(d map[string]any) { d["settings_version"] = -1 }},
		{"iat_fraction", func(d map[string]any) { d["iat"] = json.RawMessage("1.0") }},
		{"class_unspecified", func(d map[string]any) {
			policy(d)["allowed_classes"] = []any{"MODEL_CLASS_UNSPECIFIED"}
		}},
		{"classes_empty", func(d map[string]any) { policy(d)["allowed_classes"] = []any{} }},
		{"ctx_too_many", func(d map[string]any) { d["ctx"] = ctxDoc(17, 1) }},
		{"ctx_reserved_key", func(d map[string]any) { d["ctx"] = map[string]any{"tenant": "x"} }},
		{"ctx_value_slash", func(d map[string]any) { d["ctx"] = map[string]any{"project": "a/b"} }},
		{"ctx_too_large", func(d map[string]any) { d["ctx"] = ctxDoc(16, 39) }},
	}

	for _, tc := range table {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := settingsDoc(now)
			tc.mutate(doc)
			raw := iss.mint(t, typSettings, iss.kid, doc)
			_, err := r.VerifySettings(context.Background(), raw, now)
			requireRefused(t, err)
		})
	}
}

// messageDoc returns a complete, valid message token payload with agent, grant
// and ctx.
func messageDoc(now time.Time) map[string]any {
	c := claimsFor(issuerID, deploymentID, now, 900*time.Second)
	c["sub"] = "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	c["tenant"] = "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	c["thread"] = "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	c["settings_version"] = 12
	c["inputs"] = "sha256:" + strings.Repeat("a", 64)
	c["messages"] = "sha256:" + strings.Repeat("b", 64)
	c["jti"] = "jit_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	c["agent"] = "agt_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	c["grant"] = "grn_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	c["ctx"] = map[string]any{"project": "prj_01JFQ7Z8K3M9X2C4V6B8N0P1R3"}
	return c
}

func TestMessageValid(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	raw := iss.mint(t, typMessage, iss.kid, messageDoc(now))
	got, err := r.VerifyMessage(context.Background(), raw, now, authn.NewMemoryReplayCache())
	if err != nil {
		t.Fatalf("VerifyMessage: %v, want success", err)
	}

	want := appauth.MessageToken{
		Iss:             issuerID,
		Sub:             "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		Tenant:          "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		Thread:          "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		JTI:             "jit_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		Inputs:          "sha256:" + strings.Repeat("a", 64),
		Messages:        "sha256:" + strings.Repeat("b", 64),
		Agent:           "agt_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		Grant:           "grn_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		SettingsVersion: 12,
		IAT:             now.Unix(),
		EXP:             now.Add(900 * time.Second).Unix(),
		Ctx:             map[string]string{"project": "prj_01JFQ7Z8K3M9X2C4V6B8N0P1R3"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("message token = %#v, want %#v", got, want)
	}
}

func TestMessageRefusals(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	table := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"grant_without_agent", func(d map[string]any) { delete(d, "agent") }},
		{"sub_missing", func(d map[string]any) { delete(d, "sub") }},
		{"version_zero", func(d map[string]any) { d["settings_version"] = 0 }},
		{"messages_missing", func(d map[string]any) { delete(d, "messages") }},
		{"messages_invalid", func(d map[string]any) { d["messages"] = "sha256:short" }},
		{"history_member", func(d map[string]any) { d["history"] = "sha256:" + strings.Repeat("b", 64) }},
		{"unknown_claim", func(d map[string]any) { d["roles"] = []any{"admin"} }},
		{"life_over_max", func(d map[string]any) { d["exp"] = now.Unix() + 901 }},
	}

	for _, tc := range table {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := messageDoc(now)
			tc.mutate(doc)
			raw := iss.mint(t, typMessage, iss.kid, doc)
			_, err := r.VerifyMessage(context.Background(), raw, now, authn.NewMemoryReplayCache())
			requireRefused(t, err)
		})
	}
}

// TestMessageCtxBounds is conformance CTX-1 for the message token: the §12e
// bounds on ctx are enforced there as on the settings document. 16 keys and
// exactly 768 bytes of compact JSON are accepted.
func TestMessageCtxBounds(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	// 16 keys "k00".."k15" with 38-byte values are 16*(2+3+1+2+38)+15+2 = 753
	// bytes; one more value byte on 15 of them reaches 768 exactly.
	atCap := ctxDoc(16, 38)
	for i := range 15 {
		atCap[fmt.Sprintf("k%02d", i)] = strings.Repeat("a", 39)
	}
	encoded, err := json.Marshal(atCap)
	if err != nil {
		t.Fatalf("marshal ctx: %v", err)
	}
	if len(encoded) != 768 {
		t.Fatalf("the at-cap ctx is %d bytes, want 768", len(encoded))
	}

	table := []struct {
		name    string
		ctx     map[string]any
		refused bool
	}{
		{"16_keys_768_bytes", atCap, false},
		{"17_keys", ctxDoc(17, 1), true},
		{"769_bytes", ctxDoc(16, 39), true},
		{"key_uppercase", map[string]any{"Project": "x"}, true},
		{"key_leading_digit", map[string]any{"1project": "x"}, true},
		{"key_33_chars", map[string]any{"k" + strings.Repeat("a", 32): "x"}, true},
		{"value_slash", map[string]any{"project": "a/b"}, true},
		{"value_empty", map[string]any{"project": ""}, true},
		{"value_129_chars", map[string]any{"project": strings.Repeat("a", 129)}, true},
		{"value_not_string", map[string]any{"project": 1}, true},
		{"reserved_key_mjti", map[string]any{"mjti": "x"}, true},
	}
	for _, tc := range table {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := messageDoc(now)
			doc["ctx"] = tc.ctx
			raw := iss.mint(t, typMessage, iss.kid, doc)
			_, err := r.VerifyMessage(context.Background(), raw, now, authn.NewMemoryReplayCache())
			if tc.refused {
				requireRefused(t, err)
				return
			}
			if err != nil {
				t.Fatalf("VerifyMessage: %v, want success", err)
			}
		})
	}
}

// TestMessageReplayAcrossNodes is the review-focus case for message tokens:
// two registry values share one NATS replay cache, so a token used at one node
// is refused at another.
func TestMessageReplayAcrossNodes(t *testing.T) {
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

	raw := iss.mint(t, typMessage, iss.kid, messageDoc(now))
	if _, err := nodeA.VerifyMessage(ctx, raw, now, cache); err != nil {
		t.Fatalf("node A VerifyMessage: %v, want success", err)
	}
	if _, err := nodeB.VerifyMessage(ctx, raw, now, cache); !errors.Is(err, appauth.ErrRefused) {
		t.Fatalf("node B VerifyMessage = %v, want ErrRefused", err)
	}
}
