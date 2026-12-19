package appfake_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/toolauth"
)

const (
	testIss          = "https://app.test"
	testDeploymentID = "agent-runtime:test"
	testThread       = "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
)

// fixedNow is the clock the call-token tests inject, so none of them depend on
// wall time or cross the 60 s leeway boundary by accident.
var fixedNow = time.Unix(1_700_000_000, 0).UTC()

func TestFakeSignsVerifiable(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	ctx := context.Background()
	k := appfake.Start(t, appfake.Options{Iss: testIss, DeploymentID: testDeploymentID})
	r := registryFor(t, k)

	settings := appauth.Settings{
		Iss:                 testIss,
		Aud:                 testDeploymentID,
		Thread:              testThread,
		Tenant:              "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		Space:               "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		Owner:               "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		IAT:                 now.Unix(),
		Version:             1,
		Ceiling:             labels.Label{Level: "confidential", Compartments: []string{"hr"}},
		Limits:              appauth.Limits{ModelCalls: 2, Seconds: 60, MaxApprovalsPerRun: 1, MaxRunSeconds: 120},
		ApprovalWaitSeconds: 30,
		ApprovalHoldSeconds: 60,
		Ctx:                 map[string]string{"project": "prj_01JFQ7Z8K3M9X2C4V6B8N0P1R3"},
		ModelPolicy:         appauth.ModelPolicy{AllowedClasses: []string{"MODEL_CLASS_LOCAL"}, AllowedModels: []string{}},
	}
	got, err := r.VerifySettings(ctx, k.SignSettings(settings), now)
	if err != nil {
		t.Fatalf("VerifySettings: %v, want success", err)
	}
	if got.Raw == "" {
		t.Fatal("verified settings have no raw payload")
	}
	got.Raw = ""
	if !reflect.DeepEqual(got, settings) {
		t.Fatalf("settings round trip = %#v, want %#v", got, settings)
	}

	msg := appauth.MessageToken{
		Iss:             testIss,
		Sub:             "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		Tenant:          "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		Thread:          testThread,
		JTI:             "msg_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		SettingsVersion: 1,
		Messages:        "sha256:" + strings.Repeat("a", 64),
		IAT:             now.Unix(),
		EXP:             now.Unix() + 900,
		Ctx:             map[string]string{"project": "prj_01JFQ7Z8K3M9X2C4V6B8N0P1R3"},
	}
	gotMsg, err := r.VerifyMessage(ctx, k.SignMessage(msg), now, authn.NewMemoryReplayCache())
	if err != nil {
		t.Fatalf("VerifyMessage: %v, want success", err)
	}
	if !reflect.DeepEqual(gotMsg, msg) {
		t.Fatalf("message round trip = %#v, want %#v", gotMsg, msg)
	}

	control := k.SignControl(map[string]any{
		"iat": now.Unix(), "exp": now.Unix() + 300, "jti": "ctl_1", "command": "stop",
	})
	if _, _, err := r.Verify(ctx, control, "app-control+jwt", 300*time.Second, now); err != nil {
		t.Fatalf("Verify control: %v, want success", err)
	}

	approval := k.SignApproval(map[string]any{
		"iat": now.Unix(), "exp": now.Unix() + 300, "jti": "apv_1", "decision": "approve",
	})
	if _, _, err := r.Verify(ctx, approval, "app-approval+jwt", 300*time.Second, now); err != nil {
		t.Fatalf("Verify approval: %v, want success", err)
	}
}

// TestFakeSignsUnderChosenTyp proves SignControlAs and SignApprovalAs put the
// chosen typ in the header, which tests need to present an object at another
// endpoint (NAM-2).
func TestFakeSignsUnderChosenTyp(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	ctx := context.Background()
	k := appfake.Start(t, appfake.Options{Iss: testIss, DeploymentID: testDeploymentID})
	r := registryFor(t, k)
	claims := map[string]any{
		"iat": now.Unix(), "exp": now.Unix() + 300, "jti": "cmd_as_1",
	}

	controlAs := k.SignControlAs("app-approval+jwt", claims)
	if _, _, err := r.Verify(ctx, controlAs, "app-approval+jwt", 300*time.Second, now); err != nil {
		t.Fatalf("Verify control as approval typ: %v, want success", err)
	}
	approvalAs := k.SignApprovalAs("app-control+jwt", claims)
	if _, _, err := r.Verify(ctx, approvalAs, "app-control+jwt", 300*time.Second, now); err != nil {
		t.Fatalf("Verify approval as control typ: %v, want success", err)
	}
}

func TestFakeRefusesWrongCallToken(t *testing.T) {
	t.Parallel()
	key, signer, runtimeJWKS := runtimeSigner(t)
	k := appfake.Start(t, appfake.Options{
		Iss:            testIss,
		DeploymentID:   testDeploymentID,
		RuntimeJWKSURL: runtimeJWKS,
		Clock:          func() time.Time { return fixedNow },
	})
	k.SetSettings(testThread, "settings-doc")
	client := &http.Client{Timeout: 5 * time.Second}

	status, body := postSettings(t, client, k, mintCall(t, key, "kin-skills", "threads.settings"))
	if status != http.StatusOK {
		t.Fatalf("valid call token: status = %d, want 200", status)
	}
	if body != "settings-doc" {
		t.Fatalf("settings body = %q, want the stored document", body)
	}

	status, _ = postSettings(t, client, k, mintCall(t, key, "kin-skills", "skills.fetch"))
	if status != http.StatusUnauthorized {
		t.Fatalf("wrong scope: status = %d, want 401", status)
	}

	toolToken, err := signer.MintService("kin-skills", "threads.settings")
	if err != nil {
		t.Fatalf("MintService: %v", err)
	}
	status, _ = postSettings(t, client, k, toolToken)
	if status != http.StatusUnauthorized {
		t.Fatalf("tool token: status = %d, want 401", status)
	}

	calls := k.Calls()
	if len(calls) != 3 {
		t.Fatalf("recorded calls = %d, want 3", len(calls))
	}
	if want := (appfake.Call{Method: "GetThreadSettings", Scope: "threads.settings", App: tenancy.IssuerKeyFor(testIss).String()}); calls[0] != want {
		t.Fatalf("first call = %#v, want %#v", calls[0], want)
	}
	if calls[1].Method != "GetThreadSettings" || calls[1].Scope != "skills.fetch" {
		t.Fatalf("second call = %#v, want the wrong-scope request", calls[1])
	}
	if calls[2].Method != "GetThreadSettings" || calls[2].Scope != "" {
		t.Fatalf("third call = %#v, want the unparsable tool token", calls[2])
	}
}

func TestFakeDown(t *testing.T) {
	t.Parallel()
	k := appfake.Start(t, appfake.Options{Iss: testIss, DeploymentID: testDeploymentID})
	k.Down(true)
	client := &http.Client{Timeout: 5 * time.Second}

	status, _ := postSettings(t, client, k, "ignored-while-down")
	if status != http.StatusServiceUnavailable {
		t.Fatalf("down: status = %d, want 503", status)
	}
}

func TestFakeRefusesExpiredCallToken(t *testing.T) {
	t.Parallel()
	refuseCall(t, func(claims map[string]any) {
		claims["iat"] = fixedNow.Unix() - 121
		claims["exp"] = fixedNow.Unix() - 61
	})
}

func TestFakeRefusesTooLongCallToken(t *testing.T) {
	t.Parallel()
	refuseCall(t, func(claims map[string]any) {
		claims["iat"] = fixedNow.Unix() - 10
		claims["exp"] = fixedNow.Unix() + 60
	})
}

// TestFakeCallTokenLifetimeEdge is conformance LIF-2 at App's side: a call
// token living exactly 60 s from iat is accepted (TestFakeRefusesWrongCallToken
// sends one) and one living 61 s is refused. The runtime's side, minting at
// exactly 60 s, is TestMintCallShape.
func TestFakeCallTokenLifetimeEdge(t *testing.T) {
	t.Parallel()
	refuseCall(t, func(claims map[string]any) {
		claims["iat"] = fixedNow.Unix()
		claims["exp"] = fixedNow.Unix() + 61
	})
}

func TestFakeRefusesFutureIATCallToken(t *testing.T) {
	t.Parallel()
	refuseCall(t, func(claims map[string]any) {
		claims["iat"] = fixedNow.Unix() + 61
		claims["exp"] = fixedNow.Unix() + 120
	})
}

func TestFakeRefusesWrongThreadCallToken(t *testing.T) {
	t.Parallel()
	refuseCall(t, func(claims map[string]any) {
		claims["thread"] = "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R4"
	})
}

func TestFakeRefusesWrongIssCallToken(t *testing.T) {
	t.Parallel()
	refuseCall(t, func(claims map[string]any) {
		claims["iss"] = "agent-runtime:other"
	})
}

// TestFakeRefusesWrongAppCallToken proves App refuses a call token minted for
// another app: the `app` claim must equal its own ap_ key.
func TestFakeRefusesWrongAppCallToken(t *testing.T) {
	t.Parallel()
	refuseCall(t, func(claims map[string]any) {
		claims["app"] = "https://other.example"
	})
}

// TestFakeCallTokenAppClaim is conformance APP-1..3 at App's side: a call
// token missing app, naming another app's ap_ key, or carrying an iss URL in
// its place is refused, while the app's own ap_ key is accepted.
func TestFakeCallTokenAppClaim(t *testing.T) {
	t.Parallel()
	t.Run("APP-1 missing app", func(t *testing.T) {
		refuseCall(t, func(claims map[string]any) {
			delete(claims, "app")
		})
	})
	t.Run("APP-2 another app key", func(t *testing.T) {
		refuseCall(t, func(claims map[string]any) {
			claims["app"] = tenancy.IssuerKeyFor("https://other.example").String()
		})
	})
	t.Run("APP-3 iss URL", func(t *testing.T) {
		refuseCall(t, func(claims map[string]any) {
			claims["app"] = testIss
		})
	})
	t.Run("correct app key accepted", func(t *testing.T) {
		key, _, runtimeJWKS := runtimeSigner(t)
		k := appfake.Start(t, appfake.Options{
			Iss:            testIss,
			DeploymentID:   testDeploymentID,
			RuntimeJWKSURL: runtimeJWKS,
			Clock:          func() time.Time { return fixedNow },
		})
		k.SetSettings(testThread, "settings-doc")
		client := &http.Client{Timeout: 5 * time.Second}
		status, body := postSettings(t, client, k, mintCall(t, key, "kin-skills", "threads.settings"))
		if status != http.StatusOK {
			t.Fatalf("correct app key: status = %d, want 200", status)
		}
		if body != "settings-doc" {
			t.Fatalf("settings body = %q, want the stored document", body)
		}
		if calls := k.Calls(); len(calls) != 1 || calls[0].App != tenancy.IssuerKeyFor(testIss).String() {
			t.Fatalf("recorded calls = %+v, want one with the app's ap_ key", calls)
		}
	})
}

func TestFakeRefusesWrongActCallToken(t *testing.T) {
	t.Parallel()
	refuseCall(t, func(claims map[string]any) {
		claims["act"] = map[string]any{"kind": "skill", "name": "agent-runtime", "hash": ""}
	})
}

func TestFakeRefusesMissingMJTICallToken(t *testing.T) {
	t.Parallel()
	refuseCall(t, func(claims map[string]any) {
		delete(claims, "mjti")
	})
}

// registryFor builds the runtime's issuer registry from the fake's published
// entry, so the tests verify signed objects through the real loader.
func registryFor(t *testing.T, k *appfake.App) *appauth.Registry {
	t.Helper()
	entry := k.RegistryEntry()
	doc := fmt.Sprintf("deployment_id: %q\nissuers:\n  - iss: %q\n    name: app\n    jwks_url: %q\n    dev: %v\n    capabilities:\n      context:\n        endpoint: %q\n        audience: %q\n",
		entry.DeploymentID, entry.Iss, entry.JWKSURL, entry.Dev,
		entry.Capabilities[appauth.CapContext].URL, entry.Capabilities[appauth.CapContext].Audience)
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuers: %v", err)
	}
	r, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("LoadIssuers: %v", err)
	}
	return r
}

// runtimeSigner stands in for the runtime: one Ed25519 key, its toolauth
// signer, and the JWKS the fake fetches to verify call tokens.
func runtimeSigner(t *testing.T) (ed25519.PrivateKey, *toolauth.Signer, string) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	kid, err := toolauth.KeyID(key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}
	signer := toolauth.NewSigner(key, kid)
	jwks := signer.JWKS()
	if jwks == nil {
		t.Fatal("toolauth signer published no JWKS")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	}))
	t.Cleanup(srv.Close)
	return key, signer, srv.URL
}

// mintCall signs a valid runtime call token. Task 10's minter is not available
// in every worktree, so the fake's tests mint the same shape themselves.
func mintCall(t *testing.T, key ed25519.PrivateKey, aud, scope string) string {
	t.Helper()
	return mintCallClaims(t, key, validCallClaims(aud, scope))
}

// validCallClaims is the call token App accepts: the runtime's deployment,
// the given audience and scope, and every claim §2.5 requires.
func validCallClaims(aud, scope string) map[string]any {
	now := fixedNow.Unix()
	return map[string]any{
		"iss":    testDeploymentID,
		"aud":    aud,
		"app":    tenancy.IssuerKeyFor(testIss).String(),
		"sub":    "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"tenant": "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"space":  "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"thread": testThread,
		"mjti":   "msg_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		"act":    map[string]any{"kind": "runtime", "name": "agent-runtime", "hash": ""},
		"scope":  scope,
		"jti":    "call_1",
		"iat":    now,
		"exp":    now + 60,
	}
}

// refuseCall sends a GetThreadSettings call whose token the mutation has made
// invalid, and requires App to refuse it with 401.
func refuseCall(t *testing.T, mutate func(claims map[string]any)) {
	t.Helper()
	key, _, runtimeJWKS := runtimeSigner(t)
	k := appfake.Start(t, appfake.Options{
		Iss:            testIss,
		DeploymentID:   testDeploymentID,
		RuntimeJWKSURL: runtimeJWKS,
		Clock:          func() time.Time { return fixedNow },
	})
	k.SetSettings(testThread, "settings-doc")
	claims := validCallClaims("kin-skills", "threads.settings")
	mutate(claims)
	client := &http.Client{Timeout: 5 * time.Second}
	status, _ := postSettings(t, client, k, mintCallClaims(t, key, claims))
	if status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", status)
	}
}

// mintCallClaims signs an arbitrary call-token claim set with the runtime key.
func mintCallClaims(t *testing.T, key ed25519.PrivateKey, claims map[string]any) string {
	t.Helper()
	kid, err := toolauth.KeyID(key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal call claims: %v", err)
	}
	opts := (&jose.SignerOptions{}).
		WithType(jose.ContentType("runtime-call+jwt")).
		WithHeader("kid", kid)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, opts)
	if err != nil {
		t.Fatalf("new call signer: %v", err)
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("sign call token: %v", err)
	}
	raw, err := obj.CompactSerialize()
	if err != nil {
		t.Fatalf("serialize call token: %v", err)
	}
	return raw
}

// postSettings makes the GetThreadSettings call the runtime client will make.
func postSettings(t *testing.T, client *http.Client, k *appfake.App, token string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		k.Endpoint()+"/app.threads.v1.ThreadSettingsDelivery/GetThreadSettings",
		strings.NewReader(`{"thread_id":"`+testThread+`"}`))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("GetThreadSettings: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if res.StatusCode != http.StatusOK {
		return res.StatusCode, string(body)
	}
	var out struct {
		Settings string `json:"settings"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return res.StatusCode, out.Settings
}
