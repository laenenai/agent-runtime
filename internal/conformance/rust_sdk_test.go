package conformance_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/toolauth"
)

// TestRustVectorsMatchContract keeps the self-contained copies under
// sdk/rust/tests/vectors byte-identical to the contract files they came from.
func TestRustVectorsMatchContract(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..")
	pairs := []struct {
		contract string
		copy     string
	}{
		{
			filepath.Join(root, "docs", "contracts", "app-runtime-v1", "fixtures", "jcs-vectors.json"),
			filepath.Join(root, "sdk", "rust", "tests", "vectors", "jcs-vectors.json"),
		},
		{
			filepath.Join(root, "docs", "contracts", "app-runtime-v1", "conformance", "messages-vectors.json"),
			filepath.Join(root, "sdk", "rust", "tests", "vectors", "messages-vectors.json"),
		},
		{
			filepath.Join(root, "docs", "contracts", "app-runtime-v1", "conformance", "key-vectors.json"),
			filepath.Join(root, "sdk", "rust", "tests", "vectors", "key-vectors.json"),
		},
	}
	for _, pair := range pairs {
		want, err := os.ReadFile(pair.contract) // #nosec G304 -- fixed contract paths.
		if err != nil {
			t.Fatalf("read %s: %v", pair.contract, err)
		}
		got, err := os.ReadFile(pair.copy) // #nosec G304 -- fixed SDK path.
		if err != nil {
			t.Fatalf("read %s: %v", pair.copy, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs from %s; copy the contract vector verbatim", pair.copy, pair.contract)
		}
	}
}

// TestRustDefaultFeaturesNoArbitraryPrecision proves the SDK's default
// feature set does not enable serde_json's arbitrary_precision: Cargo unifies
// features across a workspace, and Kin's workspace must keep serde_json's
// normal number handling.
func TestRustDefaultFeaturesNoArbitraryPrecision(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	dir := filepath.Join("..", "..", "sdk", "rust")
	cmd := exec.CommandContext(ctx, "cargo", "tree", "-e", "features") // #nosec G204 -- fixed tool and arguments.
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("cargo tree -e features: %v\n%s", err, out)
	}
	tree := string(out)
	if !strings.Contains(tree, "serde_json feature \"") {
		t.Fatalf("cargo tree output has no serde_json features:\n%s", tree)
	}
	if strings.Contains(tree, "serde_json feature \"arbitrary_precision\"") {
		t.Fatalf("default features enable serde_json arbitrary_precision:\n%s", tree)
	}
}

// TestGoCallTokenVerifiesInRust proves a runtime-call+jwt minted by the Go
// runtime's appauth.MintCall verifies in the Rust SDK with the issuer's ap_ key,
// and that the pre-A-1 iss-URL form is refused by the Rust verifier.
func TestGoCallTokenVerifiesInRust(t *testing.T) {
	t.Parallel()

	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	signer := toolauth.NewSigner(ed25519.NewKeyFromSeed(seed), "go-runtime-kid")
	now := time.Unix(1_700_000_000, 0).UTC()
	const (
		issuerID     = "https://app.example"
		deploymentID = "agent-runtime:test"
	)
	binding := appauth.RunBinding{
		App:    tenancy.IssuerKeyFor(issuerID).String(),
		Sub:    "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		Tenant: "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		Thread: "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		Space:  "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		MJTI:   "jti_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
	}
	token, err := appauth.MintCall(
		signer,
		deploymentID,
		binding,
		"kin-skills",
		"threads.settings",
		appauth.Act{Kind: "runtime", Name: "agent-runtime"},
		now,
	)
	if err != nil {
		t.Fatalf("MintCall: %v", err)
	}

	// The same claims with app set to the issuer URL (the pre-A-1 form), signed
	// with the same runtime key.
	issURLClaims, err := json.Marshal(map[string]any{
		"iss":    deploymentID,
		"app":    issuerID,
		"aud":    "kin-skills",
		"sub":    binding.Sub,
		"tenant": binding.Tenant,
		"space":  binding.Space,
		"thread": binding.Thread,
		"mjti":   binding.MJTI,
		"act":    map[string]any{"kind": "runtime", "name": "agent-runtime", "hash": ""},
		"scope":  "threads.settings",
		"jti":    "iss_url_jti",
		"iat":    now.Unix(),
		"exp":    now.Unix() + 60,
	})
	if err != nil {
		t.Fatalf("marshal iss-URL claims: %v", err)
	}
	issURLToken, err := signer.SignCompact("runtime-call+jwt", issURLClaims)
	if err != nil {
		t.Fatalf("sign iss-URL call token: %v", err)
	}

	fixture, err := json.Marshal(struct {
		DeploymentID string          `json:"deployment_id"`
		Issuer       string          `json:"issuer"`
		Aud          string          `json:"aud"`
		Scope        string          `json:"scope"`
		Now          int64           `json:"now"`
		JWKS         json.RawMessage `json:"jwks"`
		Token        string          `json:"token"`
		IssURLToken  string          `json:"iss_url_token"`
	}{
		DeploymentID: deploymentID,
		Issuer:       issuerID,
		Aud:          "kin-skills",
		Scope:        "threads.settings",
		Now:          now.Unix(),
		JWKS:         signer.JWKS(),
		Token:        token,
		IssURLToken:  issURLToken,
	})
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	path := filepath.Join(t.TempDir(), "go-call-token.json")
	if err := os.WriteFile(path, fixture, 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	rustDir := filepath.Join("..", "..", "sdk", "rust")
	cmd := exec.CommandContext(ctx, "cargo", "test", "--test", "vectors", "go_minted_call_token") // #nosec G204 -- fixed tool and arguments.
	cmd.Dir = rustDir
	cmd.Env = append(os.Environ(), "AR_GO_CALL_TOKEN_FIXTURE="+path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Rust SDK go_minted_call_token_verifies: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "go_minted_call_token_verifies") {
		t.Fatalf("Rust test filter did not run:\n%s", out)
	}
}

// TestRustSignedObjectsVerify proves the objects the Rust core signed are
// accepted by the runtime's real verifiers.
func TestRustSignedObjectsVerify(t *testing.T) {
	t.Parallel()

	path := filepath.Join("..", "..", "sdk", "rust", "tests", "fixtures", "rust-signed-objects.json")
	data, err := os.ReadFile(path) // #nosec G304 -- fixed SDK fixture path.
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var fixture struct {
		Issuer       string            `json:"issuer"`
		DeploymentID string            `json:"deployment_id"`
		Kid          string            `json:"kid"`
		Now          int64             `json:"now"`
		JWKS         json.RawMessage   `json:"jwks"`
		Objects      map[string]string `json:"objects"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(fixture.JWKS)
	}))
	t.Cleanup(srv.Close)

	cfgPath := filepath.Join(t.TempDir(), "issuers.yaml")
	cfg := "deployment_id: " + fixture.DeploymentID + "\n" +
		"issuers:\n" +
		"  - iss: " + fixture.Issuer + "\n" +
		"    name: example-app\n" +
		"    jwks_url: " + srv.URL + "\n" +
		"    dev: true\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	reg, err := appauth.LoadIssuers(cfgPath, false)
	if err != nil {
		t.Fatalf("LoadIssuers: %v", err)
	}
	ctx := context.Background()
	now := time.Unix(fixture.Now, 0).UTC()
	const (
		tenant = "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
		owner  = "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
		space  = "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
		thread = "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
		run    = "run_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
		agent  = "agt_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
		grant  = "grn_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
		prj    = "prj_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	)
	for _, name := range []string{"settings", "message", "approval", "control", "watch"} {
		if fixture.Objects[name] == "" {
			t.Fatalf("fixture has no %s token", name)
		}
	}

	t.Run("settings", func(t *testing.T) {
		got, err := reg.VerifySettings(ctx, fixture.Objects["settings"], now)
		if err != nil {
			t.Fatalf("VerifySettings: %v", err)
		}
		if got.Iss != fixture.Issuer || got.Aud != fixture.DeploymentID ||
			got.Thread != thread || got.Tenant != tenant || got.Space != space ||
			got.Owner != owner || got.IAT != fixture.Now || got.Version != 2 {
			t.Fatalf("settings = %+v", got)
		}
		if got.Ceiling.Level != "confidential" || len(got.Ceiling.Compartments) != 1 ||
			got.Ceiling.Compartments[0] != "hr" {
			t.Fatalf("ceiling = %+v", got.Ceiling)
		}
		if got.Limits != (appauth.Limits{ModelCalls: 20, Seconds: 600, MaxApprovalsPerRun: 5, MaxRunSeconds: 3600}) {
			t.Fatalf("limits = %+v", got.Limits)
		}
		if got.ApprovalWaitSeconds != 300 || got.ApprovalHoldSeconds != 86400 ||
			got.Ctx["project"] != prj ||
			len(got.ModelPolicy.AllowedClasses) != 2 ||
			got.ModelPolicy.AllowedClasses[0] != "MODEL_CLASS_LOCAL" ||
			got.ModelPolicy.AllowedClasses[1] != "MODEL_CLASS_PUBLIC" ||
			len(got.ModelPolicy.AllowedModels) != 1 ||
			got.ModelPolicy.AllowedModels[0] != "local/llama" {
			t.Fatalf("settings extras = %+v", got)
		}
	})

	t.Run("message", func(t *testing.T) {
		got, err := reg.VerifyMessage(ctx, fixture.Objects["message"], now, authn.NewMemoryReplayCache())
		if err != nil {
			t.Fatalf("VerifyMessage: %v", err)
		}
		if got.Iss != fixture.Issuer || got.Sub != owner || got.Tenant != tenant ||
			got.Thread != thread || got.JTI != "msg_1" || got.SettingsVersion != 2 ||
			got.IAT != fixture.Now || got.EXP != fixture.Now+900 {
			t.Fatalf("message = %+v", got)
		}
		for _, digest := range []string{got.Messages, got.Inputs, got.Outputs} {
			if len(digest) != 71 || digest[:7] != "sha256:" {
				t.Fatalf("digest = %q", digest)
			}
		}
		if got.Agent != agent || got.Grant != grant || got.Ctx["project"] != prj {
			t.Fatalf("message extras = %+v", got)
		}
	})

	t.Run("approval", func(t *testing.T) {
		got, err := reg.VerifyApproval(ctx, fixture.Objects["approval"], now, authn.NewMemoryReplayCache())
		if err != nil {
			t.Fatalf("VerifyApproval: %v", err)
		}
		if got.Iss != fixture.Issuer || got.Tenant != tenant || got.Thread != thread ||
			got.MJTI != "msg_1" || got.Run != run || got.Approval != "apv_1" ||
			got.ActionHash != "sha256:101089334341e13f0be543f69d8de49edfd5f0c3ce4bd1e6473529e8ff1c8843" ||
			got.Approver != owner || got.Decision != "approve" ||
			got.Confirmation != "delete report.md" || got.JTI != "apv_jti_1" ||
			got.IAT != fixture.Now || got.EXP != fixture.Now+300 {
			t.Fatalf("approval = %+v", got)
		}
	})

	t.Run("control", func(t *testing.T) {
		got, err := reg.VerifyControl(ctx, fixture.Objects["control"], now, authn.NewMemoryReplayCache())
		if err != nil {
			t.Fatalf("VerifyControl: %v", err)
		}
		if got.Iss != fixture.Issuer || got.Tenant != tenant || got.Action != "stop" ||
			got.Target.Kind != "thread" || got.Target.ID != thread ||
			got.Reason != "maintenance" || got.Seq != 1 || got.Decided != fixture.Now ||
			got.DurationSeconds != 0 || got.JTI != "ctl_jti_1" ||
			got.IAT != fixture.Now || got.EXP != fixture.Now+300 {
			t.Fatalf("control = %+v", got)
		}
	})

	t.Run("watch", func(t *testing.T) {
		payload, _, err := reg.Verify(ctx, fixture.Objects["watch"], "app-watch+jwt", 60*time.Second, now)
		if err != nil {
			t.Fatalf("Verify watch: %v", err)
		}
		var got struct {
			Iss    string `json:"iss"`
			Aud    string `json:"aud"`
			Tenant string `json:"tenant"`
			Run    string `json:"run"`
			JTI    string `json:"jti"`
			IAT    int64  `json:"iat"`
			EXP    int64  `json:"exp"`
		}
		if err := json.Unmarshal(payload, &got); err != nil {
			t.Fatalf("decode watch payload: %v", err)
		}
		if got.Iss != fixture.Issuer || got.Aud != fixture.DeploymentID || got.Tenant != tenant ||
			got.Run != run || got.JTI != "watch_jti_1" ||
			got.IAT != fixture.Now || got.EXP != fixture.Now+60 {
			t.Fatalf("watch claims = %+v", got)
		}
	})
}
