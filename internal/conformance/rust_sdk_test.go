package conformance_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/authn"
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

	settings, err := reg.VerifySettings(ctx, fixture.Objects["settings"], now)
	if err != nil {
		t.Fatalf("VerifySettings: %v", err)
	}
	if settings.Iss != fixture.Issuer || settings.Aud != fixture.DeploymentID || settings.Version != 2 {
		t.Fatalf("settings = %+v", settings)
	}

	message, err := reg.VerifyMessage(ctx, fixture.Objects["message"], now, authn.NewMemoryReplayCache())
	if err != nil {
		t.Fatalf("VerifyMessage: %v", err)
	}
	if message.Thread == "" || message.Messages == "" || message.Inputs == "" || message.Outputs == "" {
		t.Fatalf("message claims incomplete: %+v", message)
	}

	approval, err := reg.VerifyApproval(ctx, fixture.Objects["approval"], now, authn.NewMemoryReplayCache())
	if err != nil {
		t.Fatalf("VerifyApproval: %v", err)
	}
	if approval.Approval != "apv_1" || approval.Decision != "approve" ||
		approval.Confirmation != "delete report.md" {
		t.Fatalf("approval = %+v", approval)
	}

	control, err := reg.VerifyControl(ctx, fixture.Objects["control"], now, authn.NewMemoryReplayCache())
	if err != nil {
		t.Fatalf("VerifyControl: %v", err)
	}
	if control.Action != "stop" || control.Target.Kind != "thread" || control.Target.ID == "" ||
		control.Reason != "maintenance" || control.Seq != 1 {
		t.Fatalf("control = %+v", control)
	}

	payload, _, err := reg.Verify(ctx, fixture.Objects["watch"], "app-watch+jwt", 60*time.Second, now)
	if err != nil {
		t.Fatalf("Verify watch: %v", err)
	}
	var watch map[string]any
	if err := json.Unmarshal(payload, &watch); err != nil {
		t.Fatalf("decode watch payload: %v", err)
	}
	if watch["iss"] != fixture.Issuer || watch["aud"] != fixture.DeploymentID {
		t.Fatalf("watch claims = %v", watch)
	}
}
