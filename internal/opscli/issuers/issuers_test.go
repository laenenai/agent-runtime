package issuers_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/opscli/issuers"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

const testIssuersFile = `deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    name: app-example
    jwks_url: https://app.example/jwks.json
    dev: true
    capabilities:
      context:
        endpoint: https://app.example/svc
        audience: app-context
  - iss: https://second.example
    name: second-example
    jwks_url: https://second.example/jwks.json
    dev: true
`

func writeIssuersFile(t *testing.T, doc string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuers file: %v", err)
	}
	return path
}

// TestApplyNeedsConfirmForRemoval proves artctl issuers apply prints the diff,
// refuses a capability or entry removal without --confirm and writes nothing, and
// applies the removal with --confirm.
func TestApplyNeedsConfirmForRemoval(t *testing.T) {
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	initial := writeIssuersFile(t, testIssuersFile)
	var out bytes.Buffer
	if err := issuers.ApplyFile(ctx, js, initial, false, false, &out); err != nil {
		t.Fatalf("initial apply: %v", err)
	}
	if diff := out.String(); !strings.Contains(diff, "+ entry https://app.example") {
		t.Fatalf("diff = %q, want the added entry", diff)
	}
	if diff := out.String(); !strings.Contains(diff, "+ capability https://app.example/context endpoint=https://app.example/svc audience=app-context") {
		t.Fatalf("diff = %q, want the added capability", diff)
	}

	// A capability removal without --confirm prints the diff and writes nothing.
	withoutCapability := strings.Replace(testIssuersFile,
		"    capabilities:\n      context:\n        endpoint: https://app.example/svc\n        audience: app-context\n", "", 1)
	path := writeIssuersFile(t, withoutCapability)
	out.Reset()
	err := issuers.ApplyFile(ctx, js, path, false, false, &out)
	if err == nil || !strings.Contains(err.Error(), "--confirm") {
		t.Fatalf("capability removal without --confirm = %v, want an error naming --confirm", err)
	}
	if diff := out.String(); !strings.Contains(diff, "- capability https://app.example/context") {
		t.Fatalf("diff = %q, want the capability removal printed", diff)
	}
	node, err := appauth.LoadIssuersFromKV(ctx, js, false)
	if err != nil {
		t.Fatalf("LoadIssuersFromKV after refused capability removal: %v", err)
	}
	iss, ok := node.Lookup("https://app.example")
	if !ok || !iss.Has(appauth.CapContext) {
		t.Fatal("the refused apply wrote the capability removal")
	}

	// The same capability removal with --confirm is applied.
	out.Reset()
	if err := issuers.ApplyFile(ctx, js, path, false, true, &out); err != nil {
		t.Fatalf("capability removal with --confirm: %v", err)
	}
	if diff := out.String(); !strings.Contains(diff, "- capability https://app.example/context") {
		t.Fatalf("diff = %q, want the capability removal", diff)
	}
	node, err = appauth.LoadIssuersFromKV(ctx, js, false)
	if err != nil {
		t.Fatalf("LoadIssuersFromKV after capability removal: %v", err)
	}
	iss, ok = node.Lookup("https://app.example")
	if !ok || iss.Has(appauth.CapContext) {
		t.Fatal("the capability is still enabled after the confirmed removal")
	}

	// An entry removal without --confirm is refused and writes nothing.
	issuerRemoval := `deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    name: app-example
    jwks_url: https://app.example/jwks.json
    dev: true
`
	path = writeIssuersFile(t, issuerRemoval)
	out.Reset()
	err = issuers.ApplyFile(ctx, js, path, false, false, &out)
	if err == nil || !strings.Contains(err.Error(), "--confirm") {
		t.Fatalf("entry removal without --confirm = %v, want an error naming --confirm", err)
	}
	if diff := out.String(); !strings.Contains(diff, "- entry https://second.example") {
		t.Fatalf("diff = %q, want the entry removal printed", diff)
	}
	node, err = appauth.LoadIssuersFromKV(ctx, js, false)
	if err != nil {
		t.Fatalf("LoadIssuersFromKV after refused entry removal: %v", err)
	}
	if _, ok := node.Lookup("https://second.example"); !ok {
		t.Fatal("the refused apply removed the entry")
	}

	// The entry removal with --confirm is applied.
	out.Reset()
	if err := issuers.ApplyFile(ctx, js, path, false, true, &out); err != nil {
		t.Fatalf("entry removal with --confirm: %v", err)
	}
	node, err = appauth.LoadIssuersFromKV(ctx, js, false)
	if err != nil {
		t.Fatalf("LoadIssuersFromKV after entry removal: %v", err)
	}
	if _, ok := node.Lookup("https://second.example"); ok {
		t.Fatal("the entry is still present after the confirmed removal")
	}
}
