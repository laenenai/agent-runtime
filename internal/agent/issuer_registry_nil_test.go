package agent

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/appauth"
)

// TestNilRegistryStopsWithAReason proves a nil *appauth.Registry that reached
// the workflow inside the IssuerRegistry interface (so the interface is not
// nil) stops an app run with policy and logs one fixed error line that says
// why, instead of stopping it silently as "issuer removed".
func TestNilRegistryStopsWithAReason(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	var registry *appauth.Registry
	d := &durableRun{w: &RunWorkflow{Issuers: registry}, appThread: true}
	reason, err := d.checkIssuerRegistry()
	if err != nil {
		t.Fatalf("checkIssuerRegistry: %v", err)
	}
	if reason != stopRegistryPolicy {
		t.Fatalf("reason = %q, want %q", reason, stopRegistryPolicy)
	}
	if !strings.Contains(logs.String(), `"level":"ERROR"`) || !strings.Contains(logs.String(), noIssuerRegistryMsg) {
		t.Fatalf("log = %q, want one error line %q", logs.String(), noIssuerRegistryMsg)
	}
}
