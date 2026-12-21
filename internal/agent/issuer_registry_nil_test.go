package agent

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/appauth"
)

// TestNilRegistryStopsWithAReason proves an app run with no issuer registry
// fails closed in every form: a nil *appauth.Registry inside the interface
// (which is not == nil) and a nil interface both stop it with policy and log
// one fixed error line saying why, on the step check and the hold-timeout
// check alike. A legacy run is not checked.
func TestNilRegistryStopsWithAReason(t *testing.T) {
	var typedNil *appauth.Registry
	for _, tc := range []struct {
		name     string
		registry IssuerRegistry
	}{
		{"nil *appauth.Registry in the interface", typedNil},
		{"no registry at all", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })

			d := &durableRun{w: &RunWorkflow{Issuers: tc.registry}, appThread: true}
			reason, err := d.checkIssuerRegistry()
			if err != nil {
				t.Fatalf("checkIssuerRegistry: %v", err)
			}
			if reason != stopRegistryPolicy {
				t.Fatalf("reason = %q, want %q", reason, stopRegistryPolicy)
			}
			if strings.Count(logs.String(), noIssuerRegistryMsg) != 1 || !strings.Contains(logs.String(), `"level":"ERROR"`) {
				t.Fatalf("log = %q, want one error line %q", logs.String(), noIssuerRegistryMsg)
			}
			// The hold-timeout path stops the same way.
			if _, err := d.timeoutHoldSeconds(); err == nil {
				t.Fatal("timeoutHoldSeconds without a registry did not stop the run")
			} else {
				var stop *appStop
				if !errors.As(err, &stop) || stop.reason != stopRegistryPolicy {
					t.Fatalf("timeoutHoldSeconds = %v, want the registry stop", err)
				}
			}
		})
	}
	// A legacy run has no issuer to check.
	d := &durableRun{w: &RunWorkflow{}}
	if reason, err := d.checkIssuerRegistry(); err != nil || reason != "" {
		t.Fatalf("legacy run: %q, %v; want no stop", reason, err)
	}
}
