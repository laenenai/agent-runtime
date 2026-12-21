package main

import (
	"log/slog"
	"strings"
	"testing"
)

// TestRunRequiresIssuerRegistry proves the runtime refuses to start without
// ISSUERS_FILE, in development and in production: without an issuer registry
// no app issuer can be checked, and every app run would stop at its first
// step.
func TestRunRequiresIssuerRegistry(t *testing.T) {
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	for _, env := range []string{"development", "production"} {
		t.Run(env, func(t *testing.T) {
			t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
			t.Setenv("RUNTIME_ENV", env)
			t.Setenv("MODELS", "m")
			t.Setenv("MODEL", "m")
			t.Setenv("MODEL_CLASSES", "m=local")
			t.Setenv("LITELLM_URL", "")
			t.Setenv("ISSUERS_FILE", "")
			err := run()
			if err == nil || !strings.Contains(err.Error(), "ISSUERS_FILE is required") {
				t.Fatalf("run() error = %v, want ISSUERS_FILE is required", err)
			}
		})
	}
}
