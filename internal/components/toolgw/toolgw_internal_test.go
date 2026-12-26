package toolgw

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/baoauth"
)

// TestComponentProductionAloneWarnsS14 (review: the component's Production
// flag alone must trigger the S-14 warning): a production toolgw component
// configured with static-token OpenBao auth is flagged even when RUNTIME_ENV
// does not say production, so the component's own flag cannot silence a
// security finding. The static token itself never reaches the log.
func TestComponentProductionAloneWarnsS14(t *testing.T) {
	t.Setenv("RUNTIME_ENV", "")
	t.Setenv("OPENBAO_AUTH", "")
	t.Setenv("OPENBAO_TOKEN", "")
	cfg := baoAuthConfig(Config{Production: true, OpenBaoToken: "COMPONENT-STATIC-CANARY"})
	if !cfg.Production {
		t.Fatal("the component's Production flag must mark the OpenBao configuration production")
	}
	var logs bytes.Buffer
	cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	if _, err := baoauth.NewTokenSource(cfg); err != nil {
		t.Fatalf("NewTokenSource: %v", err)
	}
	if got := strings.Count(logs.String(), "S-14"); got != 1 {
		t.Fatalf("S-14 warnings = %d, want 1; logs %q", got, logs.String())
	}
	if strings.Contains(logs.String(), "COMPONENT-STATIC-CANARY") {
		t.Fatal("the static token appeared in logs")
	}
}
