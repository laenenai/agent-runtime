package restatex_test

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/restatex"
)

// TestInvocationIDAtDebugRedactsText (R3 Task 16h review): the Restate
// endpoint's filter also redacts an invocation id in a line's text above
// DEBUG, where the SDK's wasm core puts its span fields.
func TestInvocationIDAtDebugRedactsText(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	log := slog.New(restatex.InvocationIDAtDebug(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	log.Warn("vm{restate.invocation.id=inv_1SECRETcore}: Errored")
	if strings.Contains(buf.String(), "SECRET") || !strings.Contains(buf.String(), "Errored") {
		t.Fatalf("WARN line = %s", buf.String())
	}
	buf.Reset()
	log.Debug("vm{restate.invocation.id=inv_1SECRETcore}")
	if !strings.Contains(buf.String(), "inv_1SECRETcore") {
		t.Fatalf("DEBUG line lost the id: %s", buf.String())
	}
}
