package session

import (
	"testing"

	"github.com/laenenai/agent-runtime/internal/natsx"
)

// TestSandboxIDStableAndTenantScoped pins the sandbox identity: the same
// tenant and thread always name the same sandbox, a different tenant names a
// different one, and every result is safe to use as a NATS subject key, an
// object-store bucket key and a VM directory.
func TestSandboxIDStableAndTenantScoped(t *testing.T) {
	t.Parallel()

	first := SandboxID("t1", "thread-1")
	if again := SandboxID("t1", "thread-1"); again != first {
		t.Fatalf("SandboxID is not stable: %q then %q", first, again)
	}
	if other := SandboxID("t2", "thread-1"); other == first {
		t.Errorf("SandboxID(%q) = %q, want a different ID for another tenant", "t2", other)
	}
	if other := SandboxID("t1", "thread-2"); other == first {
		t.Errorf("SandboxID(%q) = %q, want a different ID for another thread", "thread-2", other)
	}
	if !natsx.ValidID(first) {
		t.Errorf("SandboxID = %q, want a natsx.ValidID", first)
	}
	if len(first) != 32 {
		t.Errorf("len(SandboxID) = %d, want 32", len(first))
	}
	if got := SandboxID("bad/tenant", "thread-1"); got != "" {
		t.Errorf("SandboxID with an invalid tenant = %q, want empty", got)
	}
}
