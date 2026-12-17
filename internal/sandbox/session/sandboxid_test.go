package session

import (
	"testing"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// TestSandboxIDStableAndTenantScoped pins the sandbox identity: the same
// tenant key and thread always name the same sandbox, a different tenant or
// issuer names a different one, and every result is safe to use as a NATS
// subject key, an object-store bucket key and a VM directory.
func TestSandboxIDStableAndTenantScoped(t *testing.T) {
	t.Parallel()

	tenantA := tenancy.KeyFor("https://a", "t1")
	tenantB := tenancy.KeyFor("https://b", "t1")
	tenantOther := tenancy.KeyFor("https://a", "t2")
	first := SandboxID(tenantA, "thread-1")
	if again := SandboxID(tenantA, "thread-1"); again != first {
		t.Fatalf("SandboxID is not stable: %q then %q", first, again)
	}
	if other := SandboxID(tenantB, "thread-1"); other == first {
		t.Errorf("SandboxID for another issuer = %q, want a different ID", other)
	}
	if other := SandboxID(tenantOther, "thread-1"); other == first {
		t.Errorf("SandboxID for another tenant = %q, want a different ID", other)
	}
	if other := SandboxID(tenantA, "thread-2"); other == first {
		t.Errorf("SandboxID for another thread = %q, want a different ID", other)
	}
	if !natsx.ValidID(first) {
		t.Errorf("SandboxID = %q, want a natsx.ValidID", first)
	}
	if len(first) != 32 {
		t.Errorf("len(SandboxID) = %d, want 32", len(first))
	}
	var zero tenancy.Key
	if got := SandboxID(zero, "thread-1"); got != "" {
		t.Errorf("SandboxID with a zero tenant key = %q, want empty", got)
	}
	if got := SandboxID(tenantA, "bad/thread"); got != "" {
		t.Errorf("SandboxID with an invalid thread = %q, want empty", got)
	}
}
