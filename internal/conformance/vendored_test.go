package conformance_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// TestRuntimeProtoVendored proves the contract's copy of runtime.proto is
// byte-identical to the runtime's master. App generates its client from the
// contract copy, so a drift is a client/server disagreement.
func TestRuntimeProtoVendored(t *testing.T) {
	t.Parallel()

	master := filepath.Join("..", "..", "proto", "laenenai", "agentruntime", "v1", "runtime.proto")
	vendored := filepath.Join("..", "..", "docs", "contracts", "app-runtime-v1",
		"laenenai", "agentruntime", "v1", "runtime.proto")

	want, err := os.ReadFile(master) // #nosec G304 -- a fixed repository path, not request input.
	if err != nil {
		t.Fatalf("read master proto: %v", err)
	}
	got, err := os.ReadFile(vendored) // #nosec G304 -- a fixed contract path, not request input.
	if err != nil {
		t.Fatalf("read vendored proto: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from %s; copy the master byte for byte", vendored, master)
	}
}
