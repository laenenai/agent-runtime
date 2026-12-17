package proto_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// TestContractProtoCopy proves the runtime's threads.proto is byte-identical to
// the contract's copy, which App generates its client from. The two files are
// the same contract; a drift is a client/server disagreement.
func TestContractProtoCopy(t *testing.T) {
	t.Parallel()

	master := filepath.Join("..", "docs", "contracts", "app-runtime-v1",
		"laenenai", "agentruntime", "threads", "v1", "threads.proto")
	copied := filepath.Join("laenenai", "agentruntime", "threads", "v1", "threads.proto")

	want, err := os.ReadFile(master) // #nosec G304 -- a fixed repository path, not request input.
	if err != nil {
		t.Fatalf("read contract proto: %v", err)
	}
	got, err := os.ReadFile(copied) // #nosec G304 -- a fixed repository path, not request input.
	if err != nil {
		t.Fatalf("read runtime proto: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from %s; copy the contract file byte for byte", copied, master)
	}
}
