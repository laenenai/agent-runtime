package conformance_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/laenenai/agent-runtime/internal/conformance"
)

// TestJSONTwinMatches proves tests.json is the checked-in twin of tests.yaml.
// Kin has no YAML parser, so the JSON must be regenerated whenever the list
// changes: go run ./internal/conformance/cmd/genjson.
func TestJSONTwinMatches(t *testing.T) {
	t.Parallel()

	tests, err := conformance.Load(testsPath)
	if err != nil {
		t.Fatalf("Load(%q): %v", testsPath, err)
	}
	got, err := conformance.Encode(tests)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	jsonPath := filepath.Join(filepath.Dir(testsPath), "tests.json")
	want, err := os.ReadFile(jsonPath) // #nosec G304 -- a fixed contract path, not request input.
	if err != nil {
		t.Fatalf("read %s: %v", jsonPath, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s is stale; run go run ./internal/conformance/cmd/genjson", jsonPath)
	}
}
