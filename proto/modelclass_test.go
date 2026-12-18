package proto_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
)

var modelClassEnumBlock = regexp.MustCompile(`(?s)enum ModelClass \{(.*?)\}`)

var modelClassEnumValue = regexp.MustCompile(`(MODEL_CLASS_[A-Z_]+)\s*=\s*(\d+)\s*;`)

// modelClassEnumValues parses enum ModelClass from a proto file as
// name -> number, so two declarations can be compared without generating Go
// code for the contract's app protos.
func modelClassEnumValues(t *testing.T, path string) map[string]int {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- a fixed repository path, not request input.
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	block := modelClassEnumBlock.FindSubmatch(data)
	if block == nil {
		t.Fatalf("%s has no enum ModelClass", path)
	}
	out := make(map[string]int)
	for _, m := range modelClassEnumValue.FindAllSubmatch(block[1], -1) {
		n, err := strconv.Atoi(string(m[2]))
		if err != nil {
			t.Fatalf("%s: %s: %v", path, m[1], err)
		}
		out[string(m[1])] = n
	}
	if len(out) == 0 {
		t.Fatalf("%s: enum ModelClass has no values", path)
	}
	return out
}

// TestModelClassEnumsMatchContract proves the runtime's duplicate ModelClass enum
// has exactly the contract app enum's names and numbers, so the two cannot drift.
func TestModelClassEnumsMatchContract(t *testing.T) {
	t.Parallel()
	contract := modelClassEnumValues(t,
		filepath.Join("..", "docs", "contracts", "app-runtime-v1", "app", "threads", "v1", "thread_settings.proto"))
	runtime := modelClassEnumValues(t,
		filepath.Join("laenenai", "agentruntime", "threads", "v1", "threads.proto"))
	if len(contract) != len(runtime) {
		t.Fatalf("contract ModelClass = %v, runtime ModelClass = %v", contract, runtime)
	}
	for name, number := range contract {
		got, ok := runtime[name]
		if !ok {
			t.Errorf("runtime ModelClass lacks %s", name)
			continue
		}
		if got != number {
			t.Errorf("runtime %s = %d, contract = %d", name, got, number)
		}
	}
}
