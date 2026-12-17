// Command genjson writes tests.json, the JSON twin of the app-runtime-v1
// conformance list, from tests.yaml. Run it from the repository root:
//
//	go run ./internal/conformance/cmd/genjson
package main

import (
	"fmt"
	"os"

	"github.com/laenenai/agent-runtime/internal/conformance"
)

const (
	defaultIn  = "docs/contracts/app-runtime-v1/conformance/tests.yaml"
	defaultOut = "docs/contracts/app-runtime-v1/conformance/tests.json"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "conformance-json:", err)
		os.Exit(1)
	}
}

func run() error {
	tests, err := conformance.Load(defaultIn)
	if err != nil {
		return err
	}
	data, err := conformance.Encode(tests)
	if err != nil {
		return err
	}
	if err := os.WriteFile(defaultOut, data, 0o644); err != nil { // #nosec G306 -- tests.json is public contract data and is committed.
		return fmt.Errorf("write %s: %w", defaultOut, err)
	}
	return nil
}
