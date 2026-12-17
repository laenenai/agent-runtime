// Command keys prints the shared telemetry presence and absence lists as JSON so
// scripts/observe-verify.sh reads exactly the lists the Go tests use.
package main

import (
	"encoding/json"
	"os"

	"github.com/laenenai/agent-runtime/internal/telemetry"
)

func main() {
	out := struct {
		MustAppear      []string `json:"must_appear"`
		MustNeverAppear []string `json:"must_never_appear"`
	}{
		MustAppear:      telemetry.MustAppear,
		MustNeverAppear: telemetry.MustNeverAppear,
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		os.Exit(1)
	}
}
