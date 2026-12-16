// Package conformance reads the language-neutral conformance list for
// kin-skills-v1 §14 and maps its entries onto the runtime's Go tests.
//
// The list lives once, in the contract, so Kin and the runtime assert the
// same behaviour under the same IDs. Load decodes it strictly: a misspelt
// field is an error rather than silently empty, because a list that quietly
// loses an assertion is worse than one that fails to parse.
package conformance

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// Test is one assertion from the conformance list.
type Test struct {
	ID      string   `yaml:"id"`
	Section string   `yaml:"section"`
	Side    string   `yaml:"side"`
	Phase   string   `yaml:"phase"`
	Given   string   `yaml:"given"`
	When    string   `yaml:"when"`
	Then    string   `yaml:"then"`
	Status  string   `yaml:"status"`
	Refs    []string `yaml:"refs"`
}

// document is the YAML file's top level.
type document struct {
	Tests []Test `yaml:"tests"`
}

// defaultPath is the list relative to a package under internal/ or cmd/, both
// of which are two directories below the repository root. It is where
// RuntimeTests reads from.
var defaultPath = filepath.Join("..", "..", "docs", "contracts", "kin-skills-v1", "conformance", "tests.yaml")

// Load reads and strictly decodes the conformance list at path.
func Load(path string) ([]Test, error) {
	f, err := os.Open(path) // #nosec G304 -- the runtime chooses the list path; it is not request input.
	if err != nil {
		return nil, fmt.Errorf("open conformance list: %w", err)
	}
	defer func() { _ = f.Close() }()

	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)

	var doc document
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode conformance list %s: %w", filepath.Base(path), err)
	}
	return doc.Tests, nil
}

// RuntimeTests returns the specified and stub entries of phase that the
// runtime runs (side runtime or both). It returns nil when the list cannot be
// read; callers that must not confuse that with an empty phase call Load.
func RuntimeTests(phase string) []Test {
	tests, err := Load(defaultPath)
	if err != nil {
		return nil
	}
	out := make([]Test, 0, len(tests))
	for _, tc := range tests {
		if tc.Phase != phase {
			continue
		}
		if tc.Side != "runtime" && tc.Side != "both" {
			continue
		}
		out = append(out, tc)
	}
	return out
}
