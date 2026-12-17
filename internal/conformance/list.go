// Package conformance reads the language-neutral conformance list for
// app-runtime-v1 §14 and maps its entries onto the runtime's Go tests.
//
// The list lives once, in the contract, so App and the runtime assert the
// same behaviour under the same IDs. Load decodes it strictly: a misspelt
// field is an error rather than silently empty, because a list that quietly
// loses an assertion is worse than one that fails to parse.
package conformance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// Test is one assertion from the conformance list. The JSON tags fix the key
// order of tests.json: id, section, side, phase, status, given, when, then,
// refs; an empty field is omitted.
type Test struct {
	ID      string   `yaml:"id" json:"id"`
	Section string   `yaml:"section" json:"section,omitempty"`
	Side    string   `yaml:"side" json:"side,omitempty"`
	Phase   string   `yaml:"phase" json:"phase,omitempty"`
	Status  string   `yaml:"status" json:"status,omitempty"`
	Given   string   `yaml:"given" json:"given,omitempty"`
	When    string   `yaml:"when" json:"when,omitempty"`
	Then    string   `yaml:"then" json:"then,omitempty"`
	Refs    []string `yaml:"refs" json:"refs,omitempty"`
}

// document is the YAML file's top level.
type document struct {
	Tests []Test `yaml:"tests"`
}

// jsonDocument is the JSON file's top level.
type jsonDocument struct {
	Tests []Test `json:"tests"`
}

// Encode renders the list as tests.json: the same content in the fixed key
// order, 2-space indented, with a trailing newline.
func Encode(tests []Test) ([]byte, error) {
	if tests == nil {
		tests = []Test{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(jsonDocument{Tests: tests}); err != nil {
		return nil, fmt.Errorf("encode conformance list: %w", err)
	}
	return buf.Bytes(), nil
}

// defaultPath is the list relative to a package under internal/ or cmd/, both
// of which are two directories below the repository root. It is where
// RuntimeTests reads from.
var defaultPath = filepath.Join("..", "..", "docs", "contracts", "app-runtime-v1", "conformance", "tests.yaml")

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
