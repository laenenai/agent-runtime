package conformance_test

import (
	"path/filepath"
	"regexp"
	"testing"

	"github.com/laenenai/agent-runtime/internal/conformance"
)

// testsPath is relative to internal/conformance, which is the working
// directory of this package's tests.
var testsPath = filepath.Join("..", "..", "docs", "contracts", "kin-skills-v1", "conformance", "tests.yaml")

var idPattern = regexp.MustCompile(`^[A-Z]{2,5}-[0-9]+$`)

func TestListParses(t *testing.T) {
	t.Parallel()

	tests, err := conformance.Load(testsPath)
	if err != nil {
		t.Fatalf("Load(%q): %v", testsPath, err)
	}
	if len(tests) == 0 {
		t.Fatal("the conformance list is empty")
	}

	seen := make(map[string]bool, len(tests))
	for _, tc := range tests {
		if !idPattern.MatchString(tc.ID) {
			t.Errorf("id %q does not match %s", tc.ID, idPattern)
		}
		if seen[tc.ID] {
			t.Errorf("id %q is not unique", tc.ID)
		}
		seen[tc.ID] = true

		switch tc.Side {
		case "runtime", "kin", "both":
		default:
			t.Errorf("%s: side %q is not runtime, kin or both", tc.ID, tc.Side)
		}
		if !phasePattern.MatchString(tc.Phase) {
			t.Errorf("%s: phase %q is not R1..R8", tc.ID, tc.Phase)
		}
		switch tc.Status {
		case "specified", "stub":
		default:
			t.Errorf("%s: status %q is not specified or stub", tc.ID, tc.Status)
		}
		if tc.Section == "" {
			t.Errorf("%s: section is empty", tc.ID)
		}
		if tc.Then == "" {
			t.Errorf("%s: then is empty", tc.ID)
		}
	}
}

var phasePattern = regexp.MustCompile(`^R[1-8]$`)

func TestRuntimeTestsFilters(t *testing.T) {
	t.Parallel()

	tests := conformance.RuntimeTests("R1")
	if len(tests) == 0 {
		t.Fatal(`RuntimeTests("R1") returned nothing`)
	}
	for _, tc := range tests {
		if tc.Phase != "R1" {
			t.Errorf("%s: phase %q is not R1", tc.ID, tc.Phase)
		}
		if tc.Side != "runtime" && tc.Side != "both" {
			t.Errorf("%s: side %q is not run by the runtime", tc.ID, tc.Side)
		}
	}
}

// covered maps a specified runtime or both R1 test ID to the Go test that
// runs it. Tasks 2-13 add entries as their runners land; Task 13 removes the
// skip below once every R1 ID is covered.
var covered = map[string]string{}

func TestR1RuntimeCovered(t *testing.T) {
	t.Skip("covered is filled as Tasks 2-13 land; Task 13 removes this skip")

	tests, err := conformance.Load(testsPath)
	if err != nil {
		t.Fatalf("Load(%q): %v", testsPath, err)
	}
	for _, tc := range tests {
		if tc.Phase != "R1" || tc.Status != "specified" {
			continue
		}
		if tc.Side != "runtime" && tc.Side != "both" {
			continue
		}
		if _, ok := covered[tc.ID]; !ok {
			t.Errorf("R1 test %s has no runner in covered", tc.ID)
		}
	}
}
