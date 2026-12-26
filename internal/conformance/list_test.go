package conformance_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/conformance"
)

// testsPath is relative to internal/conformance, which is the working
// directory of this package's tests.
var testsPath = filepath.Join("..", "..", "docs", "contracts", "app-runtime-v1", "conformance", "tests.yaml")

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
		case "runtime", "app", "both":
		default:
			t.Errorf("%s: side %q is not runtime, app or both", tc.ID, tc.Side)
		}
		if !phasePattern.MatchString(tc.Phase) {
			t.Errorf("%s: phase %q is not R1..R8 or TG", tc.ID, tc.Phase)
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

// phasePattern accepts the roadmap phases R1..R8 and TG, the toolgw plan
// (docs/superpowers/plans/2026-12-18-toolgw.md), whose cases (TGW-n) close
// with that plan rather than with an R-phase.
var phasePattern = regexp.MustCompile(`^(R[1-8]|TG)$`)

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

// covered maps a specified runtime or both R1 test ID to the Go tests that
// run it, each as "<package directory>.<TestName>" with an optional
// "/<subtest>". TestR1RuntimeCovered checks that every named test function
// exists, so an entry cannot point at a runner that was renamed or removed.
var covered = map[string][]string{
	"DEP-1": {"internal/agent.TestDeploymentBinding", "internal/apigw.TestAppR1EndToEnd"},
	"DEP-2": {"internal/agent.TestDeploymentBinding", "internal/apigw.TestAppR1EndToEnd"},
	"DEP-3": {"internal/apigw.TestAppR1EndToEnd", "internal/appauth.TestAudMustBeDeployment"},
	"TYP-1": {"internal/appauth.TestTypConfusion"},
	"CUT-1": {"internal/appauth.TestOldTypRefused"},
	"ALG-1": {"internal/appauth.TestAlgRefused"},
	"ALG-2": {"internal/appauth.TestHeaderKeysIgnored", "internal/appauth.TestHeaderKeySourcesIgnored"},
	// REP-1 is the message-token half; REP-2 (R3) covers approval and control commands.
	"REP-1": {
		"internal/appauth.TestMessageReplayAcrossNodes",
		"internal/apigw.TestAppR1EndToEnd",
		"internal/apigw.TestAppSendReplay",
	},
	"LIF-1": {"internal/appauth.TestLifetimeEdges"},
	// The runtime mints call tokens at exactly 60 s; App (the fake) refuses
	// 61 s.
	"LIF-2": {"internal/appauth.TestMintCallShape", "internal/appfake.TestFakeCallTokenLifetimeEdge"},
	"SET-1": {"internal/agent.TestUpdateLowerRefused", "internal/apigw.TestAppR1EndToEnd"},
	"SET-2": {
		"internal/appauth.TestSettingsRefusals/unknown_top_level",
		"internal/appauth.TestSettingsRefusals/unknown_limits_member",
	},
	"SET-3":  {"internal/appauth.TestSettingsRefusals/max_run_below_seconds"},
	"INP-1":  {"internal/apigw.TestAppSendInputsMismatch/changed_sha256", "internal/apigw.TestAppR1EndToEnd"},
	"INP-2":  {"internal/apigw.TestAppSendInputsMismatch/claim_without_inputs"},
	"INP-3":  {"internal/apigw.TestAppSendInputsMismatch/inputs_without_a_claim"},
	"INP-4":  {"internal/appauth.TestInputsVector"},
	"SIZE-1": {"internal/appauth.TestSizeCap/token_over_cap"},
	"SIZE-2": {"internal/appauth.TestSizeCap/token_at_cap"},
	"CTX-1":  {"internal/appauth.TestMessageCtxBounds"},
}

// skillHashRunner runs every SH-* entry: it hashes each fixture in
// fixtures/expected.json, and TestR1RuntimeCovered checks that the entry's
// fixture is one of them.
const skillHashRunner = "sdk/go/core/skillhash.TestFixtures"

// notInR1Runtime lists R1 IDs the runtime cannot run before the phase that
// gives it the object they verify. Each needs the list corrected (phase R3),
// after which TestR1RuntimeCovered requires the entry to be deleted.
var notInR1Runtime = map[string]string{}

func TestR1RuntimeCovered(t *testing.T) {
	t.Parallel()

	tests, err := conformance.Load(testsPath)
	if err != nil {
		t.Fatalf("Load(%q): %v", testsPath, err)
	}
	fixtures := skillHashFixtures(t)

	inR1 := make(map[string]bool, len(tests))
	for _, tc := range tests {
		if tc.Phase != "R1" || tc.Status != "specified" {
			continue
		}
		if tc.Side != "runtime" && tc.Side != "both" {
			continue
		}
		inR1[tc.ID] = true

		if reason, ok := notInR1Runtime[tc.ID]; ok {
			if _, both := covered[tc.ID]; both {
				t.Errorf("R1 test %s is both covered and listed as not runnable in R1", tc.ID)
			}
			t.Logf("R1 test %s has no runtime runner yet: %s", tc.ID, reason)
			continue
		}
		if strings.HasPrefix(tc.ID, "SH-") {
			path, ok := strings.CutPrefix(tc.Given, "fixture ")
			if !ok || !fixtures[path] {
				t.Errorf("R1 test %s names fixture %q, which %s does not hash", tc.ID, tc.Given, skillHashRunner)
			}
			continue
		}
		if len(covered[tc.ID]) == 0 {
			t.Errorf("R1 test %s has no runner in covered", tc.ID)
		}
	}

	for id, runners := range covered {
		if !inR1[id] {
			t.Errorf("covered names %s, which is not a specified R1 runtime test", id)
		}
		for _, runner := range runners {
			requireGoTest(t, id, runner)
		}
	}
	requireGoTest(t, "SH-*", skillHashRunner)
	for id := range notInR1Runtime {
		if !inR1[id] {
			t.Errorf("notInR1Runtime names %s, which is no longer a specified R1 runtime test: delete the entry", id)
		}
	}
}

// skillHashFixtures returns the fixture paths of fixtures/expected.json.
func skillHashFixtures(t *testing.T) map[string]bool {
	t.Helper()
	path := filepath.Join("..", "..", "docs", "contracts", "app-runtime-v1", "fixtures", "expected.json")
	data, err := os.ReadFile(path) // #nosec G304 -- a fixed contract path, not request input.
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var expected struct {
		Fixtures []struct {
			Path string `json:"path"`
		} `json:"fixtures"`
	}
	if err := json.Unmarshal(data, &expected); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	out := make(map[string]bool, len(expected.Fixtures))
	for _, f := range expected.Fixtures {
		out[f.Path] = true
	}
	return out
}

// requireGoTest checks that runner, "<package directory>.<TestName>[/sub]",
// names a test function declared in that package's _test.go files.
func requireGoTest(t *testing.T, id, runner string) {
	t.Helper()
	dir, name, ok := strings.Cut(runner, ".")
	if !ok || !strings.HasPrefix(name, "Test") {
		t.Errorf("%s: runner %q is not <package directory>.<TestName>", id, runner)
		return
	}
	name, _, _ = strings.Cut(name, "/")
	files, err := filepath.Glob(filepath.Join("..", "..", dir, "*_test.go"))
	if err != nil || len(files) == 0 {
		t.Errorf("%s: runner %q names a package with no tests", id, runner)
		return
	}
	decl := regexp.MustCompile(`(?m)^func ` + regexp.QuoteMeta(name) + `\(t \*testing\.T\) \{$`)
	for _, file := range files {
		data, err := os.ReadFile(file) // #nosec G304 -- a repository path built from a fixed map.
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		if decl.Match(data) {
			return
		}
	}
	t.Errorf("%s: runner %q is not declared in %s", id, runner, dir)
}
