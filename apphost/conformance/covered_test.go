package conformance_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

var covered = map[string][]string{
	"LIF-2":  {"apphost/vhost.TestCallLifetime60vs61"},
	"SIZE-1": {"apphost/vhost.TestTokenSize2048vs2049"},
	"SIZE-2": {"apphost/vhost.TestTokenSize2048vs2049"},
	"ALG-1":  {"apphost/vhost.TestAlgsRefused"},
	"ALG-2":  {"apphost/vhost.TestJWKHeadersIgnored"},
	"ACT-1":  {"apphost/vhost.TestActKindSkillOrToolRefused"},
	"LSN-1":  {"apphost/vhost.TestConnectGetRefused"},
	"APP-1":  {"apphost/vhost.TestCallTokenAppClaim"},
	"APP-2":  {"apphost/vhost.TestCallTokenAppClaim"},
	"APP-3":  {"apphost/vhost.TestCallTokenAppClaim"},
	"AUD-5":  {"apphost/vhost.TestSkillsScopesAcceptRuntimeOnly"},
	"TGW-11": {"apphost/vhost.TestToolTokenRefusedAtSkills"},
	"QN-1":   {"apphost/delivery.TestParseBundlePath"},
	"QN-2":   {"apphost/delivery.TestParseBundlePath"},
	"QN-3":   {"apphost/delivery.TestSkillHashFixturesUnchanged"},
	"AHS-1":  {"apphost/conformance.TestIssuerSeparation"},
	"AHS-2":  {"apphost/conformance.TestIssuerRemoval"},
	"AHS-3":  {"apphost/vhost.TestCrossAppTokenRefused"},
	"AHS-4":  {"apphost/conformance.TestAdminCrossApp"},
	"AHS-5":  {"apphost/delivery.TestBundle404ByteIdentical"},
	"AHS-6":  {"apphost/delivery.TestBundleInvisibleStoppedIs404"},
	"AHS-7":  {"apphost/delivery.TestPolicyFromApprovedRecordOnly"},
	"AHS-8":  {"apphost/conformance.TestNoContentInLogs"},
}

func init() {
	for index := 1; index <= 50; index++ {
		covered[fmt.Sprintf("SH-%d", index)] = []string{fmt.Sprintf("apphost/conformance.TestPublishFixtures/SH-%d", index)}
	}
}

var deferred = map[string]string{"RUN-1": "R3", "RUN-2": "R3", "RUN-3": "R3"}

func TestCoveredTestsExist(t *testing.T) {
	byPackage := make(map[string][]string)
	for id, runners := range covered {
		if len(runners) == 0 {
			t.Errorf("%s has no runner", id)
		}
		for _, runner := range runners {
			pkg, name, ok := strings.Cut(runner, ".")
			name, _, _ = strings.Cut(name, "/")
			if !ok || !strings.HasPrefix(name, "Test") {
				t.Errorf("%s runner %q is not <package>.<Test>", id, runner)
				continue
			}
			byPackage[pkg] = append(byPackage[pkg], name)
		}
	}
	packages := make([]string, 0, len(byPackage))
	for pkg := range byPackage {
		packages = append(packages, pkg)
	}
	sort.Strings(packages)
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repository root: %v", err)
	}
	for _, pkg := range packages {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		// #nosec G204 -- pkg comes only from covered's fixed repository-package map.
		command := exec.CommandContext(ctx, "mise", "exec", "--", "go", "test", "./"+pkg, "-list", ".")
		command.Dir = root
		output, err := command.CombinedOutput()
		cancel()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("go test -list for %s timed out", pkg)
		}
		if err != nil {
			t.Fatalf("go test -list for %s: %v\n%s", pkg, err, output)
		}
		listed := make(map[string]bool)
		for _, line := range strings.Split(string(output), "\n") {
			listed[strings.TrimSpace(line)] = true
		}
		for _, name := range byPackage[pkg] {
			if !listed[name] {
				t.Errorf("%s: go test -list does not contain %s", pkg, name)
			}
		}
	}
}

func TestCoveredIDsAreInContract(t *testing.T) {
	path := filepath.Join("..", "..", "docs", "contracts", "app-runtime-v1", "conformance", "tests.json")
	data, err := os.ReadFile(path) // #nosec G304 -- fixed contract path.
	if err != nil {
		t.Fatalf("read contract conformance IDs: %v", err)
	}
	var document struct {
		Tests []struct {
			ID string `json:"id"`
		} `json:"tests"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatalf("decode contract conformance IDs: %v", err)
	}
	known := make(map[string]bool, len(document.Tests))
	for _, test := range document.Tests {
		known[test.ID] = true
	}
	for id := range covered {
		if !known[id] {
			t.Errorf("covered names %s, which is not in tests.json", id)
		}
	}
	for id := range deferred {
		if _, ok := covered[id]; ok {
			t.Errorf("deferred test %s is also covered", id)
		}
	}
}
