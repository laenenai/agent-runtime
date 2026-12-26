package conformance_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// repoRoot is the repository root as seen from internal/conformance.
var repoRoot = filepath.Join("..", "..")

// modulePath is every internal package's import path prefix.
const modulePath = "github.com/laenenai/agent-runtime"

// goListDeps returns the full transitive dependency set of the package pattern,
// resolved in the repository root.
func boundaryGoListDeps(t *testing.T, pkg string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "list", "-deps", pkg) // #nosec G204 -- pkg is a test-chosen package pattern, not user input.
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps %s: %v\n%s", pkg, err, out)
	}
	return strings.Fields(string(out))
}

// assertNoDeps fails when any dependency matches one of the forbidden prefixes.
func assertNoDeps(t *testing.T, deps, forbidden []string) {
	t.Helper()
	for _, dep := range deps {
		for _, bad := range forbidden {
			if strings.HasPrefix(dep, bad) {
				t.Errorf("forbidden dependency %q (matches %q)", dep, bad)
				break
			}
		}
	}
}

// TestEnvdImportBoundary pins what the in-VM agent can link. envd runs inside
// every sandbox microVM and must not carry key-handling, NATS, tenancy or
// gateway code with it.
func TestEnvdImportBoundary(t *testing.T) {
	t.Parallel()
	deps := boundaryGoListDeps(t, "./cmd/envd")

	var forbidden []string
	for _, pkg := range []string{
		"apigw", "appauth", "authn", "toolauth", "keyring", "seal",
		"natsx", "tenancy", "agent", "llm",
	} {
		forbidden = append(forbidden, modulePath+"/internal/"+pkg)
	}
	forbidden = append(forbidden, "github.com/nats-io/")
	// OpenBao and JOSE modules: neither may be linked into the in-VM agent.
	forbidden = append(forbidden, "github.com/openbao/", "github.com/go-jose/", "gopkg.in/square/go-jose")
	assertNoDeps(t, deps, forbidden)

	// Guard the test itself: the dependency query must have returned envd.
	found := false
	for _, dep := range deps {
		if dep == modulePath+"/cmd/envd" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("go list -deps ./cmd/envd did not include cmd/envd")
	}
}

// TestSandboxdImportBoundary pins that the node daemon links no
// internet-facing gateway or runtime-only package.
func TestSandboxdImportBoundary(t *testing.T) {
	t.Parallel()
	deps := boundaryGoListDeps(t, "./cmd/sandboxd")

	var forbidden []string
	for _, pkg := range []string{
		"apigw", "appauth", "authn", "toolauth", "agent", "llm",
		"inputfetch", "outputgrant",
	} {
		forbidden = append(forbidden, modulePath+"/internal/"+pkg)
	}
	forbidden = append(forbidden,
		modulePath+"/cmd/agent-runtime",
		modulePath+"/internal/components",
	)
	assertNoDeps(t, deps, forbidden)
}

// TestServerExcludesDevPackages pins that the server binary links no dev-only
// package.
func TestServerExcludesDevPackages(t *testing.T) {
	t.Parallel()
	deps := boundaryGoListDeps(t, "./cmd/agent-runtime")

	assertNoDeps(t, deps, []string{
		modulePath + "/internal/appfake",
		modulePath + "/internal/testenv",
		modulePath + "/cmd/devissuer",
	})
}

// TestReleaseBuildExcludesDevTools pins the release image's binary list and
// proves none of the built release binaries links a dev-only package.
func TestReleaseBuildExcludesDevTools(t *testing.T) {
	t.Parallel()

	listPath := filepath.Join(repoRoot, "deploy", "release", "targets.txt")
	raw, err := os.ReadFile(listPath) // #nosec G304 -- repo-owned release build list, not request input.
	if err != nil {
		t.Fatalf("read release build list: %v", err)
	}
	var targets []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if seen[line] {
			t.Errorf("release build list names %q twice", line)
		}
		seen[line] = true
		targets = append(targets, line)
	}
	want := []string{"agent-runtime", "apphost", "artctl", "envd", "sandboxd"}
	if len(targets) != len(want) {
		t.Fatalf("release build list = %v, want exactly %v", targets, want)
	}
	for _, name := range want {
		if !seen[name] {
			t.Errorf("release build list is missing %q", name)
		}
	}

	binDir := t.TempDir()
	for _, target := range targets {
		bin := filepath.Join(binDir, target)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		build := exec.CommandContext(ctx, "go", "build", "-o", bin, "./cmd/"+target) // #nosec G204 -- target is validated against the fixed release list.
		build.Dir = repoRoot
		out, err := build.CombinedOutput()
		cancel()
		if err != nil {
			t.Fatalf("build release target %s: %v\n%s", target, err, out)
		}

		ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
		version := exec.CommandContext(ctx, "go", "version", "-m", bin) // #nosec G204 -- bin is a path in t.TempDir().
		info, err := version.CombinedOutput()
		cancel()
		if err != nil {
			t.Fatalf("go version -m %s: %v\n%s", target, err, info)
		}
		for _, line := range strings.Split(string(info), "\n") {
			for _, banned := range []string{"devissuer", "appfake", "testenv"} {
				if strings.Contains(line, banned) {
					t.Errorf("release binary %s links %s: %s", target, banned, line)
				}
			}
		}

		// go version -m lists module dependencies, not packages in the main
		// module; check the build graph too so an internal dev package linked
		// by a release target is caught.
		deps := boundaryGoListDeps(t, "./cmd/"+target)
		assertNoDeps(t, deps, []string{
			modulePath + "/internal/appfake",
			modulePath + "/internal/testenv",
			modulePath + "/cmd/devissuer",
		})
	}
}
