package main

import (
	"errors"
	"path"
	"strings"
	"testing"
)

func TestRunUsage(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		nil,
		{"manifest"},
		{"manifest", "only-rendered"},
		{"manifest", "a", "b", "surplus"},
		{"commands"},
		{"unknown-subcommand", "x"},
	} {
		if err := run(args); !errors.Is(err, errUsage) {
			t.Fatalf("run(%v) = %v, want the usage error", args, err)
		}
	}
}

func TestRunManifestAcceptsConformingTree(t *testing.T) {
	t.Parallel()
	renderedPath, manifestDir := manifestTree(t, goldenRendered, goldenRaw)
	if err := run([]string{"manifest", renderedPath, manifestDir}); err != nil {
		t.Fatalf("run manifest on the conforming tree = %v, want nil", err)
	}
}

func TestRunManifestReportsViolations(t *testing.T) {
	t.Parallel()
	renderedPath, manifestDir := manifestTree(t, mutate("privileged: false", "privileged: true"), goldenRaw)
	err := run([]string{"manifest", renderedPath, manifestDir})
	if err == nil {
		t.Fatal("run manifest on a privileged init container returned nil, want the violation")
	}
	if !strings.Contains(err.Error(), "initContainer/guest-images is privileged") {
		t.Fatalf("run manifest = %q, want the privileged init container violation", err.Error())
	}
}

func TestRunCommandsReportsViolations(t *testing.T) {
	t.Parallel()
	paths := scriptTree(t, script{name: "lab-broken.sh", content: "docker push x\n"})
	err := run([]string{"commands", paths[0]})
	if err == nil {
		t.Fatal("run commands on an unbounded step returned nil, want the violation")
	}
	if !strings.Contains(err.Error(), "unbounded or partially bounded command: docker push x") {
		t.Fatalf("run commands = %q, want the unbounded command violation", err.Error())
	}
}

func TestRunCommandsHardErrorOnMissingScript(t *testing.T) {
	t.Parallel()
	missing := path.Join(t.TempDir(), "absent.sh")
	err := run([]string{"commands", missing})
	if err == nil || errors.Is(err, errUsage) {
		t.Fatalf("run commands on a missing script = %v, want a read error", err)
	}
	if !strings.Contains(err.Error(), "absent.sh") {
		t.Fatalf("run commands = %q, want the error to name the missing script", err.Error())
	}
}
