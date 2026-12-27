package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/agex"
)

// TestRunWritesOneLoadableIdentity proves the deploy script's Secret value is
// exactly what the runtime and apigw read: the generated file must load
// through agex.LoadIdentity — the function both processes open their
// INPUT_AGE_IDENTITY_FILE with — and carry mode 0600.
func TestRunWritesOneLoadableIdentity(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "input-age-identity.key")
	if err := run([]string{path}); err != nil {
		t.Fatalf("run = %v, want nil", err)
	}
	identity, err := agex.LoadIdentity(path)
	if err != nil {
		t.Fatalf("agex.LoadIdentity on the generated file = %v, want nil", err)
	}
	if recipient := agex.Recipient(identity); !strings.HasPrefix(recipient, "age1") {
		t.Fatalf("the identity's recipient = %q, want an age1... recipient", recipient)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat the identity file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("identity file mode = %o, want 600", perm)
	}
}

// TestRunRefusesToOverwrite pins the O_EXCL: a second run over the same path
// must fail rather than silently replace an existing identity.
func TestRunRefusesToOverwrite(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "input-age-identity.key")
	if err := run([]string{path}); err != nil {
		t.Fatalf("first run = %v, want nil", err)
	}
	if err := run([]string{path}); err == nil {
		t.Fatal("second run overwrote an existing identity file, want a refusal")
	}
}

// TestRunGeneratesAFreshIdentity pins the generator's core property: every
// run produces a new identity, never a fixed or derived one.
func TestRunGeneratesAFreshIdentity(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	first := filepath.Join(dir, "first.key")
	second := filepath.Join(dir, "second.key")
	if err := run([]string{first}); err != nil {
		t.Fatalf("first run = %v, want nil", err)
	}
	if err := run([]string{second}); err != nil {
		t.Fatalf("second run = %v, want nil", err)
	}
	// #nosec G304 -- the test's own temp-dir file, written by run above.
	firstIdentity, err := os.ReadFile(first)
	if err != nil {
		t.Fatalf("read the first identity file: %v", err)
	}
	// #nosec G304 -- the test's own temp-dir file, written by run above.
	secondIdentity, err := os.ReadFile(second)
	if err != nil {
		t.Fatalf("read the second identity file: %v", err)
	}
	if string(firstIdentity) == string(secondIdentity) {
		t.Fatal("two runs generated the same identity; every run must generate a fresh one")
	}
}

// TestRunRejectsBadArguments pins the command's whole surface: exactly one
// non-empty output path.
func TestRunRejectsBadArguments(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, args := range [][]string{
		{},
		{filepath.Join(dir, "a.key"), filepath.Join(dir, "b.key")},
		{""},
	} {
		if err := run(args); err == nil {
			t.Fatalf("run(%q) = nil, want a usage error", args)
		}
	}
}

// TestRunPrintsNothing is the generator's security boundary: the identity is
// the file's content and never the process's output. Both standard streams
// are captured while one identity is generated, and must stay empty — a
// generator that prints, logs or echoes the identity in any form fails here.
func TestRunPrintsNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input-age-identity.key")

	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	savedStdout, savedStderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = stdoutW, stderrW
	runErr := run([]string{path})
	os.Stdout, os.Stderr = savedStdout, savedStderr
	_ = stdoutW.Close()
	_ = stderrW.Close()

	if runErr != nil {
		t.Fatalf("run = %v, want nil", runErr)
	}
	stdoutBytes, err := io.ReadAll(stdoutR)
	if err != nil {
		t.Fatalf("read captured stdout: %v", err)
	}
	stderrBytes, err := io.ReadAll(stderrR)
	if err != nil {
		t.Fatalf("read captured stderr: %v", err)
	}
	if len(stdoutBytes) != 0 || len(stderrBytes) != 0 {
		t.Fatal("run printed to stdout or stderr; the identity generator must print nothing")
	}
	// #nosec G304 -- the test's own temp-dir file, written by run above.
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read the identity file: %v", err)
	}
	if strings.Contains(string(stdoutBytes)+string(stderrBytes), strings.TrimSpace(string(written))) {
		t.Fatal("run printed the identity; it may only ever be the file's content")
	}
}
