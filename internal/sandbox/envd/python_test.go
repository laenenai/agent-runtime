package envd_test

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/sandbox/envd"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
)

func TestPythonStatePersists(t *testing.T) {
	requirePython(t)
	c := startEnvd(t)
	run(t, c, "python", "x = 41")
	out, exit := run(t, c, "python", "print(x + 1)")
	if out != "42\n" {
		t.Errorf("stdout = %q, want %q", out, "42\n")
	}
	if exit.Code != 0 {
		t.Errorf("exit code = %d, want 0", exit.Code)
	}
}

func TestPythonException(t *testing.T) {
	requirePython(t)
	c := startEnvd(t)
	_, errs, exit := runFull(t, c, "python", "1/0")
	if exit.Code != 1 {
		t.Errorf("exit code = %d, want 1", exit.Code)
	}
	if !strings.Contains(errs, "ZeroDivisionError") {
		t.Errorf("stderr = %q, want it to contain ZeroDivisionError", errs)
	}
	out, _ := run(t, c, "python", "print(2)")
	if out != "2\n" {
		t.Errorf("stdout after exception = %q, want %q", out, "2\n")
	}
}

func TestPythonTimeoutRestartsKernel(t *testing.T) {
	requirePython(t)
	c := startEnvd(t)
	run(t, c, "python", "y = 1")
	exit := runTimeout(t, c, "import time; time.sleep(30)", 1)
	if !exit.TimedOut {
		t.Error("exit.TimedOut = false, want true")
	}
	if !exit.KernelRestarted {
		t.Error("exit.KernelRestarted = false, want true")
	}
	_, errs, _ := runFull(t, c, "python", "print(y)")
	if !strings.Contains(errs, "NameError") {
		t.Errorf("stderr = %q, want it to contain NameError", errs)
	}
}

func TestPythonKernelExit(t *testing.T) {
	requirePython(t)
	c := startEnvd(t)
	_, _, exit := runFull(t, c, "python", "import os; os._exit(0)")
	if !exit.KernelRestarted {
		t.Error("exit.KernelRestarted = false, want true")
	}
	if exit.Code != -1 {
		t.Errorf("exit code = %d, want -1", exit.Code)
	}
	out, _ := run(t, c, "python", "print(3)")
	if out != "3\n" {
		t.Errorf("stdout after kernel exit = %q, want %q", out, "3\n")
	}
}

// requirePython skips a test when the interpreter envd would start is not
// installed. The tests run a real kernel rather than a fake, so there is
// nothing to assert without it.
func requirePython(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is not on PATH")
	}
}

// run executes one cell and returns stdout and how it ended.
func run(t *testing.T, c *envd.Client, lang, code string) (string, proto.ExitInfo) {
	t.Helper()
	out, _, exit := runFull(t, c, lang, code)
	return out, exit
}

// runFull executes one cell and returns both streams and how it ended.
func runFull(t *testing.T, c *envd.Client, lang, code string) (string, string, proto.ExitInfo) {
	t.Helper()
	var out, errs string
	exit, err := c.Exec(context.Background(), proto.ExecRequest{Lang: lang, Code: code}, collectFrames(&out, &errs))
	if err != nil {
		t.Fatalf("Exec(%s): %v", lang, err)
	}
	return out, errs, exit
}

// runTimeout executes one python cell with an explicit timeout.
func runTimeout(t *testing.T, c *envd.Client, code string, timeoutSec int) proto.ExitInfo {
	t.Helper()
	exit, err := c.Exec(context.Background(), proto.ExecRequest{
		Lang:       "python",
		Code:       code,
		TimeoutSec: timeoutSec,
	}, nil)
	if err != nil {
		t.Fatalf("Exec(python): %v", err)
	}
	return exit
}
