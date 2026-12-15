// Package nodetest is the conformance suite every sandbox backend passes.
//
// It exists because a backend is only as good as its isolation, and isolation
// is exactly what a unit test of a manager cannot prove: whether a workspace
// survives its VM, whether two sessions share a filesystem, whether a path
// climbs out of the workspace — each is a property of the backend, not of Go
// code. No interface alone can describe this contract: the suite below, not
// node.VMManager, is the authoritative description of the edge-case behaviour
// every backend must have.
//
// The factory is called once per subtest with that subtest's own *testing.T,
// so a backend registers setup and teardown with t.Cleanup inside the factory
// and every subtest gets fresh, isolated state.
package nodetest

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/sandbox/envd"
	"github.com/laenenai/agent-runtime/internal/sandbox/node"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
)

// Options says what the backend under test actually provides. Isolated is
// false only for the in-process local backend, which shares the host kernel
// and filesystem, and true for a real container or microVM.
type Options struct {
	Isolated bool
}

// RunVMManagerSuite runs every conformance subtest against the backend
// newManager returns.
func RunVMManagerSuite(t *testing.T, newManager func(t *testing.T) node.VMManager, opts Options) {
	t.Helper()

	t.Run("ExecBash", func(t *testing.T) {
		vm := start(t, newManager(t), "exec-bash")
		out, errs, exit := execVMFull(t, vm, "bash", "echo hi; echo err >&2; exit 3")
		if out != "hi\n" {
			t.Errorf("stdout = %q, want %q", out, "hi\n")
		}
		if errs != "err\n" {
			t.Errorf("stderr = %q, want %q", errs, "err\n")
		}
		if exit.Code != 3 {
			t.Errorf("exit code = %d, want 3", exit.Code)
		}
		if exit.TimedOut {
			t.Error("exit.TimedOut = true, want false")
		}
	})

	t.Run("PythonStatePersists", func(t *testing.T) {
		vm := start(t, newManager(t), "python-state")
		requirePython(t, vm)

		_, exit := execVM(t, vm, "python", "x = 41")
		if exit.Code != 0 {
			t.Fatalf("first cell: exit = %+v, want code 0", exit)
		}
		out, exit := execVM(t, vm, "python", "print(x + 1)")
		if out != "42\n" {
			t.Errorf("stdout = %q, want %q (state did not persist)", out, "42\n")
		}
		if exit.Code != 0 {
			t.Errorf("exit code = %d, want 0", exit.Code)
		}
	})

	t.Run("FilesRoundTrip", func(t *testing.T) {
		vm := start(t, newManager(t), "files")
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()

		must(t, vm.Envd().WriteFile(ctx, "data/a.csv", strings.NewReader("x,y\n")))

		rc, err := vm.Envd().ReadFile(ctx, "/workspace/data/a.csv")
		must(t, err)
		defer func() { _ = rc.Close() }()
		got, err := io.ReadAll(rc)
		must(t, err)
		if string(got) != "x,y\n" {
			t.Errorf("ReadFile = %q, want %q", got, "x,y\n")
		}

		files, err := vm.Envd().List(ctx, "data")
		must(t, err)
		if len(files) != 1 {
			t.Fatalf("List = %+v, want one entry", files)
		}
		entry := files[0]
		if entry.Path != "data/a.csv" || entry.Size != 4 || entry.IsDir {
			t.Errorf("List = %+v, want data/a.csv of 4 bytes", entry)
		}
		if entry.ModTime.IsZero() {
			t.Error("List ModTime is zero, want the file's modification time")
		}
	})

	t.Run("PathEscapeRejected", func(t *testing.T) {
		vm := start(t, newManager(t), "escape")
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()

		for _, p := range []string{"../x", "/etc/passwd"} {
			if _, err := vm.Envd().ReadFile(ctx, p); !errors.Is(err, envd.ErrPathEscape) {
				t.Errorf("ReadFile(%q) error = %v, want ErrPathEscape", p, err)
			}
			if err := vm.Envd().WriteFile(ctx, p, strings.NewReader("x")); !errors.Is(err, envd.ErrPathEscape) {
				t.Errorf("WriteFile(%q) error = %v, want ErrPathEscape", p, err)
			}
		}
	})

	t.Run("DestroyIsIdempotent", func(t *testing.T) {
		vm := start(t, newManager(t), "destroy")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		must(t, vm.Destroy(ctx))
		if err := vm.Destroy(ctx); err != nil {
			t.Fatalf("second Destroy: %v", err)
		}
	})

	t.Run("SessionsDoNotShareWorkspace", func(t *testing.T) {
		vms := newManager(t)
		a := start(t, vms, "share-a")
		b := start(t, vms, "share-b")

		_, _, exit := execVMFull(t, a, "bash", "echo secret > only-a.txt")
		if exit.Code != 0 {
			t.Fatalf("write in session a: exit = %+v, want code 0", exit)
		}
		_, _, exit = execVMFull(t, b, "bash", "cat only-a.txt")
		if exit.Code == 0 {
			t.Fatal("session b can see a file written by session a")
		}
	})

	if !opts.Isolated {
		return
	}

	t.Run("NoNetworkInterface", func(t *testing.T) {
		vm := start(t, newManager(t), "network")
		requirePython(t, vm)
		AssertNoUsableNetwork(t, func(lang, code string) (string, string, proto.ExitInfo) {
			return execVMFull(t, vm, lang, code)
		})
	})

	t.Run("RootFSReadOnly", func(t *testing.T) {
		vm := start(t, newManager(t), "rootfs")
		_, errs, exit := execVMFull(t, vm, "bash", "touch /usr/x")
		if exit.Code == 0 {
			t.Fatal("wrote to /usr on a root filesystem that must be read-only")
		}
		if !strings.Contains(errs, "Read-only file system") {
			t.Errorf("stderr = %q, want it to mention a read-only file system", errs)
		}
	})

	t.Run("DocumentToolchain", func(t *testing.T) {
		vm := start(t, newManager(t), "doc-tools")

		// Every document skill in skills/examples drives one of these; a
		// backend whose image lacks one cannot run those skills at all.
		commands := []struct {
			name string
			code string
		}{
			{"pandoc", "pandoc --version"},
			{"soffice", "soffice --headless --version"},
			{"chromium", "chromium --headless=new --no-sandbox --dump-dom about:blank"},
			{"pdftotext", "pdftotext -v"},
		}
		for _, cmd := range commands {
			_, errs, exit := execVMFull(t, vm, "bash", cmd.code)
			if exit.Code != 0 {
				t.Errorf("%s: exit = %+v, want code 0\nstderr: %s", cmd.name, exit, strings.TrimSpace(errs))
			}
		}

		// Markdown to docx with pandoc, then docx to PDF with LibreOffice
		// headless: the two conversions the doc-converter skill relies on.
		// Both outputs must be non-empty, so a converter that exits 0 without
		// writing a file fails here.
		_, errs, exit := execVMFull(t, vm, "bash", `set -euo pipefail
mkdir -p out
printf '# Report\n\nTwo lines of markdown.\n' > doc.md
pandoc doc.md -o out/doc.docx
soffice --headless --convert-to pdf --outdir out out/doc.docx
test -s out/doc.docx
test -s out/doc.pdf`)
		if exit.Code != 0 {
			t.Fatalf("markdown conversion: exit = %+v, want code 0\nstderr: %s", exit, strings.TrimSpace(errs))
		}
	})
}

// start launches one session through the manager under test and destroys it
// when the subtest ends. Distinct session IDs per subtest, and a fresh manager
// per subtest, are what make the subtests independent.
func start(t *testing.T, vms node.VMManager, sid string) node.VM {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	vm, err := vms.Start(ctx, node.VMSpec{SessionID: sid, Tenant: "t1", Image: "base"})
	if err != nil {
		t.Fatalf("start session %s: %v", sid, err)
	}
	t.Cleanup(func() {
		dctx, dcancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer dcancel()
		if err := vm.Destroy(dctx); err != nil {
			t.Errorf("destroy session %s: %v", sid, err)
		}
	})
	return vm
}

// execVM runs one exec call to completion and returns stdout and the exit
// status.
func execVM(t *testing.T, vm node.VM, lang, code string) (string, proto.ExitInfo) {
	t.Helper()
	out, _, exit := execVMFull(t, vm, lang, code)
	return out, exit
}

// execVMFull is execVM plus stderr, for subtests that assert on it.
func execVMFull(t *testing.T, vm node.VM, lang, code string) (string, string, proto.ExitInfo) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var out, errs strings.Builder
	exit, err := vm.Envd().Exec(ctx, proto.ExecRequest{Lang: lang, Code: code}, func(f proto.OutputFrame) {
		switch f.Stream {
		case "stdout":
			out.WriteString(f.Data)
		case "stderr":
			errs.WriteString(f.Data)
		}
	})
	if err != nil {
		t.Fatalf("exec %s: %v", lang, err)
	}
	return out.String(), errs.String(), exit
}

// requirePython skips when the backend cannot run python at all. The
// persistent kernel is envd's own unit (its tests cover it); this suite only
// asserts that a backend keeps kernel state between calls, which needs a
// backend with a working kernel.
func requirePython(t *testing.T, vm node.VM) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := vm.Envd().Exec(ctx, proto.ExecRequest{Lang: "python", Code: "pass"}, nil); err != nil {
		t.Skipf("backend cannot run python: %v", err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// AssertNoUsableNetwork asserts that a sandbox has no usable network, not that
// no interface device exists. Some container kernels create fallback tunnel
// devices (tunl0, gre0, sit0, ...) in every network namespace; they are down,
// have no address and carry no route, so they are not a network path. The
// invariant is therefore: every interface except loopback is not operstate "up",
// neither routing table carries a route, and an outbound connection fails.
//
// exec runs one command in the sandbox and returns stdout, stderr and the exit
// status. The backend under test must be able to run python; the conformance
// suite checks that before calling this.
func AssertNoUsableNetwork(t *testing.T, exec func(lang, code string) (stdout, stderr string, exit proto.ExitInfo)) {
	t.Helper()

	out, errs, exit := exec("bash", noUsableNetworkShell)
	if exit.Code != 0 {
		t.Fatalf("network isolation: exit = %+v\nstdout: %s\nstderr: %s",
			exit, strings.TrimSpace(out), strings.TrimSpace(errs))
	}

	_, errs, exit = exec("python", noOutboundConnectPython)
	if exit.Code == 0 {
		t.Fatal("python reached 1.1.1.1:53 from a sandbox that must have no usable network")
	}
	if strings.TrimSpace(errs) == "" {
		t.Error("outbound connection failed without an error on stderr")
	}
}

// noUsableNetworkShell fails unless every non-loopback interface is down and
// both routing tables are empty. It runs under bash rather than in Go because
// only the sandbox can see its own network namespace.
const noUsableNetworkShell = `set -u
fail=0

[ -e /sys/class/net/lo ] || { echo "loopback interface is missing" >&2; fail=1; }
for d in /sys/class/net/*; do
  # /sys/class/net also holds entries that are not interfaces (bonding_masters).
  [ -r "$d/operstate" ] || continue
  name=${d##*/}
  [ "$name" = lo ] && continue
  state=$(cat "$d/operstate")
  if [ "$state" = up ]; then
    echo "interface $name is up" >&2
    fail=1
  fi
done

if awk 'NR > 1 && NF > 0 { found = 1 } END { exit !found }' /proc/net/route; then
  echo "/proc/net/route carries a route" >&2
  fail=1
fi

if awk 'NF > 0 && $NF != "lo" { found = 1 } END { exit !found }' /proc/net/ipv6_route; then
  echo "/proc/net/ipv6_route carries a non-loopback route" >&2
  fail=1
fi

exit "$fail"`

// noOutboundConnectPython attempts one outbound connection. It must raise,
// which envd reports as a non-zero exit status.
const noOutboundConnectPython = `import socket
socket.create_connection(('1.1.1.1', 53), 2)
`
