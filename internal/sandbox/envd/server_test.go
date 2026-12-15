package envd_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/sandbox/envd"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
)

func TestExecBash(t *testing.T) {
	c := startEnvd(t)
	var out, errs string
	exit, err := c.Exec(context.Background(), proto.ExecRequest{
		Lang: "bash",
		Code: "echo hi; echo err >&2; exit 3",
	}, collectFrames(&out, &errs))
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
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
}

func TestExecEnvIsMinimal(t *testing.T) {
	t.Setenv("ENVD_TEST_SECRET", "s3cr3t")
	c, root := startEnvdRoot(t)
	var out, errs string
	exit, err := c.Exec(context.Background(), proto.ExecRequest{
		Lang: "bash",
		Code: "env",
	}, collectFrames(&out, &errs))
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if exit.Code != 0 {
		t.Fatalf("exit code = %d, stderr = %q", exit.Code, errs)
	}
	if strings.Contains(out, "s3cr3t") {
		t.Errorf("sandbox process inherited envd's environment:\n%s", out)
	}
	if !strings.Contains(out, "HOME="+root) {
		t.Errorf("env does not contain HOME=%s:\n%s", root, out)
	}
}

func TestExecTimeoutKillsGroup(t *testing.T) {
	c, root := startEnvdRoot(t)
	start := time.Now()
	exit, err := c.Exec(context.Background(), proto.ExecRequest{
		Lang:       "bash",
		Code:       "sleep 300 & echo $! > child.pid; wait",
		TimeoutSec: 1,
	}, nil)
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if !exit.TimedOut {
		t.Error("exit.TimedOut = false, want true")
	}
	if d := time.Since(start); d >= 5*time.Second {
		t.Errorf("exec took %v, want < 5s", d)
	}

	pidBytes, err := os.ReadFile(filepath.Join(root, "child.pid")) // #nosec G304 -- test fixture under the workspace root.
	if err != nil {
		t.Fatalf("read child.pid: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
	if err != nil {
		t.Fatalf("parse child.pid %q: %v", pidBytes, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("background child %d still alive after timeout (kill: %v)", pid, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestFilesRoundTripAndEscape(t *testing.T) {
	c, root := startEnvdRoot(t)
	ctx := context.Background()

	must(t, c.WriteFile(ctx, "data/a.csv", strings.NewReader("x,y\n")))

	rc, err := c.ReadFile(ctx, "/workspace/data/a.csv")
	must(t, err)
	defer func() { _ = rc.Close() }()
	got, err := io.ReadAll(rc)
	must(t, err)
	if string(got) != "x,y\n" {
		t.Errorf("ReadFile = %q, want %q", got, "x,y\n")
	}

	files, err := c.List(ctx, "data")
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

	must(t, os.Symlink("/etc", filepath.Join(root, "link")))
	for _, p := range []string{"../x", "/etc/passwd", "link/passwd"} {
		if _, err := c.ReadFile(ctx, p); !errors.Is(err, envd.ErrPathEscape) {
			t.Errorf("ReadFile(%q) error = %v, want ErrPathEscape", p, err)
		}
		if err := c.WriteFile(ctx, p, strings.NewReader("x")); !errors.Is(err, envd.ErrPathEscape) {
			t.Errorf("WriteFile(%q) error = %v, want ErrPathEscape", p, err)
		}
	}
}

// startEnvd starts an envd server on a unix socket with a fresh workspace and
// returns a client for it.
func startEnvd(t *testing.T) *envd.Client {
	t.Helper()
	c, _ := startEnvdRoot(t)
	return c
}

// startEnvdRoot is startEnvd plus the workspace root, for tests that inspect
// files the sandbox wrote directly.
func startEnvdRoot(t *testing.T) (*envd.Client, string) {
	t.Helper()
	root := t.TempDir()

	// The socket lives outside t.TempDir(): sun_path is limited to ~104 bytes
	// on darwin and a test-name-shaped directory overruns it.
	sockDir, err := os.MkdirTemp("", "envd-test-")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "envd.sock")

	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "unix", sock)
	must(t, err)
	t.Cleanup(func() { _ = l.Close() })

	srv := envd.New(envd.Config{Root: root})
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.Serve(l) }()

	c := envd.NewClient(func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	})
	return c, root
}

func collectFrames(out, errs *string) func(proto.OutputFrame) {
	return func(f proto.OutputFrame) {
		switch f.Stream {
		case "stdout":
			*out += f.Data
		case "stderr":
			*errs += f.Data
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
