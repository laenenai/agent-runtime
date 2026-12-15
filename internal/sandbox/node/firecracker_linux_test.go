package node_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/sandbox/node"
	"github.com/laenenai/agent-runtime/internal/sandbox/node/nodetest"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
)

// The Firecracker backend is only compiled on Linux (firecracker_linux.go), so
// this file carries the matching suffix. The integration tests begin by
// skipping whenever a microVM cannot actually boot: -short, a non-root user (the
// jailer needs root), no /dev/kvm, or an unset FC_* variable. Each skip names
// the missing piece so a failed setup is diagnosable.

// TestFirecrackerVMManagerSuite holds the backend to the contract every sandbox
// backend must satisfy. Isolated is true: this is a real microVM, so the
// no-NIC and read-only-rootfs invariants apply.
func TestFirecrackerVMManagerSuite(t *testing.T) {
	nodetest.RunVMManagerSuite(t, func(t *testing.T) node.VMManager {
		vms, _ := newFCManager(t)
		return vms
	}, nodetest.Options{Isolated: true})
}

// TestFirecrackerExecAndIsolation exercises the two properties the design
// promises for a sandbox: it has no network device, and it ships the pinned
// data stack.
func TestFirecrackerExecAndIsolation(t *testing.T) {
	vms, _ := newFCManager(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	vm, err := vms.Start(ctx, node.VMSpec{SessionID: "fc1", Tenant: "t1", Image: "base"})
	if err != nil {
		t.Fatalf("start session: %v", err)
	}
	t.Cleanup(func() {
		dctx, dcancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer dcancel()
		if err := vm.Destroy(dctx); err != nil {
			t.Errorf("destroy session: %v", err)
		}
	})

	out, _, exit := execVMFull(t, vm, "bash",
		"cat /proc/net/dev | tail -n +3 | awk -F: '{print $1}' | tr -d ' '")
	if exit.Code != 0 {
		t.Fatalf("read /proc/net/dev: exit = %+v, want code 0", exit)
	}
	if strings.TrimSpace(out) != "lo" {
		t.Errorf("network interfaces = %q, want only lo", out)
	}

	_, errs, exit := execVMFull(t, vm, "python",
		"import socket; socket.create_connection(('1.1.1.1', 53), 2)")
	if exit.Code != 1 {
		t.Fatalf("outbound connect: exit = %+v, want code 1", exit)
	}
	if !strings.Contains(errs, "Network is unreachable") && !strings.Contains(errs, "OSError") {
		t.Errorf("stderr = %q, want it to mention a network failure", errs)
	}

	out, _, exit = execVMFull(t, vm, "python",
		"import duckdb; print(duckdb.sql('select 42').fetchone()[0])")
	if exit.Code != 0 {
		t.Fatalf("duckdb: exit = %+v, want code 0", exit)
	}
	if out != "42\n" {
		t.Errorf("duckdb output = %q, want %q", out, "42\n")
	}
}

// TestFirecrackerDestroyCleansUp proves Destroy does what the interface says:
// the jailed directory is gone and no firecracker process for the session is
// left behind.
func TestFirecrackerDestroyCleansUp(t *testing.T) {
	vms, cfg := newFCManager(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	vm, err := vms.Start(ctx, node.VMSpec{SessionID: "fc2", Tenant: "t1", Image: "base"})
	if err != nil {
		t.Fatalf("start session: %v", err)
	}

	chroot := filepath.Join(cfg.ChrootBase, filepath.Base(cfg.FirecrackerBin), "fc2", "root")
	if _, err := os.Stat(chroot); err != nil {
		t.Fatalf("chroot %s missing while the VM runs: %v", chroot, err)
	}

	dctx, dcancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer dcancel()
	if err := vm.Destroy(dctx); err != nil {
		t.Fatalf("destroy session: %v", err)
	}

	if _, err := os.Stat(chroot); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("chroot %s still exists after Destroy (stat error %v)", chroot, err)
	}
	if out, err := exec.CommandContext(dctx, "pgrep", "-f", "fc2").Output(); err == nil {
		t.Errorf("a firecracker process for fc2 is still running: %s", strings.TrimSpace(string(out)))
	}
}

// TestFirecrackerStartRejectsBadInput proves that the session ID and image name
// are validated before either reaches a filesystem path, so a crafted ID or
// image cannot escape the jail base or the images directory. It needs no KVM and
// no root because no VM is ever launched.
func TestFirecrackerStartRejectsBadInput(t *testing.T) {
	base := t.TempDir()
	vms, err := node.NewFirecrackerManager(node.FirecrackerConfig{
		FirecrackerBin: "/bin/true",
		JailerBin:      "/bin/true",
		KernelPath:     filepath.Join(base, "kernel"),
		ImagesDir:      base,
		ChrootBase:     base,
		UID:            65534,
		GID:            65534,
	})
	if err != nil {
		t.Fatalf("NewFirecrackerManager: %v", err)
	}

	cases := []struct {
		name string
		spec node.VMSpec
	}{
		{"session climbs out", node.VMSpec{SessionID: "../escape", Image: "base"}},
		{"session has slash", node.VMSpec{SessionID: "a/b", Image: "base"}},
		{"session empty", node.VMSpec{SessionID: "", Image: "base"}},
		{"image climbs out", node.VMSpec{SessionID: "ok", Image: "../escape"}},
		{"image absolute", node.VMSpec{SessionID: "ok", Image: "/etc/passwd"}},
		{"image has slash", node.VMSpec{SessionID: "ok", Image: "a/b"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := vms.Start(ctx, tc.spec); err == nil {
				t.Fatalf("Start(%+v) = nil error, want a validation error", tc.spec)
			}
		})
	}

	entries, err := os.ReadDir(base)
	if err != nil {
		t.Fatalf("read base dir: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("rejected specs created %d entries under the base dir, want none", len(entries))
	}
}

// TestFirecrackerManagerRejectsRootJail proves a manager refuses a jail that
// would run Firecracker as root: uid or gid zero (or negative) is a
// configuration mistake, not a valid node. It needs neither KVM nor root, so it
// runs even where the boot tests skip.
func TestFirecrackerManagerRejectsRootJail(t *testing.T) {
	base := t.TempDir()
	cfg := node.FirecrackerConfig{
		FirecrackerBin: "/bin/true",
		JailerBin:      "/bin/true",
		KernelPath:     filepath.Join(base, "kernel"),
		ImagesDir:      base,
		ChrootBase:     base,
	}
	cases := []struct {
		name string
		uid  int
		gid  int
	}{
		{"uid zero", 0, 1000},
		{"gid zero", 1000, 0},
		{"uid negative", -1, 1000},
		{"gid negative", 1000, -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg.UID, cfg.GID = tc.uid, tc.gid
			_, err := node.NewFirecrackerManager(cfg)
			if err == nil {
				t.Fatalf("NewFirecrackerManager(uid=%d, gid=%d) = nil error, want it refused", tc.uid, tc.gid)
			}
			msg := strings.ToLower(err.Error())
			if !strings.Contains(msg, "uid") && !strings.Contains(msg, "gid") {
				t.Errorf("error = %q, want it to mention uid or gid", err)
			}
		})
	}
}

// TestFirecrackerVsockDialHandshake covers the host side of Firecracker's
// host-initiated vsock protocol without a VM: CONNECT on a unix socket, then a
// line starting with "OK ". It runs whenever the package is built for Linux.
func TestFirecrackerVsockDialHandshake(t *testing.T) {
	t.Run("accepts OK", func(t *testing.T) {
		sock, srvErr := startFakeVsock(t, "OK 1234\n")
		dial := node.DialFirecrackerVsock(sock, proto.EnvdVsockPort)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := dial(ctx)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = conn.Close() }()

		if _, err := io.WriteString(conn, "ping"); err != nil {
			t.Fatalf("write after handshake: %v", err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatalf("read echo: %v", err)
		}
		if string(buf) != "ping" {
			t.Errorf("echo = %q, want %q", buf, "ping")
		}
		// Close before waiting for the server: its echo loop ends on EOF.
		if err := conn.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		if err := <-srvErr; err != nil {
			t.Errorf("fake vsock server: %v", err)
		}
	})

	t.Run("rejects refusal", func(t *testing.T) {
		sock, _ := startFakeVsock(t, "ERR\n")
		dial := node.DialFirecrackerVsock(sock, proto.EnvdVsockPort)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := dial(ctx); err == nil {
			t.Fatal("dial = nil error, want the refused handshake reported")
		}
	})
}

// startFakeVsock listens on a unix socket, asserts the CONNECT request, writes
// reply, then echoes whatever the client sends. The returned channel carries the
// goroutine's error so the test can fail on an assertion in the server.
func startFakeVsock(t *testing.T, reply string) (string, <-chan error) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "vsock.sock")
	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })

	errc := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			errc <- err
			return
		}
		defer func() { _ = conn.Close() }()
		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		if err != nil {
			errc <- err
			return
		}
		want := "CONNECT " + strconv.Itoa(proto.EnvdVsockPort) + "\n"
		if line != want {
			errc <- errors.New("unexpected CONNECT line: " + strconv.Quote(line))
			return
		}
		if _, err := io.WriteString(conn, reply); err != nil {
			errc <- err
			return
		}
		_, err = io.Copy(conn, br)
		errc <- err
	}()
	return sock, errc
}

// newFCManager builds the real manager from the FC_* environment. It skips,
// naming the missing requirement, in every case where a microVM cannot run.
func newFCManager(t *testing.T) (node.VMManager, node.FirecrackerConfig) {
	t.Helper()
	cfg := fcConfig(t)
	vms, err := node.NewFirecrackerManager(cfg)
	if err != nil {
		t.Fatalf("NewFirecrackerManager: %v", err)
	}
	return vms, cfg
}

func fcConfig(t *testing.T) node.FirecrackerConfig {
	t.Helper()
	if testing.Short() {
		t.Skip("firecracker: skipped by -short")
	}
	if os.Geteuid() != 0 {
		t.Skip("firecracker: the jailer needs root")
	}
	if _, err := os.Stat("/dev/kvm"); err != nil {
		t.Skipf("firecracker: /dev/kvm unavailable: %v", err)
	}
	return node.FirecrackerConfig{
		FirecrackerBin: fcEnv(t, "FC_FIRECRACKER"),
		JailerBin:      fcEnv(t, "FC_JAILER"),
		KernelPath:     fcEnv(t, "FC_KERNEL"),
		ImagesDir:      fcEnv(t, "FC_IMAGES_DIR"),
		ChrootBase:     fcEnv(t, "FC_CHROOT_BASE"),
		UID:            fcEnvInt(t, "FC_UID", 65534),
		GID:            fcEnvInt(t, "FC_GID", 65534),
	}
}

func fcEnv(t *testing.T, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		t.Skipf("firecracker: %s is unset", name)
	}
	return v
}

func fcEnvInt(t *testing.T, name string, def int) int {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		t.Fatalf("firecracker: %s=%q is not an integer: %v", name, v, err)
	}
	return n
}

// execVMFull runs one exec to completion, returning stdout, stderr and the exit
// status, mirroring nodetest's unexported helper.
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
