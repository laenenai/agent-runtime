package node_test

import (
	"context"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/sandbox/node"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
)

// TestLocalDestroyStopsKernel proves destroying a local session ends the
// persistent python kernel too. The kernel outlives individual exec calls by
// design, so without closing the envd server a destroyed session would leave a
// python3 process running on the host.
func TestLocalDestroyStopsKernel(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is not installed")
	}
	vms := node.NewLocalManager(t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	vm, err := vms.Start(ctx, node.VMSpec{SessionID: "s1", Tenant: "t1", Image: "base"})
	must(t, err)

	var out string
	_, err = vm.Envd().Exec(ctx, proto.ExecRequest{Lang: "python", Code: "import os; print(os.getpid())"}, func(f proto.OutputFrame) {
		if f.Stream == "stdout" {
			out += f.Data
		}
	})
	must(t, err)
	pid, err := strconv.Atoi(strings.TrimSpace(out))
	must(t, err)

	must(t, vm.Destroy(ctx))

	deadline := time.Now().Add(2 * time.Second)
	for {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("python kernel %d outlived its session (kill: %v)", pid, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
