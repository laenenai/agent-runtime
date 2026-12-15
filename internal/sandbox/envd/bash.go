package envd

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
)

// runBash runs code as `bash -c` with its working directory at root, emitting
// stdout and stderr chunks as they arrive and returning how it ended.
//
// The shell runs in its own process group. On timeout or cancellation the whole
// group gets SIGKILL, so `sleep 300 & wait` — or any process that tries to
// outlive its call — cannot keep running, and cannot hold the output pipes open
// past the deadline. A shell that exits normally takes its group with it for the
// same reason.
func runBash(ctx context.Context, root, code string, timeout time.Duration, track func(int) func(), emit func(proto.OutputFrame)) (proto.ExitInfo, error) {
	// Running caller-supplied code is the entire purpose of envd; the caller
	// is sandboxd, and this process only ever runs inside the sandbox VM.
	cmd := exec.CommandContext(ctx, "bash", "-c", code) // #nosec G204 G702 -- see above.
	cmd.Dir = root
	// Nothing is inherited: in development backends envd runs inside sandboxd,
	// so an inherited environment would hand LLM-written code NATS credentials
	// and the node's own configuration. The four values below are all a
	// workspace shell needs.
	cmd.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + root,
		"LANG=C.UTF-8",
		"TMPDIR=/tmp",
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		return proto.ExitInfo{Code: -1}, fmt.Errorf("bash: stdout pipe: %w", err)
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		return proto.ExitInfo{Code: -1}, fmt.Errorf("bash: stderr pipe: %w", err)
	}
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW

	if err := cmd.Start(); err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
		return proto.ExitInfo{Code: -1}, fmt.Errorf("bash: start: %w", err)
	}
	// The child holds its own copies of the write ends; keeping ours open would
	// stop the readers ever seeing EOF.
	_ = stdoutW.Close()
	_ = stderrW.Close()

	if track != nil {
		defer track(cmd.Process.Pid)()
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go pump(&wg, stdoutR, "stdout", emit)
	go pump(&wg, stderrR, "stderr", emit)

	waitCh := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(waitCh)
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	exit := proto.ExitInfo{Code: -1}
	select {
	case <-waitCh:
		// The shell is gone; anything it left behind belongs to this call.
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	case <-timer.C:
		exit.TimedOut = true
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-waitCh
	case <-ctx.Done():
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-waitCh
		drain(&wg, stdoutR, stderrR)
		return proto.ExitInfo{Code: -1}, ctx.Err()
	}

	drain(&wg, stdoutR, stderrR)

	if !exit.TimedOut && cmd.ProcessState != nil {
		exit.Code = cmd.ProcessState.ExitCode()
	}
	return exit, nil
}

// pump copies one stream into frames until EOF or an error.
func pump(wg *sync.WaitGroup, r io.Reader, stream string, emit func(proto.OutputFrame)) {
	defer wg.Done()
	buf := make([]byte, 32*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			emit(proto.OutputFrame{Stream: stream, Data: string(buf[:n])})
		}
		if err != nil {
			return
		}
	}
}

// drain waits for both pumps, forcibly closing the pipes if a process outside
// the group (setsid, a daemonised grandchild) is still holding a write end.
func drain(wg *sync.WaitGroup, readers ...io.Closer) {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		for _, r := range readers {
			_ = r.Close()
		}
		<-done
	}
	for _, r := range readers {
		_ = r.Close()
	}
}
