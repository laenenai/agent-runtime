package envd

import (
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
)

// kernelSource is the interpreter side of the cell protocol. It is compiled in
// rather than read from disk so a sandbox image cannot swap it, and it is
// passed to `python -c`; user code never reaches a command line.
//
//go:embed kernel.py
var kernelSource string

// pythonKernel owns the one persistent interpreter envd runs cells in. Its
// zero value is unusable; newPythonKernel returns one, and the process is
// started lazily on the first cell.
//
// Calls are serialised by mu: a notebook kernel has one namespace and one
// stdin, so two cells running at once would interleave their frames. The lock
// is held across the whole cell, including the timeout kill, which is what
// makes "the kernel is dead" observable by the next caller.
type pythonKernel struct {
	mu     sync.Mutex
	root   string
	python string

	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *os.File
	stderr *os.File
	cells  int

	// procMu guards pid, which interrupt reads without taking mu: a cell holds
	// mu for its whole run, and the point of an interrupt is to reach a running
	// cell.
	procMu sync.Mutex
	pid    int
	// dead is set by interrupt. The next cell (or the interrupted one, when it
	// returns) frees the old process and starts a fresh interpreter, so a
	// killed idle kernel does not hang the following cell on a pipe nobody
	// reads.
	dead atomic.Bool
}

func newPythonKernel(root, python string) *pythonKernel {
	return &pythonKernel{root: root, python: python}
}

// exec runs one cell and streams its output. kernelRestarted reports that the
// interpreter this cell started with no longer exists: it timed out, or it
// exited before finishing the cell. The next call starts a fresh one.
func (k *pythonKernel) exec(ctx context.Context, code string, timeout time.Duration, emit func(proto.OutputFrame)) (proto.ExitInfo, error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	if k.dead.Swap(false) {
		k.stop()
	}
	if k.cmd == nil {
		if err := k.start(ctx); err != nil {
			return proto.ExitInfo{Code: -1}, fmt.Errorf("python: start kernel: %w", err)
		}
	}

	k.cells++
	cell := k.cells
	if _, err := io.WriteString(k.stdin, strconv.Itoa(len(code))+"\n"+code); err != nil {
		// The kernel was already gone when the frame reached it.
		k.stop()
		return proto.ExitInfo{Code: -1, KernelRestarted: true}, nil
	}

	sentinel := []byte("\x00END:" + strconv.Itoa(cell) + ":")
	outCh := make(chan streamResult, 1)
	errCh := make(chan streamResult, 1)
	go func() { outCh <- readCell(k.stdout, "stdout", sentinel, emit) }()
	go func() { errCh <- readCell(k.stderr, "stderr", sentinel, emit) }()

	deadline := time.Now().Add(timeout)
	var out, errs streamResult
	gotOut, gotErrs := false, false
	for !gotOut || !gotErrs {
		timer := time.NewTimer(time.Until(deadline))
		select {
		case out = <-outCh:
			gotOut = true
		case errs = <-errCh:
			gotErrs = true
		case <-timer.C:
			timer.Stop()
			k.stopWhileReading(outCh, errCh, gotOut, gotErrs)
			return proto.ExitInfo{Code: -1, TimedOut: true, KernelRestarted: true}, nil
		case <-ctx.Done():
			timer.Stop()
			k.stopWhileReading(outCh, errCh, gotOut, gotErrs)
			return proto.ExitInfo{Code: -1, KernelRestarted: true}, ctx.Err()
		}
		timer.Stop()
	}

	if out.err != nil || errs.err != nil {
		// EOF before both sentinels: the interpreter exited mid-cell. Its
		// state is gone, so the next cell gets a new kernel rather than a
		// frame that will never be answered.
		k.stop()
		return proto.ExitInfo{Code: -1, KernelRestarted: true}, nil
	}
	return proto.ExitInfo{Code: out.status}, nil
}

// start launches a kernel in its own process group with the workspace as its
// working directory. The environment is minimal for the same reason bash's is:
// envd may run inside sandboxd in development, and an inherited environment
// would hand interpreter code the node's own configuration.
//
// The kernel outlives the request that first needed it, so ctx supplies only
// its values: WithoutCancel keeps the process alive when that request ends,
// and Close or a timed-out cell is what ends it.
func (k *pythonKernel) start(ctx context.Context) error {
	cmd := exec.CommandContext(context.WithoutCancel(ctx), k.python, "-u", "-c", kernelSource) // #nosec G204 -- kernelSource is embedded; user code arrives on stdin.
	cmd.Dir = k.root
	cmd.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + k.root,
		"LANG=C.UTF-8",
		"TMPDIR=/tmp",
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("stdin pipe: %w", err)
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		closeFiles(stdinR, stdinW)
		return fmt.Errorf("stdout pipe: %w", err)
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		closeFiles(stdinR, stdinW, stdoutR, stdoutW)
		return fmt.Errorf("stderr pipe: %w", err)
	}
	cmd.Stdin = stdinR
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW

	if err := cmd.Start(); err != nil {
		closeFiles(stdinR, stdinW, stdoutR, stdoutW, stderrR, stderrW)
		return fmt.Errorf("start: %w", err)
	}
	// The child holds its own copies of these ends; keeping ours open would
	// stop the readers ever seeing EOF.
	closeFiles(stdinR, stdoutW, stderrW)

	k.cmd = cmd
	k.stdin = stdinW
	k.stdout = stdoutR
	k.stderr = stderrR
	k.procMu.Lock()
	k.pid = cmd.Process.Pid
	k.procMu.Unlock()
	return nil
}

// interrupt kills the interpreter's process group without waiting for it. A
// running cell sees EOF and returns KernelRestarted; an idle kernel is marked
// dead and replaced by the next cell.
func (k *pythonKernel) interrupt() {
	k.dead.Store(true)
	k.killGroup()
}

// killGroup kills the kernel's process group, if one is running. It is safe to
// call while a cell holds mu.
func (k *pythonKernel) killGroup() {
	k.procMu.Lock()
	pid := k.pid
	k.procMu.Unlock()
	if pid > 0 {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
}

// stop kills the kernel's process group, reaps it and closes its pipes. A
// kernel that spawned children takes them with it, so nothing keeps running —
// or keeps the pipes open — after the cell that created it has ended.
func (k *pythonKernel) stop() {
	if k.cmd != nil {
		k.killGroup()
		_ = k.cmd.Wait()
	}
	k.closePipes()
}

// stopWhileReading is stop plus a bounded wait for the pumps, so a process
// outside the group cannot hold the output pipes open past the deadline.
func (k *pythonKernel) stopWhileReading(outCh, errCh <-chan streamResult, gotOut, gotErrs bool) {
	stdout, stderr := k.stdout, k.stderr
	k.stop()
	deadline := time.After(2 * time.Second)
	wait := func(ch <-chan streamResult, got bool, f *os.File) {
		if got {
			return
		}
		select {
		case <-ch:
		case <-deadline:
			// The pipe is still held by a process outside the group; closing
			// the read end unblocks the pump, and waiting for it keeps the
			// emit callback from running after this cell returns.
			_ = f.Close()
			<-ch
		}
	}
	wait(outCh, gotOut, stdout)
	wait(errCh, gotErrs, stderr)
}

func (k *pythonKernel) closePipes() {
	if k.stdin != nil {
		_ = k.stdin.Close()
	}
	if k.stdout != nil {
		_ = k.stdout.Close()
	}
	if k.stderr != nil {
		_ = k.stderr.Close()
	}
	k.cmd = nil
	k.stdin = nil
	k.stdout = nil
	k.stderr = nil
	k.procMu.Lock()
	k.pid = 0
	k.procMu.Unlock()
	// A new interpreter numbers its cells from one again, so the counter that
	// the expected sentinel is built from restarts with it.
	k.cells = 0
}

func closeFiles(files ...*os.File) {
	for _, f := range files {
		_ = f.Close()
	}
}

// streamResult is how one pipe ended: a sentinel status, or the read error
// that meant no sentinel arrived.
type streamResult struct {
	status int
	err    error
}

// readCell copies one pipe into output frames until it consumes the sentinel
// for this cell, then returns its status. The sentinel itself is never
// emitted. A pipe that ends first returns the read error.
//
// The tail of the buffer is held back only as long as a sentinel could still
// be split across reads, so normal output is streamed rather than buffered.
func readCell(r io.Reader, stream string, sentinel []byte, emit func(proto.OutputFrame)) streamResult {
	buf := make([]byte, 0, 32*1024)
	chunk := make([]byte, 32*1024)
	// keep is the longest prefix that might be a sentinel still arriving:
	// its bytes, the one status digit and the newline.
	keep := len(sentinel) + 2
	for {
		if i := bytes.Index(buf, sentinel); i >= 0 && len(buf) >= i+keep {
			emitOutput(emit, stream, buf[:i])
			status := 1
			if buf[i+len(sentinel)] == '0' {
				status = 0
			}
			return streamResult{status: status}
		}
		if !bytes.Contains(buf, sentinel) && len(buf) > keep {
			emitOutput(emit, stream, buf[:len(buf)-keep])
			buf = append(buf[:0], buf[len(buf)-keep:]...)
		}

		n, err := r.Read(chunk)
		if n > 0 {
			buf = append(buf, chunk[:n]...)
			continue
		}
		if err != nil {
			// The kernel died mid-cell. Emit what it produced before it went,
			// minus any half-written sentinel, then report the EOF.
			if i := bytes.Index(buf, sentinel); i >= 0 {
				buf = buf[:i]
			}
			emitOutput(emit, stream, buf)
			return streamResult{err: err}
		}
	}
}

func emitOutput(emit func(proto.OutputFrame), stream string, data []byte) {
	if len(data) == 0 || emit == nil {
		return
	}
	emit(proto.OutputFrame{Stream: stream, Data: string(data)})
}
