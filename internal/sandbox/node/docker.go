package node

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/envd"
)

const (
	// dockerDefaultImage is the image a spec that names none gets.
	dockerDefaultImage = "base"

	// dockerDefaultVCPU and dockerDefaultMemMiB fill in a spec that leaves the
	// limits at zero.
	dockerDefaultVCPU   = 2
	dockerDefaultMemMiB = 2048

	// dockerReadyTimeout is how long envd may take to answer List after the
	// container starts.
	dockerReadyTimeout = 10 * time.Second

	// dockerStopTimeout bounds how long Destroy waits while removing a
	// container and its volume.
	dockerStopTimeout = 10 * time.Second

	// dockerStaleTimeout bounds the startup sweep for containers a previous
	// sandboxd process left behind.
	dockerStaleTimeout = 30 * time.Second

	// execConnCloseTimeout bounds how long closing one envd connection waits
	// for its `docker exec` process to exit.
	execConnCloseTimeout = 5 * time.Second

	// sessionLabel is the label every sandbox container carries. It is what the
	// startup sweep and the tests use to find containers by session.
	sessionLabel = "agent-runtime.session"
	// nodeLabel scopes every container to the sandboxd node that owns it. One
	// Docker host can run several nodes (tests next to a dev stack), and a
	// node's startup sweep must never touch another node's sandboxes.
	nodeLabel = "agent-runtime.node"

	// The container's fixed paths and identity. The workspace is a named
	// volume, and envd listens on a tmpfs so the read-only root needs no
	// writable directory.
	dockerWorkspace  = "/workspace"
	dockerEnvdSocket = "/run/envd/envd.sock"
	dockerEnvdBin    = "/usr/local/bin/envd"
	dockerUser       = "1000:1000"
)

// errInvalidDockerImage reports an image name that is not a single safe
// reference component, so it cannot be mistaken for a Docker flag.
var errInvalidDockerImage = errors.New("invalid image name")

// dockerImageRE accepts one image component: alphanumeric first, then letters,
// digits, dot, underscore or hyphen. It deliberately excludes a leading dash,
// which Docker would parse as a flag, and slashes, which would address another
// repository. The Firecracker backend applies the same rule to the name of its
// root filesystem; the rule is repeated here because this file builds on every
// platform while that backend only builds on Linux.
var dockerImageRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// DockerConfig configures the Docker backend. DockerBin defaults to "docker" and
// ImagePrefix to "agent-sandbox-"; the image for a spec is
// <ImagePrefix><Image>:dev.
type DockerConfig struct {
	// NodeID is this sandboxd's node ID. It is required: it names and labels
	// every container and volume, and scopes the startup sweep.
	NodeID      string
	DockerBin   string
	ImagePrefix string
}

// DockerContainerName is the container name of a node's sandbox session.
func DockerContainerName(nodeID, sessionID string) string {
	return "ar-" + nodeID + "-" + sessionID
}

// DockerVolumeName is the workspace volume of a node's sandbox session.
func DockerVolumeName(nodeID, sessionID string) string {
	return "ws-" + nodeID + "-" + sessionID
}

// NewDockerManager returns a backend that runs one container per session.
//
// It also removes any sandbox container a previous sandboxd process left behind:
// the label is the only durable record of them, and a restarted node must not
// accumulate containers whose session is no longer claimed.
func NewDockerManager(cfg DockerConfig) (VMManager, error) {
	if !natsx.ValidID(cfg.NodeID) {
		return nil, fmt.Errorf("docker backend: node id: %w", natsx.ErrInvalidID)
	}
	if cfg.DockerBin == "" {
		cfg.DockerBin = "docker"
	}
	if cfg.ImagePrefix == "" {
		cfg.ImagePrefix = "agent-sandbox-"
	}

	ctx, cancel := context.WithTimeout(context.Background(), dockerStaleTimeout)
	defer cancel()
	if err := removeStaleContainers(ctx, cfg.DockerBin, cfg.NodeID); err != nil {
		return nil, err
	}
	return &dockerManager{cfg: cfg}, nil
}

// Backend returns the backend name used in sandbox spans and metrics.
func (m *dockerManager) Backend() string { return "docker" }

type dockerManager struct {
	cfg DockerConfig
}

// Start runs one container for spec and returns once envd answers over the
// docker-exec transport.
func (m *dockerManager) Start(ctx context.Context, spec VMSpec) (VM, error) {
	if !natsx.ValidID(spec.SessionID) {
		// The session ID names the container, its label value and its volume.
		return nil, fmt.Errorf("docker backend: session id: %w", natsx.ErrInvalidID)
	}
	image := spec.Image
	if image == "" {
		image = dockerDefaultImage
	}
	if !dockerImageRE.MatchString(image) {
		// The image names what Docker runs; a leading dash would be a flag.
		return nil, fmt.Errorf("docker backend: image: %w", errInvalidDockerImage)
	}

	vcpu := spec.VCPU
	if vcpu <= 0 {
		vcpu = dockerDefaultVCPU
	}
	memMiB := spec.MemMiB
	if memMiB <= 0 {
		memMiB = dockerDefaultMemMiB
	}

	vm := &dockerVM{
		cfg:    m.cfg,
		name:   DockerContainerName(m.cfg.NodeID, spec.SessionID),
		volume: DockerVolumeName(m.cfg.NodeID, spec.SessionID),
	}
	vm.client = envd.NewClient(vm.dial)

	imageRef := m.cfg.ImagePrefix + image + ":dev"
	args := []string{
		"run", "-d",
		"--name", vm.name,
		"--network", "none",
		"--read-only",
		"--tmpfs", "/tmp:size=256m",
		"--tmpfs", "/run/envd:size=1m",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", "256",
		"--memory", strconv.Itoa(memMiB) + "m",
		"--cpus", strconv.Itoa(vcpu),
		"--user", dockerUser,
		"-v", vm.volume + ":" + dockerWorkspace,
		"--label", sessionLabel + "=" + spec.SessionID,
		"--label", nodeLabel + "=" + m.cfg.NodeID,
		"--entrypoint", dockerEnvdBin,
		imageRef,
		"--unix", dockerEnvdSocket,
		"--root", dockerWorkspace,
	}
	// Every argument above is either a constant of this package or has passed
	// natsx.ValidID / dockerImageRE, so Docker never sees a flag built from a
	// request.
	cmd := exec.CommandContext(ctx, m.cfg.DockerBin, args...) // #nosec G204 -- see above.
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if _, err := cmd.Output(); err != nil {
		// `docker run` creates the container (and the volume already exists)
		// before the process fails to start. Remove both, or every retry for
		// this session fails on the container name.
		destroyDockerVM(ctx, vm)
		return nil, fmt.Errorf("docker backend: start container: %w%s", err, commandError(stderr.Bytes()))
	}

	if err := vm.waitReady(ctx); err != nil {
		destroyDockerVM(ctx, vm)
		return nil, err
	}
	return vm, nil
}

// waitReady polls List until envd answers or the boot deadline passes.
func (v *dockerVM) waitReady(ctx context.Context) error {
	deadline := time.Now().Add(dockerReadyTimeout)
	for {
		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, err := v.client.List(rctx, "")
		cancel()
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("docker backend: envd not ready after %s: %w", dockerReadyTimeout, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// destroyDockerVM tears a half-started container down with a bounded context of
// its own: the caller's context may already be cancelled, and a failed Start
// must not leave a container or a volume behind.
func destroyDockerVM(ctx context.Context, vm *dockerVM) {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dockerStopTimeout+5*time.Second)
	defer cancel()
	_ = vm.Destroy(dctx)
}

type dockerVM struct {
	cfg    DockerConfig
	name   string
	volume string

	client *envd.Client

	once sync.Once
	err  error
}

func (v *dockerVM) Envd() *envd.Client { return v.client }

// Destroy removes the container and the session's workspace volume. Repeating it
// returns the same result; a container or volume that is already gone is not an
// error, because a crashed earlier attempt may have removed one of them.
func (v *dockerVM) Destroy(ctx context.Context) error {
	v.once.Do(func() { v.err = v.destroy(ctx) })
	return v.err
}

func (v *dockerVM) destroy(ctx context.Context) error {
	var errs []error
	// #nosec G204 -- the container and volume names are built from a session ID
	// that passed natsx.ValidID in Start.
	if out, err := exec.CommandContext(ctx, v.cfg.DockerBin, "rm", "-f", v.name).CombinedOutput(); err != nil && !dockerNotFound(out) {
		errs = append(errs, fmt.Errorf("docker backend: remove container: %w", err))
	}
	// #nosec G204 -- see above.
	if out, err := exec.CommandContext(ctx, v.cfg.DockerBin, "volume", "rm", v.volume).CombinedOutput(); err != nil && !dockerNotFound(out) {
		errs = append(errs, fmt.Errorf("docker backend: remove volume: %w", err))
	}
	return errors.Join(errs...)
}

// dial opens one envd connection as a `docker exec` process and wraps the
// process's stdin and stdout as a net.Conn. It is the Docker analogue of a vsock
// connection: every request gets its own process. The context is the request's,
// so a cancelled request kills the process rather than leaving it blocked on
// stdin.
func (v *dockerVM) dial(ctx context.Context) (net.Conn, error) {
	cmd := exec.CommandContext(ctx, v.cfg.DockerBin, "exec", "-i", v.name, dockerEnvdBin, "--connect", dockerEnvdSocket) // #nosec G204 -- every argument is a constant or a validated session ID.
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("docker backend: exec stdin: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("docker backend: exec stdout: %w", err)
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, fmt.Errorf("docker backend: start exec: %w", err)
	}

	conn := &execConn{
		cmd:  cmd,
		in:   stdin,
		out:  stdout,
		done: make(chan struct{}),
	}
	go func() {
		_ = cmd.Wait()
		close(conn.done)
	}()
	return conn, nil
}

// execConn is a net.Conn over one `docker exec` process. Deadlines are a no-op:
// the transport's reads and writes are bounded by the caller's context, which
// kills the process and closes the pipes.
type execConn struct {
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  io.ReadCloser
	done chan struct{}

	once sync.Once
}

func (c *execConn) Read(p []byte) (int, error)  { return c.out.Read(p) }
func (c *execConn) Write(p []byte) (int, error) { return c.in.Write(p) }

// Close ends the relay. Closing stdin is what makes envd --connect exit; the
// process is killed if it does not, so a broken connection cannot leak a
// container exec.
func (c *execConn) Close() error {
	c.once.Do(func() {
		_ = c.in.Close()
		select {
		case <-c.done:
		case <-time.After(execConnCloseTimeout):
			if c.cmd.Process != nil {
				_ = c.cmd.Process.Kill()
			}
			<-c.done
		}
		_ = c.out.Close()
	})
	return nil
}

func (c *execConn) LocalAddr() net.Addr              { return dockerAddr("local") }
func (c *execConn) RemoteAddr() net.Addr             { return dockerAddr("docker") }
func (c *execConn) SetDeadline(time.Time) error      { return nil }
func (c *execConn) SetReadDeadline(time.Time) error  { return nil }
func (c *execConn) SetWriteDeadline(time.Time) error { return nil }

type dockerAddr string

func (a dockerAddr) Network() string { return "docker" }
func (a dockerAddr) String() string  { return string(a) }

// commandError returns Docker's stderr for an error message. Docker's output
// names the failure (a missing image, a port in use); it never carries sandbox
// content.
func commandError(out []byte) string {
	s := strings.TrimSpace(string(out))
	if s == "" {
		return ""
	}
	return ": " + s
}

// removeStaleContainers removes every sandbox container this node left behind.
// A node that restarts after a crash must not keep serving sessions it no
// longer claims. Only containers labelled with this node's ID are touched.
func removeStaleContainers(ctx context.Context, bin, nodeID string) error {
	// #nosec G204 -- nodeID passed natsx.ValidID in NewDockerManager.
	out, err := exec.CommandContext(ctx, bin, "ps", "-a", "--filter", "label="+nodeLabel+"="+nodeID, "-q").Output()
	if err != nil {
		return fmt.Errorf("docker backend: list stale containers: %w", err)
	}
	ids := strings.Fields(string(out))
	if len(ids) == 0 {
		return nil
	}
	args := append([]string{"rm", "-f"}, ids...)
	// #nosec G204 -- ids are container IDs printed by `docker ps` itself.
	if out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("docker backend: remove stale containers: %w%s", err, commandError(out))
	}
	return nil
}

// dockerNotFound reports Docker's "already gone" messages, which Destroy treats
// as success so it stays idempotent.
func dockerNotFound(out []byte) bool {
	s := string(out)
	return strings.Contains(s, "No such container") || strings.Contains(s, "No such volume")
}

// The backend and its VM satisfy the package's interfaces.
var (
	_ VMManager = (*dockerManager)(nil)
	_ VM        = (*dockerVM)(nil)
)
