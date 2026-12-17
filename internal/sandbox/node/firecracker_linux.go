package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/envd"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
)

const (
	// defaultImage is the image a spec that names none gets.
	defaultImage = "base"

	// defaultVCPU, defaultMemMiB and defaultWorkspaceMiB fill in a spec that
	// leaves the limits at zero.
	defaultVCPU         = 2
	defaultMemMiB       = 2048
	defaultWorkspaceMiB = 4096

	// guestVsockCID is fixed per VM: each microVM has its own vsock device, so
	// two VMs on one host may share it.
	guestVsockCID = 3

	// readyTimeout is how long envd may take to answer List after boot.
	readyTimeout = 10 * time.Second

	// stopTimeout bounds how long Destroy waits for SIGTERM before SIGKILLing
	// the Firecracker process.
	stopTimeout = 10 * time.Second
)

// bootArgs is the guest kernel command line. root=/dev/vda ro is not optional:
// the plan's list omitted it, but without a root device and a read-only mount
// the kernel has nothing to exec init from and panics.
const bootArgs = "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda ro init=/sbin/envd-init"

// errInvalidImageName reports an image name that is not a single safe path
// element, so it can never climb out of ImagesDir.
var errInvalidImageName = errors.New("invalid image name")

// imageNameRE accepts one path element: alphanumeric first, then letters,
// digits, dot, underscore or hyphen. Slashes, leading dots and ".." are refused.
var imageNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// NewFirecrackerManager returns a backend that boots one jailed microVM per
// session. It only checks that the configuration is complete; missing binaries
// or images surface from Start, where the error can name the path.
func NewFirecrackerManager(cfg FirecrackerConfig) (VMManager, error) {
	for _, required := range []struct {
		name  string
		value string
	}{
		{"FirecrackerBin", cfg.FirecrackerBin},
		{"JailerBin", cfg.JailerBin},
		{"KernelPath", cfg.KernelPath},
		{"ImagesDir", cfg.ImagesDir},
		{"ChrootBase", cfg.ChrootBase},
	} {
		if required.value == "" {
			return nil, fmt.Errorf("firecracker backend: %s is required", required.name)
		}
	}
	// The jailer drops to UID/GID before exec'ing Firecracker. Root there would
	// make the jail meaningless, so a zero or negative id is refused rather than
	// silently running the sandbox with the node's own privileges.
	if cfg.UID <= 0 {
		return nil, fmt.Errorf("firecracker backend: uid must be positive, got %d: Firecracker must not run as root in its jail", cfg.UID)
	}
	if cfg.GID <= 0 {
		return nil, fmt.Errorf("firecracker backend: gid must be positive, got %d: Firecracker must not run as root in its jail", cfg.GID)
	}
	return &firecrackerManager{cfg: cfg}, nil
}

// Backend returns the backend name used in sandbox spans and metrics.
func (m *firecrackerManager) Backend() string { return "firecracker" }

type firecrackerManager struct {
	cfg FirecrackerConfig
}

// Start boots one jailed Firecracker microVM for spec and returns once envd
// answers over vsock.
func (m *firecrackerManager) Start(ctx context.Context, spec VMSpec) (VM, error) {
	if !natsx.ValidID(spec.SessionID) {
		// The session ID names the jail directory and the config file.
		return nil, fmt.Errorf("firecracker backend: session id: %w", natsx.ErrInvalidID)
	}
	image := spec.Image
	if image == "" {
		image = defaultImage
	}
	if !imageNameRE.MatchString(image) {
		// The image segment names a file below ImagesDir.
		return nil, fmt.Errorf("firecracker backend: image: %w", errInvalidImageName)
	}

	vcpu := spec.VCPU
	if vcpu <= 0 {
		vcpu = defaultVCPU
	}
	memMiB := spec.MemMiB
	if memMiB <= 0 {
		memMiB = defaultMemMiB
	}
	workspaceMiB := spec.WorkspaceMiB
	if workspaceMiB <= 0 {
		workspaceMiB = defaultWorkspaceMiB
	}

	rootfs := filepath.Join(m.cfg.ImagesDir, image+".ext4")
	if _, err := os.Stat(rootfs); err != nil {
		return nil, fmt.Errorf("firecracker backend: root filesystem: %w", err)
	}

	chroot, err := m.prepareChroot(spec.SessionID)
	if err != nil {
		return nil, err
	}
	configName, err := m.prepareFiles(ctx, chroot, spec.SessionID, rootfs, vcpu, memMiB, workspaceMiB)
	if err != nil {
		_ = os.RemoveAll(chroot)
		return nil, err
	}
	return m.launch(ctx, chroot, spec.SessionID, configName)
}

// prepareChroot creates an empty jail root, replacing anything a crashed earlier
// session left behind. The path is the one the jailer builds:
// <ChrootBase>/<firecracker-binary-name>/<session>/root.
func (m *firecrackerManager) prepareChroot(sessionID string) (string, error) {
	if err := os.MkdirAll(m.cfg.ChrootBase, 0o750); err != nil {
		return "", fmt.Errorf("firecracker backend: create jail base: %w", err)
	}
	base, err := filepath.EvalSymlinks(m.cfg.ChrootBase)
	if err != nil {
		return "", fmt.Errorf("firecracker backend: resolve jail base: %w", err)
	}
	chroot := filepath.Join(base, filepath.Base(m.cfg.FirecrackerBin), sessionID, "root")
	if err := os.RemoveAll(chroot); err != nil {
		return "", fmt.Errorf("firecracker backend: clear stale jail: %w", err)
	}
	if err := os.MkdirAll(chroot, 0o750); err != nil {
		return "", fmt.Errorf("firecracker backend: create jail: %w", err)
	}
	return chroot, nil
}

// prepareFiles lays out everything Firecracker reads after it is chrooted: the
// kernel, the read-only root filesystem, a fresh workspace drive and the JSON
// configuration. All paths in the configuration and on the command line are
// relative, because the process runs with the jail as its root.
func (m *firecrackerManager) prepareFiles(ctx context.Context, chroot, sessionID, rootfs string, vcpu, memMiB, workspaceMiB int) (string, error) {
	if err := linkOrCopy(m.cfg.KernelPath, filepath.Join(chroot, "kernel"), 0o444); err != nil {
		return "", fmt.Errorf("firecracker backend: stage kernel: %w", err)
	}
	if err := linkOrCopy(rootfs, filepath.Join(chroot, "rootfs.ext4"), 0o444); err != nil {
		return "", fmt.Errorf("firecracker backend: stage root filesystem: %w", err)
	}
	if err := createWorkspace(ctx, filepath.Join(chroot, "workspace.ext4"), workspaceMiB); err != nil {
		return "", fmt.Errorf("firecracker backend: workspace: %w", err)
	}

	config := map[string]any{
		"boot-source": map[string]any{
			"kernel_image_path": "kernel",
			"boot_args":         bootArgs,
		},
		"drives": []map[string]any{
			{
				"drive_id":       "rootfs",
				"path_on_host":   "rootfs.ext4",
				"is_root_device": true,
				"is_read_only":   true,
			},
			{
				"drive_id":       "workspace",
				"path_on_host":   "workspace.ext4",
				"is_root_device": false,
				"is_read_only":   false,
			},
		},
		"machine-config": map[string]any{
			"vcpu_count":   vcpu,
			"mem_size_mib": memMiB,
		},
		"vsock": map[string]any{
			"guest_cid": guestVsockCID,
			"uds_path":  "vsock.sock",
		},
	}
	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return "", fmt.Errorf("firecracker backend: encode config: %w", err)
	}
	configName := sessionID + ".json"
	if err := os.WriteFile(filepath.Join(chroot, configName), data, 0o600); err != nil {
		return "", fmt.Errorf("firecracker backend: write config: %w", err)
	}

	// The jailer runs Firecracker as UID/GID. The two files it writes go to
	// that user; the kernel and root filesystem are only read, and stay as the
	// pinned, world-readable artifacts they are (a hard link must not have its
	// ownership changed, or the shared image would change under other nodes).
	if err := handJailTo(chroot, configName, m.cfg.UID, m.cfg.GID); err != nil {
		return "", fmt.Errorf("firecracker backend: hand jail to uid %d: %w", m.cfg.UID, err)
	}
	return configName, nil
}

// launch starts the jailer (which execs Firecracker in place) and waits until
// envd answers a List over vsock.
func (m *firecrackerManager) launch(ctx context.Context, chroot, sessionID, configName string) (VM, error) {
	uds := filepath.Join(chroot, "vsock.sock")
	client := envd.NewClient(DialFirecrackerVsock(uds, proto.EnvdVsockPort))
	logPath := filepath.Join(chroot, "firecracker.log")

	// #nosec G304 -- logPath is inside the jail this process just created.
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		_ = os.RemoveAll(chroot)
		return nil, fmt.Errorf("firecracker backend: open log: %w", err)
	}

	args := []string{
		"--id", sessionID,
		"--exec-file", m.cfg.FirecrackerBin,
		"--uid", strconv.Itoa(m.cfg.UID),
		"--gid", strconv.Itoa(m.cfg.GID),
		"--chroot-base-dir", m.cfg.ChrootBase,
		"--",
		"--config-file", configName,
	}
	// The jailer, paths and IDs all come from the operator's configuration, not
	// from a request. The context is WithoutCancel because the VM must outlive
	// the Start call that launched it; Destroy ends it.
	cmd := exec.CommandContext(context.WithoutCancel(ctx), m.cfg.JailerBin, args...) // #nosec G204 -- see above.
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		_ = os.RemoveAll(chroot)
		return nil, fmt.Errorf("firecracker backend: start jailer: %w", err)
	}
	// Firecracker has inherited the descriptor; the parent copy is not needed.
	_ = logFile.Close()

	vm := &firecrackerVM{
		chroot:  chroot,
		client:  client,
		cmd:     cmd,
		logPath: logPath,
		exited:  make(chan struct{}),
	}
	go func() {
		vm.waitErr = cmd.Wait()
		close(vm.exited)
	}()

	deadline := time.Now().Add(readyTimeout)
	for {
		select {
		case <-vm.exited:
			tail := vm.logTail()
			destroyVM(ctx, vm)
			return nil, fmt.Errorf("firecracker backend: VM exited before envd was ready: %w%s", vm.waitErr, tail)
		default:
		}

		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, err := client.List(rctx, "")
		cancel()
		if err == nil {
			return vm, nil
		}
		if time.Now().After(deadline) {
			destroyVM(ctx, vm)
			return nil, fmt.Errorf("firecracker backend: envd not ready after %s: %w", readyTimeout, err)
		}
		select {
		case <-ctx.Done():
			destroyVM(ctx, vm)
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// destroyVM tears a half-started VM down with a bounded context of its own: the
// caller's context may already be cancelled, and a failed Start must not leave a
// process or a jail behind.
func destroyVM(ctx context.Context, vm *firecrackerVM) {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopTimeout+5*time.Second)
	defer cancel()
	_ = vm.Destroy(dctx)
}

type firecrackerVM struct {
	chroot  string
	client  *envd.Client
	cmd     *exec.Cmd
	logPath string
	exited  chan struct{}
	waitErr error

	once sync.Once
	err  error
}

func (v *firecrackerVM) Envd() *envd.Client { return v.client }

// Destroy stops Firecracker, waits for it to exit and removes the jail
// directory. Repeating it returns the same result.
func (v *firecrackerVM) Destroy(ctx context.Context) error {
	v.once.Do(func() { v.err = v.destroy(ctx) })
	return v.err
}

func (v *firecrackerVM) destroy(ctx context.Context) error {
	var errs []error
	if v.cmd != nil && v.cmd.Process != nil {
		select {
		case <-v.exited:
		default:
			_ = v.cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-v.exited:
			case <-time.After(stopTimeout):
				_ = v.cmd.Process.Kill()
				<-v.exited
			case <-ctx.Done():
				_ = v.cmd.Process.Kill()
				<-v.exited
				errs = append(errs, ctx.Err())
			}
		}
	}
	if err := os.RemoveAll(v.chroot); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// logTail returns the end of Firecracker's own log for an error message. The
// log holds paths and boot noise, never sandbox content.
func (v *firecrackerVM) logTail() string {
	const maxTail = 2048
	f, err := os.Open(v.logPath)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return ""
	}
	off := info.Size() - maxTail
	if off < 0 {
		off = 0
	}
	buf := make([]byte, maxTail)
	n, _ := f.ReadAt(buf, off)
	tail := strings.TrimSpace(string(buf[:n]))
	if tail == "" {
		return ""
	}
	return ": " + tail
}

// createWorkspace makes a sparse WorkspaceMiB file and formats it with ext4. The
// guest kernel mounts it read-write as /dev/vdb; nothing else writes it.
func createWorkspace(ctx context.Context, path string, mib int) error {
	// #nosec G304 -- path is inside the jail this process just created.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create file: %w", err)
	}
	if err := f.Truncate(int64(mib) << 20); err != nil {
		_ = f.Close()
		return fmt.Errorf("size file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close file: %w", err)
	}
	out, err := exec.CommandContext(ctx, "mkfs.ext4", "-q", "-F", "-E", "nodiscard", path).CombinedOutput() // #nosec G204 -- path is inside the jail we created.
	if err != nil {
		return fmt.Errorf("mkfs.ext4: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// linkOrCopy stages a read-only artifact inside the jail, preferring a hard link
// so the pinned kernel and image are shared between sessions and falling back to
// a copy when they live on different filesystems. The result must be readable by
// the jail's user without changing the source inode, so the source has to be
// world-readable; the pin scripts create it that way.
func linkOrCopy(src, dst string, mode fs.FileMode) error {
	// #nosec G304 -- both paths are chosen by this package, not by a request.
	info, err := os.Stat(src)
	if err != nil {
		return fmt.Errorf("stat %s: %w", filepath.Base(src), err)
	}
	if info.Mode().Perm()&0o444 != 0o444 {
		return fmt.Errorf("%s is not world-readable", filepath.Base(src))
	}
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	// #nosec G304 -- see above.
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open %s: %w", filepath.Base(src), err)
	}
	defer func() { _ = in.Close() }()
	// #nosec G304 -- dst is inside the jail this package created.
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("create %s: %w", filepath.Base(dst), err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return fmt.Errorf("copy %s: %w", filepath.Base(dst), err)
	}
	return out.Close()
}

// handJailTo gives the jail root and the two files Firecracker writes to the
// configured UID/GID. It deliberately does not touch the staged kernel and root
// filesystem: those may be hard links to the node's pinned artifacts, and
// chowning a hard link would change the artifact for every session.
func handJailTo(chroot, configName string, uid, gid int) error {
	if err := os.Chown(chroot, uid, gid); err != nil {
		return err
	}
	// #nosec G302 -- the jail user must traverse the jail and create vsock.sock in it.
	if err := os.Chmod(chroot, 0o750); err != nil {
		return err
	}
	for _, name := range []string{"workspace.ext4", configName} {
		p := filepath.Join(chroot, name)
		if err := os.Chown(p, uid, gid); err != nil {
			return err
		}
		if err := os.Chmod(p, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// The backend and its VM satisfy the package's interfaces.
var (
	_ VMManager = (*firecrackerManager)(nil)
	_ VM        = (*firecrackerVM)(nil)
)
