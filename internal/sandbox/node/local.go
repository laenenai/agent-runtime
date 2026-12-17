package node

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/envd"
)

// LocalManager runs envd in-process on a unix socket per session, with a
// directory as the workspace.
//
// It is insecure by construction — a command runs on the host kernel with the
// daemon's privileges and the host's network — and exists only to develop and
// test the NATS command protocol without KVM or a container runtime. Nothing
// that needs isolation may use it.
type LocalManager struct {
	baseDir string
}

// NewLocalManager returns a backend that keeps one workspace directory per
// session below baseDir.
func NewLocalManager(baseDir string) VMManager { return &LocalManager{baseDir: baseDir} }

// Backend returns the backend name used in sandbox spans and metrics.
func (m *LocalManager) Backend() string { return "local" }

// Start creates a workspace and an in-process envd for spec.SessionID.
func (m *LocalManager) Start(ctx context.Context, spec VMSpec) (VM, error) {
	if !natsx.ValidID(spec.SessionID) {
		// The session ID names a directory, so an unchecked one could climb
		// out of baseDir.
		return nil, fmt.Errorf("local backend: session id: %w", natsx.ErrInvalidID)
	}
	workspace := filepath.Join(m.baseDir, spec.SessionID)
	if err := os.MkdirAll(workspace, 0o750); err != nil {
		return nil, fmt.Errorf("local backend: create workspace: %w", err)
	}

	// The socket cannot live in the workspace: sun_path is limited to about
	// 104 bytes on darwin, and a test-shaped directory under a temp root
	// overruns it. A short-lived directory in the system temp dir has room.
	sockDir, err := os.MkdirTemp("", "sandboxd-envd-")
	if err != nil {
		return nil, fmt.Errorf("local backend: create socket dir: %w", err)
	}
	sock := filepath.Join(sockDir, "envd.sock")

	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "unix", sock)
	if err != nil {
		_ = os.RemoveAll(sockDir)
		return nil, fmt.Errorf("local backend: listen: %w", err)
	}

	vm := &localVM{
		workspace: workspace,
		sockDir:   sockDir,
		listener:  l,
		done:      make(chan struct{}),
		client: envd.NewClient(func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}),
	}
	srv := envd.New(envd.Config{Root: workspace})
	vm.srv = srv
	go func() {
		defer close(vm.done)
		if err := srv.Serve(l); err != nil {
			slog.Warn("local backend: envd stopped", "session", spec.SessionID, "error", err)
		}
	}()
	return vm, nil
}

type localVM struct {
	workspace string
	sockDir   string
	listener  net.Listener
	srv       *envd.Server
	client    *envd.Client
	done      chan struct{}

	once sync.Once
	err  error
}

func (v *localVM) Envd() *envd.Client { return v.client }

// Destroy closes the listener, stops the envd server (which ends the session's
// persistent python kernel), waits for the server goroutine to return and
// removes the workspace and socket directories. Repeating it returns the same
// result.
func (v *localVM) Destroy(ctx context.Context) error {
	v.once.Do(func() {
		_ = v.listener.Close()
		select {
		case <-v.done:
		case <-ctx.Done():
			v.err = ctx.Err()
		}
		if err := v.srv.Close(); err != nil && v.err == nil {
			v.err = err
		}
		if err := os.RemoveAll(v.sockDir); err != nil && v.err == nil {
			v.err = err
		}
		if err := os.RemoveAll(v.workspace); err != nil && v.err == nil {
			v.err = err
		}
	})
	return v.err
}
