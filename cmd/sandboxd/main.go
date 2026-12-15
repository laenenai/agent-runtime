// Command sandboxd is the per-node sandbox daemon. It claims sessions from
// the SANDBOX_SESSIONS work queue, runs one VM per session through the
// configured backend and serves that session's commands over NATS.
//
// The default backend is Firecracker. The Docker and local backends are
// development-grade and require --allow-dev-backends; local additionally
// requires --insecure-local because it runs envd on the host with no isolation.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/sandbox/node"
)

func main() {
	if err := run(); err != nil {
		slog.Error("sandboxd: exit", "error", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		nodeID        = flag.String("node-id", "", "unique node identifier, e.g. sandbox-01")
		natsURL       = flag.String("nats-url", nats.DefaultURL, "NATS server URL")
		natsCreds     = flag.String("nats-creds", "", "path to this node's NATS credentials file")
		capacity      = flag.Int("capacity", 4, "maximum number of concurrent sandbox sessions")
		backend       = flag.String("backend", "firecracker", "VM backend: firecracker, docker or local")
		allowDev      = flag.Bool("allow-dev-backends", false, "allow the docker and local backends, whose isolation is development-grade")
		insecureLocal = flag.Bool("insecure-local", false, "allow --backend=local, which runs envd on the host")

		fcFirecracker = flag.String("fc-firecracker", "", "path to the Firecracker binary")
		fcJailer      = flag.String("fc-jailer", "", "path to the jailer binary")
		fcKernel      = flag.String("fc-kernel", "", "path to the guest kernel")
		fcImagesDir   = flag.String("fc-images-dir", "", "directory holding <image>.ext4 root filesystems")
		fcChrootBase  = flag.String("fc-chroot-base", "/srv/jailer", "base directory for Firecracker jails")
		fcUID         = flag.Int("fc-uid", 0, "uid the jailed Firecracker process drops to (required)")
		fcGID         = flag.Int("fc-gid", 0, "gid the jailed Firecracker process drops to (required)")
	)
	flag.Parse()

	if *nodeID == "" {
		return errors.New("sandboxd: --node-id is required")
	}

	fc := node.FirecrackerConfig{
		FirecrackerBin: *fcFirecracker,
		JailerBin:      *fcJailer,
		KernelPath:     *fcKernel,
		ImagesDir:      *fcImagesDir,
		ChrootBase:     *fcChrootBase,
		UID:            *fcUID,
		GID:            *fcGID,
	}
	vms, cleanup, err := newVMManager(*backend, *nodeID, *allowDev, *insecureLocal, fc)
	if err != nil {
		return err
	}
	defer cleanup()

	opts := []nats.Option{
		nats.Name("sandboxd-" + *nodeID),
		nats.Timeout(10 * time.Second),
		nats.MaxReconnects(-1),
	}
	if *natsCreds != "" {
		opts = append(opts, nats.UserCredentials(*natsCreds))
	}
	nc, err := nats.Connect(*natsURL, opts...)
	if err != nil {
		return fmt.Errorf("sandboxd: connect nats: %w", err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		return fmt.Errorf("sandboxd: jetstream: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return node.New(node.Config{NodeID: *nodeID, Capacity: *capacity}, nc, js, vms).Run(ctx)
}

// newVMManager selects the backend. cleanup is always safe to call and removes
// anything the backend allocated outside a session.
func newVMManager(backend, nodeID string, allowDev, insecureLocal bool, fc node.FirecrackerConfig) (node.VMManager, func(), error) {
	noop := func() {}
	switch backend {
	case "local":
		if !allowDev {
			return nil, noop, errors.New("sandboxd: --backend=local requires --allow-dev-backends: its isolation is development-grade")
		}
		if !insecureLocal {
			return nil, noop, errors.New("sandboxd: --backend=local requires --insecure-local: envd runs on the host with no isolation")
		}
		slog.Warn("sandboxd: local backend isolation is development-grade; envd runs on the host with no isolation")
		dir, err := os.MkdirTemp("", "sandboxd-local-")
		if err != nil {
			return nil, noop, fmt.Errorf("sandboxd: local workspace root: %w", err)
		}
		return node.NewLocalManager(dir), func() { _ = os.RemoveAll(dir) }, nil
	case "docker":
		if !allowDev {
			return nil, noop, errors.New("sandboxd: --backend=docker requires --allow-dev-backends: its isolation is development-grade")
		}
		slog.Warn("sandboxd: docker backend isolation is development-grade; use firecracker in production")
		vms, err := node.NewDockerManager(node.DockerConfig{NodeID: nodeID})
		if err != nil {
			return nil, noop, err
		}
		return vms, noop, nil
	case "firecracker":
		// NewFirecrackerManager rejects a missing binary path, image dir or
		// root uid/gid, so a misconfigured node fails here rather than booting
		// sandboxes with the wrong privileges.
		vms, err := node.NewFirecrackerManager(fc)
		if err != nil {
			return nil, noop, err
		}
		return vms, noop, nil
	default:
		return nil, noop, fmt.Errorf("sandboxd: unknown backend %q", backend)
	}
}
