// Command envd is the in-VM sandbox agent. It listens on a vsock port (or on a
// unix socket with -unix, for development) and serves the envd HTTP API over it.
//
// It is the only process the sandbox node talks to inside a microVM, and it runs
// with the workspace as its root. The binary is built with CGO_ENABLED=0 and
// shipped in the base image; envd-init starts it as the guest's init.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/laenenai/agent-runtime/internal/sandbox/envd"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
)

func main() {
	if err := run(); err != nil {
		slog.Error("envd: exit", "error", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		vsockPort = flag.Uint("vsock-port", proto.EnvdVsockPort, "vsock port to listen on")
		root      = flag.String("root", "/workspace", "workspace root envd may touch")
		unixPath  = flag.String("unix", "", "listen on this unix socket instead of vsock (development)")
	)
	flag.Parse()

	if *vsockPort == 0 || *vsockPort > math.MaxUint32 {
		return errors.New("envd: -vsock-port is out of range")
	}
	if *root == "" {
		return errors.New("envd: -root is required")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var (
		l   net.Listener
		err error
	)
	if *unixPath != "" {
		l, err = listenUnix(*unixPath)
	} else {
		l, err = listenVSock(uint32(*vsockPort))
	}
	if err != nil {
		return err
	}

	srv := envd.New(envd.Config{Root: *root})
	defer func() { _ = srv.Close() }()

	// Closing the listener makes Serve return, which is how a clean shutdown
	// ends: envd.Close stops the persistent python kernel afterwards.
	go func() {
		<-ctx.Done()
		_ = l.Close()
	}()

	slog.Info("envd: serving", "vsock_port", *vsockPort, "unix", *unixPath, "root", *root)
	return srv.Serve(l)
}

func listenUnix(path string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("envd: remove stale socket: %w", err)
	}
	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "unix", path)
	if err != nil {
		return nil, fmt.Errorf("envd: listen unix: %w", err)
	}
	return l, nil
}
