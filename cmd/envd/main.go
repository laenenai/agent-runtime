// Command envd is the in-VM sandbox agent. It listens on a vsock port (or on a
// unix socket with -unix, for development) and serves the envd HTTP API over it.
// Its -connect mode relays stdin and stdout to a unix socket, which is how the
// Docker backend carries that API through `docker exec`.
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
	"io"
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
		connect   = flag.String("connect", "", "relay stdin and stdout to this unix socket (used by docker exec)")
	)
	flag.Parse()

	if *connect != "" {
		if *unixPath != "" {
			return errors.New("envd: -connect and -unix are mutually exclusive")
		}
		return relay(*connect)
	}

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

// relay copies stdin to the unix socket and the socket back to stdout. It is the
// other half of the Docker transport: `docker exec -i <ctr> envd --connect
// <socket>` makes one process per envd connection, and this process is that
// connection's pipe. It returns when either side closes, so neither the sandbox
// node nor the container is left with a half-open connection.
func relay(socketPath string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return fmt.Errorf("envd: connect: %w", err)
	}
	defer func() { _ = conn.Close() }()

	// Closing the socket must also unblock the stdin pump when the server ends
	// first; closing stdin unblocks it directly.
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	errc := make(chan error, 2)
	go func() {
		_, err := io.Copy(conn, os.Stdin)
		errc <- err
	}()
	go func() {
		_, err := io.Copy(os.Stdout, conn)
		errc <- err
	}()

	err = <-errc
	_ = conn.Close()
	_ = os.Stdin.Close()
	if err != nil && !errors.Is(err, net.ErrClosed) {
		return fmt.Errorf("envd: connect: %w", err)
	}
	return nil
}
