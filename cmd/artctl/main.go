// Command artctl is the operator client for the runtime's public API. Today it
// has one command, chat, which talks to apigw over Connect: it sends one user
// turn at a time and streams the run's AG-UI events back.
//
// Configuration is per invocation. Development identity comes from --tenant and
// --user, matching apigw's DEV_AUTH headers; colour is enabled only when stdout
// is a terminal and NO_COLOR is unset.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	v1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/cli/chat"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "artctl: %v\n", err)
		os.Exit(1)
	}
}

// run dispatches one command.
func run(args []string) error {
	if len(args) == 0 {
		usage(os.Stderr)
		return errors.New("no command")
	}
	switch args[0] {
	case "chat":
		return chatCmd(args[1:])
	case "help", "-h", "--help":
		usage(os.Stdout)
		return nil
	default:
		usage(os.Stderr)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

// usage writes the command list.
func usage(w io.Writer) {
	_, _ = fmt.Fprint(w, `usage: artctl <command> [flags]

commands:
  chat    start an interactive conversation with the runtime
`)
}

// chatCmd runs the interactive client against the gateway.
func chatCmd(args []string) error {
	fs := flag.NewFlagSet("artctl chat", flag.ContinueOnError)
	api := fs.String("api", "http://localhost:8088", "API gateway base URL")
	tenant := fs.String("tenant", "dev", "tenant sent as X-Tenant")
	user := fs.String("user", "dev", "user sent as X-User")
	thread := fs.String("thread", "", "thread ID to continue (default: a new one)")
	verbose := fs.Bool("verbose", false, "show tool arguments and live sandbox output")
	yes := fs.Bool("yes", false, "approve every write tool without asking (for scripted runs)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	// WatchRun is a long-lived server stream, so the client has no overall
	// timeout; cancellation comes from the interrupt context below.
	hc := &http.Client{}
	ctx, stop := interruptContext()
	defer stop()

	return chat.Run(
		ctx,
		chat.Config{
			API:     *api,
			Tenant:  *tenant,
			User:    *user,
			Thread:  *thread,
			Verbose: *verbose,
			Yes:     *yes,
			Color:   colorEnabled(os.Stdout),
		},
		os.Stdin,
		os.Stdout,
		v1connect.NewThreadServiceClient(hc, *api),
		v1connect.NewRunServiceClient(hc, *api),
	)
}

// colorEnabled reports whether stdout may carry ANSI attributes: a terminal,
// and no NO_COLOR in the environment.
func colorEnabled(w *os.File) bool {
	if _, ok := os.LookupEnv("NO_COLOR"); ok {
		return false
	}
	info, err := w.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// interruptContext cancels on the first SIGINT or SIGTERM and restores the
// default disposition, so the next one terminates the process.
//
// The split matters because of what the first interrupt means here: it stops
// watching the current run and returns to the prompt, leaving the run alive on
// the server. A second one, now with no handler installed, is the ordinary way
// out of an idle prompt.
func interruptContext() (context.Context, func()) {
	ctx, cancel := context.WithCancel(context.Background())
	sig := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case <-sig:
			cancel()
			signal.Stop(sig)
		case <-done:
		}
	}()
	return ctx, func() {
		signal.Stop(sig)
		close(done)
		cancel()
	}
}
