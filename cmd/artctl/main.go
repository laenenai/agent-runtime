// Command artctl is the operator client for the runtime's public API. Today it
// has one command, chat, which talks to apigw over Connect: it sends one user
// turn at a time and streams the run's AG-UI events back.
//
// Configuration is per invocation. The CLI gets a run token from the dev issuer
// (--issuer) for each request; the token carries the identity (--tenant,
// --user, --space, --roles) and the gateway verifies it. Colour is enabled only
// when stdout is a terminal and NO_COLOR is unset.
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
	"strings"
	"syscall"
	"time"

	threadsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1/v1connect"
	v1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/cli/chat"
	controlcli "github.com/laenenai/agent-runtime/internal/cli/control"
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
	case "kill":
		return controlCmd(args[1:], controlcli.Kill)
	case "resume":
		return controlCmd(args[1:], controlcli.Resume)
	case "controls":
		return controlCmd(args[1:], controlcli.Controls)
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
  chat      start an interactive conversation with the runtime
  kill      stop a tool, skill, model or every run
  resume    remove a switch
  controls  list the switches in force

control commands:
  artctl kill <tool|skill|model> <name> [--tenant T] --reason R [--for D]
  artctl kill runs [--tenant T] --reason R [--for D]
  artctl resume <tool|skill|model|runs> [name] [--tenant T]
  artctl controls [--tenant T]
  --role (default platform-admin) sets X-Role for development

chat flags:
  --issuer URL          dev issuer that mints run tokens (default http://127.0.0.1:18090)
  --tenant, --user      identity the token names
  --space               space the token names (default dev)
  --roles               comma-separated roles (default member)
`)
}

// controlCmd runs one ControlService command with a bounded request context.
func controlCmd(
	args []string,
	command func(context.Context, controlcli.Config, []string, io.Writer, controlcli.Dial) error,
) error {
	hc := &http.Client{Timeout: 30 * time.Second}
	ctx, stop := interruptContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	dial := func(base string) controlcli.Client {
		return v1connect.NewControlServiceClient(hc, base)
	}
	return command(ctx, controlcli.Config{}, args, os.Stdout, dial)
}

// chatCmd runs the interactive client against the gateway.
func chatCmd(args []string) error {
	fs := flag.NewFlagSet("artctl chat", flag.ContinueOnError)
	api := fs.String("api", "http://localhost:8088", "API gateway base URL")
	issuer := fs.String("issuer", "http://127.0.0.1:18090", "dev issuer that mints this client's run tokens")
	tenant := fs.String("tenant", "dev", "tenant the run token names")
	user := fs.String("user", "dev", "user the run token names")
	space := fs.String("space", "dev", "space the run token names")
	roles := fs.String("roles", "member", "comma-separated roles the run token carries")
	thread := fs.String("thread", "", "thread ID to continue (default: a new one)")
	verbose := fs.Bool("verbose", false, "show tool arguments and live sandbox output")
	yes := fs.Bool("yes", false, "approve every write tool without asking (for scripted runs)")
	yesDestructive := fs.Bool("yes-destructive", false, "with --yes, also approve destructive tools by repeating their phrase")
	outputGrant := fs.Bool("output-grant", false, "send exports to the dev app's storage through a presigned POST grant")
	inputURLs := fs.Bool("input-urls", false, "/attach uploads to the dev app's storage and sends a presigned link instead of the file")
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
			API:            *api,
			Issuer:         *issuer,
			Tenant:         *tenant,
			User:           *user,
			Space:          *space,
			Roles:          splitRoles(*roles),
			Thread:         *thread,
			Verbose:        *verbose,
			Yes:            *yes,
			YesDestructive: *yesDestructive,
			OutputGrant:    *outputGrant,
			InputURLs:      *inputURLs,
			Color:          colorEnabled(os.Stdout),
		},
		os.Stdin,
		os.Stdout,
		v1connect.NewThreadServiceClient(hc, *api),
		v1connect.NewRunServiceClient(hc, *api),
		threadsv1connect.NewThreadServiceClient(hc, *api),
	)
}

// splitRoles turns "member,approver" into the list a token carries. Empty
// entries are dropped, so a trailing comma is not a role called "".
func splitRoles(raw string) []string {
	var roles []string
	for _, role := range strings.Split(raw, ",") {
		if role = strings.TrimSpace(role); role != "" {
			roles = append(roles, role)
		}
	}
	return roles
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
