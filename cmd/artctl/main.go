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

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	opsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/ops/v1/opsv1connect"
	threadsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1/v1connect"
	v1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/cli/chat"
	controlcli "github.com/laenenai/agent-runtime/internal/cli/control"
	toolscli "github.com/laenenai/agent-runtime/internal/cli/tools"
	"github.com/laenenai/agent-runtime/internal/modelkeys"
	"github.com/laenenai/agent-runtime/internal/natsx"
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
	case "issuers":
		return issuersCmd(args[1:])
	case "tools":
		return toolsCmd(args[1:])
	case "tenancy-tag":
		return tenancyTagCmd(args[1:])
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
  issuers   apply the issuer registry file to NATS KV
  tools     apply the tool-provider file to NATS KV
  tenancy-tag  create or rotate the runtime-only tenancy-tag secret in OpenBao

issuer commands:
  artctl issuers apply [--confirm]   print the diff and write ISSUERS_FILE;
                                     --confirm is required to remove an entry or capability

tools commands:
  artctl tools apply -f FILE [--confirm]  print the diff and write tool_providers;
                                          --confirm is required for a removal, endpoint
                                          or auth-mode change, or a widened grant

tenancy-tag commands (OPENBAO_ADDR and an operator OPENBAO_TOKEN):
  artctl tenancy-tag init     create runtime/telemetry/tenancy-tag once (first setup)
  artctl tenancy-tag rotate   write a new version; new tags carry tm<v+1>_
  The secret's value is generated in OpenBao's request and never printed.

control commands (laenenai.agentruntime.ops.v1.SwitchService; the gateway
authenticates the operator from its OPERATORS_FILE registry — in development a
loopback caller needs no certificate, production requires the pinned one):
  artctl kill <tool|skill|model> <name> [--tenant T] --reason R [--for D]
  artctl kill runs [--tenant T] --reason R [--for D]
  artctl resume <tool|skill|model|runs> [name] [--tenant T]
  artctl controls [--tenant T]

chat flags:
  --issuer URL          dev issuer that mints run tokens (default http://127.0.0.1:18095)
  --tenant, --user      identity the token names
  --space               space the token names (default dev)
  --roles               comma-separated roles (default member)
`)
}

// tenancyTagCmd creates (init) or rotates the keyed tenancy-tag secret at
// runtime/telemetry/tenancy-tag. It prints the version only, never the value.
func tenancyTagCmd(args []string) error {
	if len(args) != 1 || (args[0] != "init" && args[0] != "rotate") {
		return errors.New("artctl: usage: artctl tenancy-tag init|rotate")
	}
	addr, token := os.Getenv("OPENBAO_ADDR"), os.Getenv("OPENBAO_TOKEN")
	if addr == "" || token == "" {
		return errors.New("artctl: OPENBAO_ADDR and OPENBAO_TOKEN are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	version, created, err := modelkeys.WriteTenancyTagSecret(ctx, addr, token, args[0] == "rotate")
	if err != nil {
		return err
	}
	switch {
	case args[0] == "rotate":
		_, _ = fmt.Fprintf(os.Stdout, "tenancy-tag: rotated to version %d\n", version)
	case created:
		_, _ = fmt.Fprintf(os.Stdout, "tenancy-tag: created version %d\n", version)
	default:
		_, _ = fmt.Fprintf(os.Stdout, "tenancy-tag: already set (version %d)\n", version)
	}
	return nil
}

// issuersCmd runs the issuers subcommand group. Today the only subcommand is
// apply: it reads ISSUERS_FILE, validates it, prints the diff and writes the
// entries to the issuers bucket in NATS KV. Removing an entry or a capability
// needs --confirm.
func issuersCmd(args []string) error {
	if len(args) == 0 || args[0] != "apply" {
		return errors.New("artctl: usage: artctl issuers apply [--confirm]")
	}
	fs := flag.NewFlagSet("artctl issuers apply", flag.ContinueOnError)
	confirm := fs.Bool("confirm", false, "confirm capability and entry removals")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	path := os.Getenv("ISSUERS_FILE")
	if path == "" {
		return errors.New("artctl: ISSUERS_FILE is required")
	}
	production, err := productionEnv()
	if err != nil {
		return err
	}

	ctx, stop := interruptContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	nc, err := natsx.Connect(natsx.Options{
		URL:       envOr("NATS_URL", nats.DefaultURL),
		Name:      "artctl",
		CAFile:    os.Getenv("NATS_CA"),
		User:      os.Getenv("NATS_USER"),
		Password:  os.Getenv("NATS_PASSWORD"),
		CredsFile: os.Getenv("NATS_CREDS"),
	})
	if err != nil {
		return fmt.Errorf("artctl: %w", err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		return fmt.Errorf("artctl: %w", err)
	}
	return applyIssuersFile(ctx, js, path, production, *confirm, os.Stdout)
}

// toolsCmd runs the tools subcommand group (today only apply).
func toolsCmd(args []string) error {
	ctx, stop := interruptContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return toolscli.Run(ctx, args, os.Stdout)
}

// applyIssuersFile loads one operator issuer file, validates it and applies it
// through appauth. It is separate so a test can exercise the diff and confirm
// rule without starting the CLI process.
func applyIssuersFile(ctx context.Context, js jetstream.JetStream, path string, production, confirm bool, out io.Writer) error {
	desired, err := appauth.LoadIssuers(path, production)
	if err != nil {
		return fmt.Errorf("artctl: %w", err)
	}
	return appauth.ApplyIssuers(ctx, js, desired, confirm, out)
}

// productionEnv reads RUNTIME_ENV. An unknown value is a startup error, not a
// silent fall back to development.
func productionEnv() (bool, error) {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("RUNTIME_ENV"))) {
	case "", "dev", "development":
		return false, nil
	case "production":
		return true, nil
	default:
		return false, errors.New("artctl: RUNTIME_ENV must be development or production")
	}
}

// envOr reads key from the environment, keeping fallback when it is unset.
func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// controlCmd runs one ops SwitchService command with a bounded request context.
// The operator's identity is the gateway's to decide (its pinned operator
// registry, or the loopback development rule), so the client sends no
// credential of its own.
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
		return opsv1connect.NewSwitchServiceClient(hc, base)
	}
	return command(ctx, controlcli.Config{}, args, os.Stdout, dial)
}

// chatCmd runs the interactive client against the gateway.
func chatCmd(args []string) error {
	fs := flag.NewFlagSet("artctl chat", flag.ContinueOnError)
	api := fs.String("api", "http://localhost:8088", "API gateway base URL")
	issuer := fs.String("issuer", "http://127.0.0.1:18095", "dev issuer that signs this client's app objects")
	tenant := fs.String("tenant", "dev", "tenant the signed objects name")
	user := fs.String("user", "dev", "user (and approver) the signed objects name")
	space := fs.String("space", "dev", "space the thread belongs to")
	roles := fs.String("roles", "member", "comma-separated roles of the legacy run token /get still uses")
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
		chat.Clients{
			Threads: v1connect.NewThreadServiceClient(hc, *api),
			Runs:    v1connect.NewRunServiceClient(hc, *api),
			App:     threadsv1connect.NewThreadServiceClient(hc, *api),
			Control: v1connect.NewControlServiceClient(hc, *api),
		},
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
