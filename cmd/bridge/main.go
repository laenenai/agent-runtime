// Command bridge is the trusted results bridge. It consumes sandbox results
// from NATS, delivers each through the signed SandboxGate/DeliverResult
// (caller role bridge), and relays session output frames to run events.
//
// It is the only process that both speaks NATS and speaks Restate. A sandbox
// node never talks to Restate, and a Restate service never talks to a node
// directly; the session verifies each result against its assignment inside
// Restate before it reaches the waiting handler.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/sandbox/bridge"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

func main() {
	if err := run(); err != nil {
		slog.Error("bridge: exit", "error", err)
		os.Exit(1)
	}
}

// flags are the bridge's command-line settings.
type flags struct {
	natsURL, natsCA, natsUser, natsPassword, natsCreds string
	restateIngress, ingressCA                          string
}

// bindFlags declares the bridge's flags on fs. --restate-ingress has no
// default (RESTATE_INGRESS, else unset): the bridge reaches Restate only
// through the restate-ingress-guard, and an unset value must not fall
// through to Restate's own ingress.
func bindFlags(fs *flag.FlagSet) *flags {
	f := &flags{}
	fs.StringVar(&f.natsURL, "nats-url", nats.DefaultURL, "NATS server URL")
	fs.StringVar(&f.natsCA, "nats-ca", os.Getenv("NATS_CA"), "path to the CA certificate for NATS TLS")
	fs.StringVar(&f.natsUser, "nats-user", os.Getenv("NATS_USER"), "NATS username")
	fs.StringVar(&f.natsPassword, "nats-password", os.Getenv("NATS_PASSWORD"), "NATS password")
	fs.StringVar(&f.natsCreds, "nats-creds", os.Getenv("NATS_CREDS"), "path to a NATS credentials file (production)")
	fs.StringVar(&f.restateIngress, "restate-ingress", os.Getenv("RESTATE_INGRESS"), "the restate-ingress-guard's base URL (required; default RESTATE_INGRESS)")
	fs.StringVar(&f.ingressCA, "restate-ingress-ca", os.Getenv(restatex.IngressCAFileEnv), "CA certificate file for an https ingress guard")
	return f
}

// newIngress is the bridge's ingress client: the guard at f.restateIngress,
// required, verified against f.ingressCA for https.
func newIngress(f *flags, signer *callerauth.Signer) (*restatex.Ingress, error) {
	if f.restateIngress == "" {
		return nil, errors.New("bridge: --restate-ingress (or RESTATE_INGRESS), the restate-ingress-guard's URL, is required")
	}
	hc, err := restatex.NewIngressClient(f.restateIngress, f.ingressCA)
	if err != nil {
		return nil, fmt.Errorf("bridge: %w", err)
	}
	return &restatex.Ingress{BaseURL: f.restateIngress, HC: hc, Caller: signer}, nil
}

func run() error {
	cfg := bindFlags(flag.CommandLine)
	flag.Parse()
	// Refuse a missing ingress before connecting to anything.
	if _, err := newIngress(cfg, nil); err != nil {
		return err
	}
	natsURL, natsCA, natsUser, natsPassword, natsCreds := &cfg.natsURL, &cfg.natsCA, &cfg.natsUser, &cfg.natsPassword, &cfg.natsCreds

	nc, err := natsx.Connect(natsx.Options{
		URL:       *natsURL,
		Name:      "bridge",
		CAFile:    *natsCA,
		User:      *natsUser,
		Password:  *natsPassword,
		CredsFile: *natsCreds,
	})
	if err != nil {
		return fmt.Errorf("bridge: %w", err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		return fmt.Errorf("bridge: jetstream: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	deploymentID := os.Getenv("DEPLOYMENT_ID")
	if deploymentID == "" {
		deploymentID = "agent-runtime:dev"
	}
	shutdownTelemetry, err := telemetry.Setup(ctx, telemetry.Config{
		Service:      "bridge",
		Version:      os.Getenv("SERVICE_VERSION"),
		DeploymentID: deploymentID,
	})
	if err != nil {
		return fmt.Errorf("bridge: telemetry: %w", err)
	}
	defer func() { _ = shutdownTelemetry(context.Background()) }()
	telemetry.InstallLogger("bridge")

	signer, err := loadCallerSigner(ctx)
	if err != nil {
		return err
	}
	ing, err := newIngress(cfg, signer)
	if err != nil {
		return err
	}
	b := bridge.New(js, nc, bridge.RestateIngress{Ingress: ing}, events.NewPublisher(js))
	return b.Run(ctx)
}

// loadCallerSigner loads the bridge's caller key (role bridge), configured
// like the gateway's: CALLER_SIGNING_KEY_FILE with CALLER_SIGNING_KID, or
// CALLER_SIGNING_KEY_BAO. Production (RUNTIME_ENV=production) refuses to
// start without one; a development bridge without one runs unsigned, and the
// runtime refuses every result it delivers.
func loadCallerSigner(ctx context.Context) (*callerauth.Signer, error) {
	production := false
	switch strings.ToLower(strings.TrimSpace(os.Getenv("RUNTIME_ENV"))) {
	case "", "dev", "development":
	case "production":
		production = true
	default:
		return nil, errors.New("bridge: RUNTIME_ENV must be production, development or empty")
	}
	signer, err := callerauth.LoadSignerFromEnv(ctx, callerauth.RoleBridge)
	if err != nil {
		return nil, fmt.Errorf("bridge: caller signing key: %w", err)
	}
	if signer == nil {
		if production {
			return nil, errors.New("bridge: production requires the bridge caller key (" + callerauth.EnvSigningKeyFile + " or " + callerauth.EnvSigningKeyBao + ")")
		}
		slog.Warn("bridge: no caller signing key; the runtime will refuse every sandbox result", "setting", callerauth.EnvSigningKeyFile)
	}
	return signer, nil
}
