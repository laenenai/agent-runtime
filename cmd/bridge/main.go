// Command bridge is the trusted results bridge. It consumes verified sandbox
// results from NATS, completes the SandboxSession awakeables they answer, and
// relays session output frames to run events.
//
// It is the only process that both speaks NATS and speaks Restate. A sandbox
// node never talks to Restate, and a Restate service never talks to a node
// directly; this process checks each result against the session's assignment
// before anything crosses.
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

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/sandbox/bridge"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

func main() {
	if err := run(); err != nil {
		slog.Error("bridge: exit", "error", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		natsURL        = flag.String("nats-url", nats.DefaultURL, "NATS server URL")
		natsCA         = flag.String("nats-ca", os.Getenv("NATS_CA"), "path to the CA certificate for NATS TLS")
		natsUser       = flag.String("nats-user", os.Getenv("NATS_USER"), "NATS username")
		natsPassword   = flag.String("nats-password", os.Getenv("NATS_PASSWORD"), "NATS password")
		natsCreds      = flag.String("nats-creds", os.Getenv("NATS_CREDS"), "path to a NATS credentials file (production)")
		restateIngress = flag.String("restate-ingress", "http://127.0.0.1:8080", "Restate ingress base URL")
	)
	flag.Parse()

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

	ing := &restatex.Ingress{BaseURL: *restateIngress}
	b := bridge.New(js, nc, restateIngressClient{ing: ing}, events.NewPublisher(js))
	return b.Run(ctx)
}

// restateIngressClient adapts the ingress client to the two calls the bridge
// makes. GetAssignment names the object key from the result's subject, which
// the bridge has already validated.
type restateIngressClient struct {
	ing *restatex.Ingress
}

func (c restateIngressClient) GetAssignment(ctx context.Context, sid string) (session.Assignment, error) {
	var a session.Assignment
	if err := c.ing.Call(ctx, "SandboxSession", sid, "GetAssignment", nil, &a); err != nil {
		return session.Assignment{}, err
	}
	return a, nil
}

func (c restateIngressClient) ResolveAwakeable(ctx context.Context, id string, payload any) error {
	if id == "" {
		return errors.New("bridge: empty awakeable id")
	}
	return c.ing.ResolveAwakeable(ctx, id, payload)
}

func (c restateIngressClient) MarkExpired(ctx context.Context, sid string) error {
	return c.ing.Call(ctx, "SandboxSession", sid, "MarkExpired", nil, nil)
}
