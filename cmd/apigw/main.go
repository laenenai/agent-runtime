// Command apigw is the public Connect gateway: clients call SendMessage to start
// a run and WatchRun to follow it. It translates to the Thread object through
// the Restate ingress and reads run events straight from JetStream.
//
// Configuration comes from the environment, never from flags: DEV_AUTH trusts
// caller-supplied headers, and a process listing must not be the place someone
// learns it is on.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/restatex"
)

func main() {
	if err := run(); err != nil {
		slog.Error("apigw: exit", "error", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	natsURL := envOr("NATS_URL", nats.DefaultURL)
	listen := envOr("LISTEN", ":8088")
	ingress := os.Getenv("RESTATE_INGRESS")
	if ingress == "" {
		return errors.New("apigw: RESTATE_INGRESS is required")
	}
	devAuth := false
	if raw := os.Getenv("DEV_AUTH"); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			return fmt.Errorf("apigw: DEV_AUTH: %w", err)
		}
		devAuth = v
	}
	// The allowlist the gateway enforces is the runtime's, read from the same
	// environment. When neither value is set the list is empty: a message may
	// not choose a model, and the runtime's own default still applies.
	models := agent.ParseModels(os.Getenv("MODELS"), os.Getenv("MODEL"))
	defaultModel := ""
	if len(models) > 0 {
		defaultModel = models[0]
	}

	nc, err := natsx.Connect(natsx.Options{
		URL:       natsURL,
		Name:      "apigw",
		CAFile:    os.Getenv("NATS_CA"),
		User:      os.Getenv("NATS_USER"),
		Password:  os.Getenv("NATS_PASSWORD"),
		CredsFile: os.Getenv("NATS_CREDS"),
	})
	if err != nil {
		return fmt.Errorf("apigw: %w", err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		return fmt.Errorf("apigw: jetstream: %w", err)
	}

	handler := apigw.New(
		apigw.Config{
			DevAuth:      devAuth,
			Models:       models,
			DefaultModel: defaultModel,
		},
		js,
		&restatex.Ingress{BaseURL: ingress},
	)
	httpSrv := &http.Server{
		Addr:              listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- httpSrv.ListenAndServe() }()
	slog.Info("apigw: listening", "addr", listen, "dev_auth", devAuth, "models", len(models))

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("apigw: serve: %w", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		// Shutdown waits for open WatchRun streams; when a viewer holds one
		// open past the grace period, close the listener and its connections
		// instead of hanging the process.
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			slog.Warn("apigw: forcing close of open streams", "error", err)
			_ = httpSrv.Close()
		}
		return nil
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
