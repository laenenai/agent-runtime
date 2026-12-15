// Command runtime is the Restate endpoint for the agent: it binds the Run
// workflow, the Session object and the SandboxSession object, and is the only
// process that talks to both Restate and the model gateway.
//
// Configuration comes from the environment, never from flags, because the
// process runs as a service and its subscription key must not appear in a
// process listing.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"
	"github.com/restatedev/sdk-go/server"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/netguard"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/tools"
)

func main() {
	if err := run(); err != nil {
		slog.Error("runtime: exit", "error", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	natsURL := envOr("NATS_URL", nats.DefaultURL)
	listen := envOr("LISTEN", ":9080")
	models := agent.ParseModels(os.Getenv("MODELS"), os.Getenv("MODEL"))
	image := envOr("SANDBOX_IMAGE", agent.DefaultSandboxImage)
	litellmURL := os.Getenv("LITELLM_URL")
	if litellmURL == "" {
		return errors.New("runtime: LITELLM_URL is required")
	}
	if len(models) == 0 {
		return errors.New("runtime: MODELS (or MODEL) is required")
	}

	nc, err := nats.Connect(natsURL,
		nats.Name("runtime"),
		nats.Timeout(10*time.Second),
		nats.MaxReconnects(-1),
	)
	if err != nil {
		return fmt.Errorf("runtime: connect nats: %w", err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		return fmt.Errorf("runtime: jetstream: %w", err)
	}
	if err := natsx.EnsureStreams(ctx, js, 1); err != nil {
		return fmt.Errorf("runtime: ensure streams: %w", err)
	}

	var catalog *skills.Catalog
	if dir := os.Getenv("SKILLS_DIR"); dir != "" {
		catalog, err = skills.LoadCatalog(os.DirFS(dir))
		if err != nil {
			return fmt.Errorf("runtime: load skills: %w", err)
		}
	}

	base := append(tools.Builtins(), tools.WebTools(tools.WebConfig{
		SearxURL: os.Getenv("SEARXNG_URL"),
		// fetch_url takes its URL from the model, so the client that dials it
		// must refuse private addresses on every redirect hop.
		HTTP: netguard.Client(30 * time.Second),
	})...)
	base = append(base, tools.SandboxTools()...)
	registry := tools.NewRegistry(base...)
	if gatewayURL := os.Getenv("MCP_GATEWAY_URL"); gatewayURL != "" {
		go discoverMCPTools(ctx, gatewayURL, registry, base)
	}
	pub := events.NewPublisher(js)
	workflow := &agent.RunWorkflow{
		LLM:      llm.NewOpenAICompatible(litellmURL, os.Getenv("LITELLM_API_KEY"), nil),
		Model:    models[0],
		Models:   models,
		Image:    image,
		Registry: registry,
		Skills:   catalog,
		Pub:      pub,
	}
	sandbox := &session.Object{NC: nc, JS: js}

	srv, err := server.NewRestate().
		Bind(restate.Reflect(workflow)).
		Bind(restate.Reflect(&agent.SessionObject{})).
		Bind(restate.Reflect(sandbox)).
		Handler()
	if err != nil {
		return fmt.Errorf("runtime: restate handler: %w", err)
	}

	httpSrv := &http.Server{
		Addr:              listen,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- httpSrv.ListenAndServe() }()
	slog.Info("runtime: listening", "addr", listen, "model", models[0], "models", len(models))

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("runtime: serve: %w", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("runtime: shutdown: %w", err)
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

// mcpRetryInterval is how long discovery waits before retrying a gateway that
// is not up yet. A gateway that starts after the runtime is the normal case in
// the dev stack, and in production it is the recovering case.
const mcpRetryInterval = 30 * time.Second

// discoverMCPTools adds the gateway's tools to registry, retrying until the
// gateway answers or the process stops. Failure is a warning rather than a
// fatal error: the runtime works without MCP tools, and a gateway that appears
// later is picked up by the next attempt.
func discoverMCPTools(ctx context.Context, url string, registry *tools.Registry, base []tools.Tool) {
	for {
		discovered, err := tools.DiscoverMCP(ctx, url)
		if err == nil {
			all := make([]tools.Tool, 0, len(base)+len(discovered))
			all = append(all, base...)
			all = append(all, discovered...)
			registry.Replace(all...)
			// The URL is operator configuration, not request data, and logURL
			// strips any userinfo; a parsed URL also escapes control
			// characters, so G706's log-injection concern cannot arise here.
			//nolint:gosec // operator-set URL, userinfo stripped by logURL
			slog.Info(fmt.Sprintf("mcp: %d tools from %s", len(discovered), logURL(url)))
			return
		}
		if ctx.Err() != nil {
			return
		}
		slog.Warn("mcp: discovery failed; retrying", "url", logURL(url), "error", err)

		select {
		case <-ctx.Done():
			return
		case <-time.After(mcpRetryInterval):
		}
	}
}

// logURL renders a configured URL without its userinfo. A URL may carry a
// credential, and the one place it must never appear is a log line.
func logURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(unparsable url)"
	}
	u.User = nil
	return u.String()
}
