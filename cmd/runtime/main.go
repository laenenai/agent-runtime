// Command runtime is the Restate endpoint for the agent: it binds the Run
// workflow, the Thread object and the SandboxSession object, and is the only
// process that talks to both Restate and the model gateway.
//
// Configuration comes from the environment, never from flags, because the
// process runs as a service and its subscription key must not appear in a
// process listing.
package main

import (
	"context"
	"errors"
	"expvar"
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
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/netguard"
	"github.com/laenenai/agent-runtime/internal/restatex"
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
	// The tenant's approval overrides. A malformed list is a startup error
	// rather than a silent fallback to a weaker acknowledgement.
	destructiveTools, err := agent.ParseDestructiveTools(os.Getenv("DESTRUCTIVE_TOOLS"))
	if err != nil {
		return fmt.Errorf("runtime: %w", err)
	}
	targetArgs, err := agent.ParseTargetArgs(os.Getenv("TARGET_ARGS"))
	if err != nil {
		return fmt.Errorf("runtime: %w", err)
	}
	litellmURL := os.Getenv("LITELLM_URL")
	if litellmURL == "" {
		return errors.New("runtime: LITELLM_URL is required")
	}
	if len(models) == 0 {
		return errors.New("runtime: MODELS (or MODEL) is required")
	}
	idle, err := durationEnv("SANDBOX_IDLE_TIMEOUT", 15*time.Minute)
	if err != nil {
		return err
	}
	lifetime, err := durationEnv("SANDBOX_MAX_LIFETIME", 8*time.Hour)
	if err != nil {
		return err
	}
	idleMax, err := durationEnv("SANDBOX_IDLE_TIMEOUT_MAX", 2*time.Hour)
	if err != nil {
		return err
	}
	session.SetLifecycle(idle, lifetime)

	nc, err := natsx.Connect(natsx.Options{
		URL:       natsURL,
		Name:      "runtime",
		CAFile:    os.Getenv("NATS_CA"),
		User:      os.Getenv("NATS_USER"),
		Password:  os.Getenv("NATS_PASSWORD"),
		CredsFile: os.Getenv("NATS_CREDS"),
	})
	if err != nil {
		return fmt.Errorf("runtime: %w", err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		return fmt.Errorf("runtime: jetstream: %w", err)
	}
	if err := natsx.EnsureStreams(ctx, js, 1); err != nil {
		return fmt.Errorf("runtime: ensure streams: %w", err)
	}

	// The control view must load before the endpoint is healthy: a run that
	// starts without it would run unrestricted. After this first snapshot the
	// watcher keeps enforcing the last known state through NATS outages.
	watcher, err := controls.NewWatcher(ctx, js)
	if err != nil {
		return fmt.Errorf("runtime: controls watcher: %w", err)
	}
	select {
	case <-watcher.Ready():
	case <-ctx.Done():
		return ctx.Err()
	}
	expvar.Publish("controls_stale_seconds", expvar.Func(func() any {
		return watcher.StaleSeconds()
	}))
	go logControlStaleness(ctx, watcher)

	// A switch must reach work that is already executing, not only the next
	// journaled decision. The ingress is how a process outside the invocation
	// interrupts a sandbox, denies an approval, or asks a run to cancel.
	ingress := &restatex.Ingress{BaseURL: envOr("RESTATE_INGRESS", "http://127.0.0.1:8080")}
	switches, stopSwitches := watcher.Subscribe()
	defer stopSwitches()
	go stopInFlight(ctx, switches, ingress)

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
	windows := map[string]int{}
	if fetched, err := loadModelWindows(ctx, litellmURL, os.Getenv("LITELLM_API_KEY")); err != nil {
		// The runtime works without the model list: every model then uses
		// DefaultContextWindow. It is a warning, not a startup failure.
		slog.Warn("runtime: model windows unavailable; using defaults", "error", err)
	} else {
		windows = fetched
	}
	pub := events.NewPublisher(js)
	workflow := &agent.RunWorkflow{
		LLM:              llm.NewOpenAICompatible(litellmURL, os.Getenv("LITELLM_API_KEY"), nil),
		Model:            models[0],
		Models:           models,
		ModelWindows:     windows,
		DefaultLabel:     envOr("DEFAULT_LABEL", "internal"),
		IdleTimeoutMax:   idleMax,
		Image:            image,
		Registry:         registry,
		DestructiveTools: destructiveTools,
		TargetArgs:       targetArgs,
		Skills:           catalog,
		Controls:         watcher,
		Ingress:          ingress,
		Pub:              pub,
		Audit:            js,
	}
	sandbox := &session.Object{NC: nc, JS: js}

	identityKey := os.Getenv("RESTATE_IDENTITY_PUBLIC_KEY")
	if identityKey == "" {
		return errors.New("runtime: RESTATE_IDENTITY_PUBLIC_KEY is required: the endpoint must reject unsigned requests")
	}

	srv, err := newRestateServer(identityKey).
		Bind(restate.Reflect(workflow)).
		Bind(restate.Reflect(&agent.ThreadObject{})).
		Bind(restate.Reflect(sandbox)).
		Handler()
	if err != nil {
		return fmt.Errorf("runtime: restate handler: %w", err)
	}

	httpSrv := &http.Server{
		Addr:              listen,
		Handler:           runtimeHandler(srv),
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

// newRestateServer builds the SDK endpoint. A non-empty identity key makes
// every request validate Restate's signature; the key is the public half of
// the private key the Restate server signs with. It is deliberately a helper
// so the endpoint's identity requirement is exercised by a test.
func newRestateServer(identityKey string) *server.Restate {
	srv := server.NewRestate()
	if identityKey != "" {
		srv = srv.WithIdentityV1(identityKey)
	}
	return srv
}

// runtimeHandler serves the Restate endpoint and exposes the control staleness
// gauge (and every other expvar) under /debug/vars.
func runtimeHandler(srv http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/debug/vars", expvar.Handler())
	mux.Handle("/", srv)
	return mux
}

// controlStaleInterval is how often a disconnected watch is reported.
const controlStaleInterval = 10 * time.Second

// logControlStaleness logs a WARN every controlStaleInterval while the control
// watch is disconnected. Runs keep enforcing the last known snapshot meanwhile.
func logControlStaleness(ctx context.Context, watcher *controls.Watcher) {
	ticker := time.NewTicker(controlStaleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if stale := watcher.StaleSeconds(); stale > 0 {
				slog.Warn("runtime: controls watch is stale; enforcing the last known state",
					"stale_seconds", stale)
			}
		}
	}
}

// stopInFlight applies every switch the watcher publishes to the process's
// in-flight tool calls and runs. A reconnect republishes what changed while the
// watch was away, so a switch set during an outage takes effect on recovery.
func stopInFlight(ctx context.Context, switches <-chan controls.Switch, ing *restatex.Ingress) {
	for {
		select {
		case <-ctx.Done():
			return
		case sw, ok := <-switches:
			if !ok {
				return
			}
			agent.StopInFlight(ctx, sw, ing)
		}
	}
}

// durationEnv reads a Go duration from the environment, keeping fallback when
// it is unset. A malformed value is a startup error, not a silent default: the
// sandbox lifetime is a safety bound.
func durationEnv(key string, fallback time.Duration) (time.Duration, error) {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("runtime: %s: %w", key, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("runtime: %s must be positive", key)
	}
	return d, nil
}

// mcpRetryInterval is how long discovery waits before retrying a gateway that
// is not up yet. A gateway that starts after the runtime is the normal case in
// the dev stack, and in production it is the recovering case.
const mcpRetryInterval = 30 * time.Second

// mcpRefreshInterval is how often the runtime re-lists the gateway's tools,
// so an MCP server added or changed behind the gateway appears without a
// runtime restart.
const mcpRefreshInterval = time.Minute

// discoverMCPTools keeps the registry's MCP tools in step with the gateway:
// it retries until the gateway answers, then re-lists every
// mcpRefreshInterval. Failure is a warning rather than a fatal error: the
// runtime works without MCP tools, and a failed refresh keeps the last list.
func discoverMCPTools(ctx context.Context, url string, registry *tools.Registry, base []tools.Tool) {
	last := -1
	for {
		wait := mcpRefreshInterval
		discovered, err := tools.DiscoverMCP(ctx, url)
		switch {
		case err == nil:
			all := make([]tools.Tool, 0, len(base)+len(discovered))
			all = append(all, base...)
			all = append(all, discovered...)
			registry.Replace(all...)
			if len(discovered) != last {
				// The URL is operator configuration, not request data, and
				// logURL strips any userinfo; a parsed URL also escapes control
				// characters, so G706's log-injection concern cannot arise here.
				//nolint:gosec // operator-set URL, userinfo stripped by logURL
				slog.Info(fmt.Sprintf("mcp: %d tools from %s", len(discovered), logURL(url)))
				last = len(discovered)
			}
		case ctx.Err() != nil:
			return
		default:
			slog.Warn("mcp: discovery failed; retrying", "url", logURL(url), "error", err)
			wait = mcpRetryInterval
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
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
