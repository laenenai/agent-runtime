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
	"strconv"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/restatedev/sdk-go/server"

	"github.com/laenenai/agent-runtime/internal/keyring"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/agex"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/baoauth"
	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/modelcatalog"
	"github.com/laenenai/agent-runtime/internal/modelkeys"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/netguard"
	"github.com/laenenai/agent-runtime/internal/opsgauges"
	"github.com/laenenai/agent-runtime/internal/outputgrant"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/toolauth"
	"github.com/laenenai/agent-runtime/internal/tools"
)

func main() {
	if err := run(); err != nil {
		slog.Error("runtime: exit", "error", err)
		os.Exit(1)
	}
}

func run() error {
	// The runtime never reaches the Restate admin API (R3 Task 16e): only the
	// restate-query-proxy holds its URL and credentials.
	if err := restatex.RefuseAdminSettings(os.Environ()); err != nil {
		return fmt.Errorf("runtime: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	shutdownTelemetry, err := telemetry.Setup(ctx, telemetry.Config{
		Service:      "runtime",
		Version:      os.Getenv("SERVICE_VERSION"),
		DeploymentID: envOr("DEPLOYMENT_ID", "agent-runtime:dev"),
	})
	if err != nil {
		return fmt.Errorf("runtime: telemetry: %w", err)
	}
	defer func() { _ = shutdownTelemetry(context.Background()) }()
	telemetry.InstallLogger("runtime")

	natsURL := envOr("NATS_URL", nats.DefaultURL)
	listen := envOr("LISTEN", ":9080")
	models := agent.ParseModels(os.Getenv("MODELS"), os.Getenv("MODEL"))
	modelClasses, err := agent.ParseModelClasses(os.Getenv("MODEL_CLASSES"))
	if err != nil {
		return fmt.Errorf("runtime: %w", err)
	}
	if err := agent.ValidateModelSettings(models, modelClasses); err != nil {
		return fmt.Errorf("runtime: %w", err)
	}
	image := envOr("SANDBOX_IMAGE", agent.DefaultSandboxImage)
	sandboxImages, err := parseSandboxImages(os.Getenv("SANDBOX_IMAGES"), image)
	if err != nil {
		return err
	}
	imageTools, err := loadImageTools(os.Getenv("SANDBOX_TOOLS_DIR"), sandboxImages)
	if err != nil {
		return err
	}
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
	gatewayURL := os.Getenv("MCP_GATEWAY_URL")
	mcpTargets := envList("MCP_TARGETS")
	baselineTools := envList("BASELINE_TOOLS")
	// The tool-token signing key is required as soon as the runtime can reach
	// an MCP gateway: without it, no tool token can be minted and every MCP
	// call would have to be refused. A runtime with no MCP gateway may run
	// without one.
	signer, err := toolauth.LoadSignerFromEnv(ctx)
	if err != nil {
		return fmt.Errorf("runtime: tool signing key: %w", err)
	}
	if signer == nil && gatewayURL != "" {
		return errors.New("runtime: TOOL_SIGNING_KEY_FILE (or TOOL_SIGNING_KEY_BAO) is required when MCP_GATEWAY_URL is set")
	}
	if signer == nil || gatewayURL == "" {
		mcpTargets = nil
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
	maxStepsCeiling, err := parseMaxStepsCeiling(os.Getenv("MAX_STEPS_CEILING"))
	if err != nil {
		return err
	}
	// An archive must outlive the sandbox it came from. A WORKSPACE_TTL below
	// SANDBOX_MAX_LIFETIME loses users' files, so it is a startup error.
	workspaceTTL, err := natsx.WorkspaceTTLFromEnv()
	if err != nil {
		return fmt.Errorf("runtime: %w", err)
	}
	if err := natsx.CheckWorkspaceTTL(workspaceTTL, lifetime); err != nil {
		return fmt.Errorf("runtime: %w", err)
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
	coreJS, err := jetstream.New(nc)
	if err != nil {
		return fmt.Errorf("runtime: jetstream: %w", err)
	}
	keysNC, err := natsx.ConnectKeys(natsx.Options{
		URL:       natsURL,
		Name:      "runtime-keys",
		CAFile:    os.Getenv("NATS_CA"),
		User:      os.Getenv("KEYS_NATS_USER"),
		Password:  os.Getenv("KEYS_NATS_PASSWORD"),
		CredsFile: os.Getenv("KEYS_NATS_CREDS"),
	})
	if err != nil {
		return fmt.Errorf("runtime: KEYS connection: %w", err)
	}
	defer keysNC.Close()
	keysJS, err := jetstream.New(keysNC)
	if err != nil {
		return fmt.Errorf("runtime: KEYS jetstream: %w", err)
	}
	js := natsx.RouteAccounts(coreJS, keysJS)
	if err := natsx.EnsureStreams(ctx, js, 1); err != nil {
		return fmt.Errorf("runtime: ensure streams: %w", err)
	}
	catalogWriter, err := modelcatalog.NewWriter(js, modelcatalog.WriterConfig{
		Models:       models,
		Classes:      modelClasses,
		DefaultModel: models[0],
		Fetch: func(ctx context.Context) (map[string]int, error) {
			return modelcatalog.FetchLiteLLM(ctx, litellmURL, os.Getenv("LITELLM_API_KEY"))
		},
	})
	if err != nil {
		return fmt.Errorf("runtime: model catalog: %w", err)
	}
	go runModelCatalog(ctx, catalogWriter, modelCatalogInterval, slog.Default())
	// The issuer registry is loaded from the issuers KV bucket and watched: a
	// bad entry stops the runtime at start-up and a later change reaches the run
	// step before it uses an issuer.
	production, err := productionEnv()
	if err != nil {
		return err
	}
	appIssuers, err := loadIssuerRegistry(ctx, js, production)
	if err != nil {
		return err
	}
	// The core holds the unwrap step: sandbox nodes only ever receive the
	// plaintext DEK for the threads they were assigned.
	keys, err := natsx.KeyManagerFromEnv(ctx)
	if err != nil {
		return fmt.Errorf("runtime: %w", err)
	}
	if closer, ok := keys.(keyring.Closer); ok {
		defer func() { _ = closer.Close() }()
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
	go reportRegistryAge(ctx, appIssuers)

	// A switch must reach work that is already executing, not only the next
	// journaled decision. The ingress is how a process outside the invocation
	// interrupts a sandbox, denies an approval, or asks a run to cancel.
	// Every handler call this process makes through the ingress carries a
	// runtime-internal caller token; RunSignals/Transition requires one.
	callerSigner, callerRegistry, err := loadCallerAuth(ctx, production)
	if err != nil {
		return err
	}
	callerReplay, err := callerauth.OpenReplay(ctx, js)
	if err != nil {
		return fmt.Errorf("runtime: caller replay store: %w", err)
	}
	ingressURL := envOr("RESTATE_INGRESS", "http://127.0.0.1:8080")
	ingressHC, err := restatex.NewIngressClient(ingressURL, os.Getenv(restatex.IngressCAFileEnv))
	if err != nil {
		return fmt.Errorf("runtime: %w", err)
	}
	ingress := &restatex.Ingress{BaseURL: ingressURL, HC: ingressHC, Caller: callerSigner}
	switches, stopSwitches := watcher.Subscribe()
	defer stopSwitches()
	go stopInFlight(ctx, switches, ingress)

	// The runtime's age identity opens inputs the app encrypted to it and is
	// published at /.well-known/age-recipient. Without a file it is ephemeral,
	// so encrypted input survives only this process.
	inputIdentity, ephemeralIdentity, err := agex.LoadOrGenerate(os.Getenv("INPUT_AGE_IDENTITY_FILE"))
	if err != nil {
		return fmt.Errorf("runtime: input age identity: %w", err)
	}
	if ephemeralIdentity {
		slog.Warn("runtime: INPUT_AGE_IDENTITY_FILE is unset; using an ephemeral age identity",
			"recipient", agex.Recipient(inputIdentity))
	}

	catalog, err := loadSkillCatalog(os.Getenv("SKILLS_DIR"))
	if err != nil {
		return err
	}
	// The shared skill store has its own connection, in the SKILLS account
	// that sandbox nodes cannot reach. production was read above, with the
	// caller wiring.
	skillNC, skillJS, err := skillStoreConnection(ctx, production, natsx.Options{
		URL:    natsURL,
		CAFile: os.Getenv("NATS_CA"),
	})
	if err != nil {
		return err
	}
	if skillNC != nil {
		defer skillNC.Close()
	}
	if _, err := skillLoadMemory(); err != nil {
		return err
	}
	skillSource, err := newSkillSource(func(data []byte) ([]byte, error) {
		return agex.DecryptIfEncrypted(data, inputIdentity)
	}, skillJS, keys)
	if err != nil {
		return err
	}
	outputs := outputgrant.NewUploader(outputgrant.Config{
		RequireEncryption: boolEnvDefault("REQUIRE_OUTPUT_ENCRYPTION", true),
		PlaintextTenants:  envList("OUTPUT_PLAINTEXT_TENANTS"),
		AllowedHosts:      envList("OUTPUT_URL_HOSTS"),
		AllowPrivate:      boolEnvDefault("OUTPUT_ALLOW_PRIVATE", false),
	})

	base := append(tools.Builtins(), tools.WebTools(tools.WebConfig{
		SearxURL: os.Getenv("SEARXNG_URL"),
		// fetch_url takes its URL from the model, so the client that dials it
		// must refuse private addresses on every redirect hop.
		HTTP: netguard.Client(30 * time.Second),
	})...)
	base = append(base, tools.SandboxTools()...)
	registry := tools.NewRegistry(base...)
	if gatewayURL != "" {
		if len(mcpTargets) == 0 {
			slog.Warn("runtime: MCP_TARGETS is empty; MCP tool calls will be refused because no token audience can be chosen")
		}
		go discoverMCPTools(ctx, gatewayURL, registry, base, signer, mcpTargets)
	}
	windows := map[string]int{}
	if fetched, err := loadModelWindows(ctx, litellmURL, os.Getenv("LITELLM_API_KEY")); err != nil {
		// The runtime works without the model list: every model then uses
		// DefaultContextWindow. It is a warning, not a startup failure.
		slog.Warn("runtime: model windows unavailable; using defaults", "error", err)
	} else {
		windows = fetched
	}
	// The per-app model keys and the tenancy-tag secret come from OpenBao with
	// the runtime's own identity (OpenBao is already required for workspace
	// encryption above). Every model call carries LiteLLM metadata, so the
	// resolver is always configured; an unreadable secret refuses the call
	// (model_key_unavailable).
	baoTokens, err := baoauth.NewTokenSource(baoauth.ConfigFromEnv())
	if err != nil {
		return fmt.Errorf("runtime: OpenBao auth: %w", err)
	}
	modelKeys, err := modelkeys.New(modelkeys.Config{
		Address:        os.Getenv("OPENBAO_ADDR"),
		TokenSource:    baoTokens,
		ModelKeysMount: os.Getenv("OPENBAO_MODEL_KEYS_MOUNT"),
		RuntimeMount:   os.Getenv("OPENBAO_RUNTIME_MOUNT"),
	})
	if err != nil {
		return fmt.Errorf("runtime: model keys: %w", err)
	}
	pub := events.NewPublisher(js)
	records, err := runrecord.Open(ctx, js)
	if err != nil {
		return fmt.Errorf("runtime: run records: %w", err)
	}
	approvals, err := approvalstate.Open(ctx, js)
	if err != nil {
		return fmt.Errorf("runtime: approval state: %w", err)
	}
	appControls, err := appcontrols.Open(ctx, js)
	if err != nil {
		return fmt.Errorf("runtime: app controls: %w", err)
	}
	workflow := &agent.RunWorkflow{
		LLM:              llm.NewOpenAICompatible(litellmURL, os.Getenv("LITELLM_API_KEY"), nil),
		Model:            models[0],
		Models:           models,
		ModelClasses:     modelClasses,
		ModelWindows:     windows,
		DefaultLabel:     envOr("DEFAULT_LABEL", "internal"),
		IdleTimeoutMax:   idleMax,
		MaxStepsCeiling:  maxStepsCeiling,
		Image:            image,
		SandboxImages:    sandboxImages,
		ImageTools:       imageTools,
		Registry:         registry,
		DestructiveTools: destructiveTools,
		TargetArgs:       targetArgs,
		Signer:           signer,
		BaselineTools:    baselineTools,
		Skills:           catalog,
		SkillSource:      skillSource,
		Controls:         watcher,
		AppControls:      appControls,
		Ingress:          ingress,
		Outputs:          outputs,
		Pub:              pub,
		Audit:            js,
		JS:               js,
		Keys:             keys,
		Issuers:          appIssuers,
		Records:          records,
		Approvals:        approvals,
		ModelKeys:        modelKeys,
		AbandonKeys:      modelKeys,
		MCPKeys:          modelKeys,
	}
	go agent.WatchIssuerCapabilityRemovals(ctx, appIssuers, workflow)
	// The hold sweeper expires held approvals at their held_until through the
	// run's outbox, which pushes approval_resolved{expired} (§9a, §17).
	go agent.SweepHeldExpiries(ctx, workflow, heldSweepInterval)

	// Run signals (§17): the outbox object seals pending bodies under run keys
	// and the delivery service pushes them to each app's signals endpoint.
	signalSealer := &runsignals.Sealer{JS: js, Keys: keys}
	signalBacklog, err := runsignals.OpenBacklog(ctx, js)
	if err != nil {
		return fmt.Errorf("runtime: signal backlog: %w", err)
	}
	signalDelivery := &runsignals.Delivery{
		Records:      records,
		Signer:       signer,
		DeploymentID: envOr("DEPLOYMENT_ID", "agent-runtime:dev"),
		Sealer:       signalSealer,
	}
	signalDelivery.Issuers = appIssuers
	signalObject := &runsignals.Object{
		Approvals: approvals,
		Sealer:    signalSealer,
		Audit:     true,
		Backlog:   signalBacklog,
	}
	// One verifier for every public handler: public means signed (R3 Task
	// 16g), so every gate (RunGate, ThreadGate, RunSignalsGate,
	// ApprovalDeliveryGate, SandboxGate) and AppControl verifies with it.
	callerVerifier := &callerauth.Verifier{Registry: callerRegistry, Replay: callerReplay}
	if err := signalObject.Validate(); err != nil {
		return fmt.Errorf("runtime: run signals: %w", err)
	}
	sandbox := &session.Object{NC: nc, JS: js, Keys: keys, Fence: records}

	// The stuck-work, signal backlog and control gauges (Task 14b): a 30 s
	// scan of the live sets in its own goroutine, never on a request path.
	// The live-set repair pass runs on one instance at a time (the holder of a
	// KV lease, every five minutes, released on shutdown); that instance's
	// scanner is also the only one that reads records and queues to
	// reconcile. The queue is read through RunSignals/QueueState, which
	// answers only presence and length.
	opsLeases, err := opsgauges.OpenLeases(ctx, js)
	if err != nil {
		return fmt.Errorf("runtime: ops leases: %w", err)
	}
	repairer := &opsgauges.Repairer{Runs: records, Approvals: approvals, Leases: opsLeases}
	go repairer.Run(ctx)
	// Backstop archives no Ensure restored (R3 Task 16g): the lease holder
	// deletes those older than the sandbox maximum lifetime plus a day, hourly
	// and bounded per pass.
	go (&session.BackstopSweeper{
		JS: coreJS, Leader: repairer.Holding, Errors: telemetry.NewBackstopSweepErrorsCounter(nil),
		StagingCeilingSwept: telemetry.NewStagingCeilingSweptCounter(nil),
	}).Run(ctx)
	ops := &opsgauges.Scanner{
		Runs:      records,
		Records:   records,
		Approvals: approvals,
		Backlog:   signalBacklog,
		Heads:     runsignals.Heads{Ingress: ingress},
		Controls:  watcher,
		Leader:    repairer.Holding,
	}
	ops.Apps = appIssuers
	go func() {
		if err := ops.Run(ctx); err != nil {
			slog.Warn("runtime: ops gauges unavailable")
		}
	}()

	identityKey := os.Getenv("RESTATE_IDENTITY_PUBLIC_KEY")
	if identityKey == "" {
		return errors.New("runtime: RESTATE_IDENTITY_PUBLIC_KEY is required: the endpoint must reject unsigned requests")
	}

	registered := newRestateServer(identityKey)
	for _, def := range restateDefinitions(restateServices{
		Run:              workflow,
		RunGate:          &agent.RunGate{Callers: callerVerifier},
		Thread:           &agent.ThreadObject{},
		ThreadIndex:      &agent.ThreadIndexObject{},
		ThreadGate:       &agent.ThreadGate{Callers: callerVerifier},
		Signals:          signalObject,
		SignalsGate:      &runsignals.Gate{Callers: callerVerifier},
		SignalDelivery:   signalDelivery,
		SignalAudit:      &runsignals.AuditService{JS: js},
		ApprovalDelivery: &agent.ApprovalDelivery{Approvals: approvals, Resolver: ingress},
		ApprovalGate:     &agent.ApprovalDeliveryGate{Callers: callerVerifier},
		AppControl: &agent.AppControl{
			Controls:  appControls,
			Records:   records,
			Approvals: approvals,
			JS:        js,
			Keys:      keys,
			Callers:   callerVerifier,
		},
		Sandbox:     sandbox,
		SandboxGate: &session.Gate{Callers: callerVerifier},
	}) {
		registered = registered.Bind(def)
	}
	srv, err := registered.Handler()
	if err != nil {
		return fmt.Errorf("runtime: restate handler: %w", err)
	}

	httpSrv := &http.Server{
		Addr:              listen,
		Handler:           runtimeHandler(srv, signer, inputIdentity),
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

// heldSweepInterval is how often the hold sweeper looks for held approvals
// past their held_until.
const heldSweepInterval = time.Minute

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// productionEnv reads RUNTIME_ENV. An unknown value is a start-up error, not a
// silent fall back to development: a typo must not disable the production checks.
func productionEnv() (bool, error) {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("RUNTIME_ENV"))) {
	case "", "dev", "development":
		return false, nil
	case "production":
		return true, nil
	default:
		return false, errors.New("runtime: RUNTIME_ENV must be development or production")
	}
}

// boolEnvDefault reads a boolean whose unset value is fallback. A malformed
// value keeps the fallback, which is the safe choice for both encryption
// settings: REQUIRE defaults to true and ALLOW_PRIVATE to false.
func boolEnvDefault(key string, fallback bool) bool {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		slog.Warn("runtime: ignoring malformed boolean", "key", key)
		return fallback
	}
	return v
}

// newRestateServer builds the SDK endpoint. A non-empty identity key makes
// every request validate Restate's signature; the key is the public half of
// the private key the Restate server signs with. It is deliberately a helper
// so the endpoint's identity requirement is exercised by a test.
func newRestateServer(identityKey string) *server.Restate {
	// The SDK logs every invocation's id; keep it to debug lines.
	srv := server.NewRestate().WithLogger(withoutInvocationIDs(slog.Default().Handler()), true)
	if identityKey != "" {
		srv = srv.WithIdentityV1(identityKey)
	}
	return srv
}

// runtimeHandler serves the Restate endpoint, the tool-token JWKS, the age
// recipient and the control staleness gauge (and every other expvar) under
// /debug/vars.
func runtimeHandler(srv http.Handler, signer *toolauth.Signer, recipients ...*age.X25519Identity) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/debug/vars", expvar.Handler())
	if signer != nil {
		mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
			data := signer.JWKS()
			if data == nil {
				http.Error(w, "no signing key", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			// A rotation must be visible to a verifier promptly; the poll is
			// cheap and the tokens are short-lived.
			w.Header().Set("Cache-Control", "public, max-age=60")
			_, _ = w.Write(data)
		})
	}
	for _, identity := range recipients {
		if identity == nil {
			continue
		}
		recipient := agex.Recipient(identity)
		mux.HandleFunc("/.well-known/age-recipient", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte(recipient + "\n"))
		})
		break
	}
	// Each Restate request gets a log scope, so the SDK's own lines carry the
	// ids its handler binds (telemetry.BindLogScope).
	mux.Handle("/", telemetry.LogScopeHandler(srv))
	return mux
}

// envList reads a comma-separated list from the environment, dropping empty
// entries and surrounding spaces. It is used for operator configuration, never
// for request data.
func envList(key string) []string {
	raw := os.Getenv(key)
	if raw == "" {
		return nil
	}
	out := make([]string, 0)
	for _, item := range strings.Split(raw, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// parseSandboxImages reads the deployment's sandbox-image allowlist. Unset
// means the single deployment image, so existing deployments keep exactly one
// choice. The deployment default must be on the list, and every name has to be
// safe to use as an object key or VM image file name.
func parseSandboxImages(raw, defaultImage string) ([]string, error) {
	if !natsx.ValidID(defaultImage) {
		return nil, fmt.Errorf("runtime: SANDBOX_IMAGE: %w", natsx.ErrInvalidID)
	}
	if strings.TrimSpace(raw) == "" {
		return []string{defaultImage}, nil
	}

	seen := make(map[string]bool)
	images := make([]string, 0)
	for _, part := range strings.Split(raw, ",") {
		name := strings.TrimSpace(part)
		if name == "" {
			continue
		}
		if !natsx.ValidID(name) {
			return nil, fmt.Errorf("runtime: SANDBOX_IMAGES: %q: %w", name, natsx.ErrInvalidID)
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		images = append(images, name)
	}
	if !seen[defaultImage] {
		return nil, fmt.Errorf("runtime: SANDBOX_IMAGES must contain SANDBOX_IMAGE %q", defaultImage)
	}
	return images, nil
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

// reportRegistryAge records agentruntime.registry.age every
// controlStaleInterval: zero while the issuer registry's KV watch is current,
// the seconds since it went stale otherwise.
func reportRegistryAge(ctx context.Context, issuers *appauth.Registry) {
	if issuers == nil {
		return
	}
	ticker := time.NewTicker(controlStaleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			telemetry.Metrics().RegistryAge.Record(ctx, issuers.StaleSeconds())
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

// parseMaxStepsCeiling reads MAX_STEPS_CEILING, the most steps a skill's
// x-runtime.max-steps may raise a run to. Unset is agent.DefaultMaxStepsCeiling.
// A value that is not a number, or one below the default step budget, is a
// startup error: it would silently lower every run's limit.
func parseMaxStepsCeiling(raw string) (int, error) {
	if raw == "" {
		return agent.DefaultMaxStepsCeiling, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("runtime: MAX_STEPS_CEILING: %w", err)
	}
	if n < agent.DefaultMaxSteps {
		return 0, fmt.Errorf("runtime: MAX_STEPS_CEILING must be at least %d", agent.DefaultMaxSteps)
	}
	return n, nil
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
func discoverMCPTools(ctx context.Context, url string, registry *tools.Registry, base []tools.Tool, signer *toolauth.Signer, targets []string) {
	last := -1
	for {
		wait := mcpRefreshInterval
		token := ""
		if signer != nil {
			var err error
			token, err = signer.MintService("agentgateway", "tools/list")
			if err != nil {
				slog.Warn("mcp: cannot mint the discovery token; retrying", "error", err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(mcpRetryInterval):
					continue
				}
			}
		}
		cfg := tools.DiscoverConfig{URL: url, Token: token}
		if len(targets) == 1 {
			// A single-target gateway does not prefix its exposed tool names.
			cfg.Target = targets[0]
		} else {
			cfg.Targets = targets
		}
		discovered, err := tools.Discover(ctx, cfg)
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

// loadSkillCatalog loads SKILLS_DIR, a comma-separated list of directories of
// skill folders, into one catalog. Unset means no catalog; a skill name found
// in two directories is a startup error naming both paths.
func loadSkillCatalog(raw string) (*skills.Catalog, error) {
	dirs := skills.ParseDirList(raw)
	if len(dirs) == 0 {
		return nil, nil
	}
	catalog, err := skills.LoadCatalogDirs(dirs)
	if err != nil {
		return nil, fmt.Errorf("runtime: load skills: %w", err)
	}
	return catalog, nil
}

// newSkillSource builds the run token's skill source from configuration.
// signed-url is the production default: the app's run token carries one URL
// per skill, and the runtime holds no credential for the bundle store. dir is
// the development source; endpoint is for a central skill service.
//
// The signed-url and endpoint sources sit behind the tenant's shared skill
// store (skills-<tenant key>), so a replay on any node reloads its skills
// without the source. Without a key manager the store is disabled and the
// source is used alone.
func newSkillSource(decrypt func([]byte) ([]byte, error), js jetstream.JetStream, keys keyring.KeyManager) (skills.Source, error) {
	name := envOr("SKILL_SOURCE", "signed-url")
	switch name {
	case "dir":
		dirs := skills.ParseDirList(os.Getenv("SKILLS_DIR"))
		if len(dirs) == 0 {
			return nil, errors.New("runtime: SKILLS_DIR is required when SKILL_SOURCE=dir")
		}
		slog.Info("runtime: skill source", "source", name, "dirs", len(dirs))
		return skills.NewDirSource(dirs...), nil
	case "signed-url":
		cache, err := skillCache()
		if err != nil {
			return nil, err
		}
		hosts := splitList(os.Getenv("SKILL_URL_HOSTS"))
		if len(hosts) == 0 {
			// Not fatal: a run with no skills still works, and no URL can be
			// fetched until an operator names a host.
			slog.Warn("runtime: SKILL_URL_HOSTS is empty; every signed skill URL will be refused")
		}
		slog.Info("runtime: skill source", "source", name, "hosts", len(hosts))
		return withSkillStore(skills.NewSignedURLSource(skills.SourceConfig{
			AllowedHosts: hosts,
			Cache:        cache,
			Logger:       slog.Default(),
			Decrypt:      decrypt,
		}), cache, js, keys), nil
	case "endpoint":
		cache, err := skillCache()
		if err != nil {
			return nil, err
		}
		endpoint := os.Getenv("SKILLS_ENDPOINT")
		if endpoint == "" {
			return nil, errors.New("runtime: SKILLS_ENDPOINT is required when SKILL_SOURCE=endpoint")
		}
		slog.Info("runtime: skill source", "source", name)
		return withSkillStore(skills.NewEndpointSource(endpoint, os.Getenv("SKILLS_TOKEN"), cache, slog.Default()), cache, js, keys), nil
	default:
		return nil, fmt.Errorf("runtime: unknown SKILL_SOURCE %q (want signed-url, endpoint or dir)", name)
	}
}

// skillStoreConnection opens the shared skill store's own NATS connection, an
// identity in the SKILLS account that no other process (sandbox nodes
// included) belongs to. It is configured like the main connection, on the
// same NATS_URL and NATS_CA: SKILL_STORE_NATS_CREDS names a credentials file
// (production), or SKILL_STORE_NATS_USER and SKILL_STORE_NATS_PASSWORD give a
// development user.
//
// Unconfigured, production (RUNTIME_ENV=production) refuses to start, as it
// does without a key manager; development returns no connection and the
// store is disabled. Production also takes credentials only (no user and
// password), and refuses a connection that can see the runtime's RUN_EVENTS
// stream: that connection is not in an account of its own.
func skillStoreConnection(ctx context.Context, production bool, base natsx.Options) (*nats.Conn, jetstream.JetStream, error) {
	creds := os.Getenv("SKILL_STORE_NATS_CREDS")
	user := os.Getenv("SKILL_STORE_NATS_USER")
	password := os.Getenv("SKILL_STORE_NATS_PASSWORD")
	if production && (user != "" || password != "") {
		return nil, nil, errors.New("runtime: in production the skill store connection takes SKILL_STORE_NATS_CREDS only, not SKILL_STORE_NATS_USER/PASSWORD")
	}
	if creds == "" && user == "" {
		if production {
			return nil, nil, errors.New("runtime: SKILL_STORE_NATS_CREDS is required in production: the shared skill store has its own NATS account")
		}
		return nil, nil, nil
	}
	opts := base
	opts.Name = "runtime-skills"
	opts.CredsFile = creds
	opts.User = user
	opts.Password = password
	nc, err := natsx.Connect(opts)
	if err != nil {
		return nil, nil, fmt.Errorf("runtime: skill store NATS: %w", err)
	}
	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return nil, nil, fmt.Errorf("runtime: skill store jetstream: %w", err)
	}
	if production {
		if err := checkSkillAccount(ctx, js); err != nil {
			nc.Close()
			return nil, nil, err
		}
	}
	return nc, js, nil
}

// checkSkillAccount proves the skill store connection is in another account
// than the runtime's: there, the RUN_EVENTS stream the runtime ensured at
// startup does not exist.
func checkSkillAccount(ctx context.Context, js jetstream.JetStream) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := js.Stream(ctx, natsx.StreamRunEvents)
	switch {
	case errors.Is(err, jetstream.ErrStreamNotFound):
		return nil
	case err == nil:
		return fmt.Errorf("runtime: the skill store connection sees the %s stream: it must be in its own NATS account", natsx.StreamRunEvents)
	default:
		return fmt.Errorf("runtime: check the skill store account (looking up %s): %w", natsx.StreamRunEvents, err)
	}
}

// skillLoadMemory reads SKILL_LOAD_MEMORY_BYTES, the node-wide budget for the
// transient memory of concurrent skill loads. A malformed value is a startup
// error rather than a silent default.
func skillLoadMemory() (int64, error) {
	raw := os.Getenv("SKILL_LOAD_MEMORY_BYTES")
	if raw == "" {
		return skills.DefaultLoadMemoryBytes, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return 0, errors.New("runtime: SKILL_LOAD_MEMORY_BYTES must be a positive integer")
	}
	return n, nil
}

// withSkillStore puts the shared skill store in front of src. It is disabled,
// and logged once at startup, when no key manager or no skill store
// connection is configured: the store never holds a bundle it cannot seal,
// and it never lives in an account the nodes share.
func withSkillStore(src skills.Source, cache *skills.Cache, js jetstream.JetStream, keys keyring.KeyManager) skills.Source {
	if keys == nil {
		slog.Warn("runtime: shared skill store disabled; no key manager is configured")
		return src
	}
	if js == nil {
		slog.Warn("runtime: shared skill store disabled; SKILL_STORE_NATS_* is not configured")
		return src
	}
	memory, err := skillLoadMemory()
	if err != nil {
		// run() refused a malformed value at startup; this keeps the default.
		memory = skills.DefaultLoadMemoryBytes
	}
	slog.Info("runtime: shared skill store enabled")
	return skills.WithSharedStore(src, skills.StoreConfig{
		JS: js, Keys: keys, Cache: cache, Logger: slog.Default(), LoadMemoryBytes: memory,
	})
}

// skillCache builds the bounded on-disk bundle cache. A malformed limit is a
// startup error rather than a silent fallback to a different bound.
func skillCache() (*skills.Cache, error) {
	dir := os.Getenv("SKILL_CACHE_DIR")
	if dir == "" {
		dir = skills.DefaultCacheDir()
	}
	maxBytes := skills.DefaultCacheBytes
	if raw := os.Getenv("SKILL_CACHE_MB"); raw != "" {
		mb, err := strconv.Atoi(raw)
		if err != nil || mb <= 0 {
			return nil, errors.New("runtime: SKILL_CACHE_MB must be a positive integer")
		}
		maxBytes = int64(mb) << 20
	}
	cache, err := skills.NewCache(dir, maxBytes)
	if err != nil {
		return nil, fmt.Errorf("runtime: skill cache: %w", err)
	}
	return cache, nil
}

// splitList reads a comma-separated configuration list, dropping empty items.
func splitList(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// loadIssuerRegistry loads the issuer registry from the issuers KV bucket,
// always: there is no setting that turns it off. It refuses an unreachable,
// undecodable or empty registry, because without an issuer no app run can be
// checked and every one would stop at its first step. Apply the registry
// with `artctl issuers apply` before the runtime starts.
func loadIssuerRegistry(ctx context.Context, js jetstream.JetStream, production bool) (*appauth.Registry, error) {
	reg, err := appauth.LoadIssuersFromKV(ctx, js, production)
	if err != nil {
		return nil, fmt.Errorf("runtime: app issuers: %w", err)
	}
	if len(reg.Issuers()) == 0 {
		return nil, errors.New("runtime: the issuer registry is empty: apply it with artctl issuers apply before starting the runtime")
	}
	return reg, nil
}
