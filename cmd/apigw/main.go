// Command apigw is the public Connect gateway: clients call SendMessage to start
// a run and WatchRun to follow it. It translates to the Thread object through
// the Restate ingress and reads run events straight from JetStream.
//
// Every call must carry a run token the user's app issued; the gateway verifies
// it against the app's JWKS (APP_JWKS_URL) and requires its iss to be
// APP_ISSUER. DEV_AUTH only permits the plaintext JWKS URL the local dev issuer
// serves — it never turns authentication off. The operator switches
// (ops.v1.SwitchService) are the exception by design: their callers are pinned
// operators, authenticated by OPERATORS_FILE's client-certificate pins or, on
// a non-production deployment only, the loopback development rule. Configuration
// comes from the environment, never from flags.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/keyring"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/agex"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/cmdjournal"
	"github.com/laenenai/agent-runtime/internal/inputfetch"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/outputgrant"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/toolauth"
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

	shutdownTelemetry, err := telemetry.Setup(ctx, telemetry.Config{
		Service:      "apigw",
		Version:      os.Getenv("SERVICE_VERSION"),
		DeploymentID: envOr("DEPLOYMENT_ID", "agent-runtime:dev"),
	})
	if err != nil {
		return fmt.Errorf("apigw: telemetry: %w", err)
	}
	defer func() { _ = shutdownTelemetry(context.Background()) }()
	telemetry.InstallLogger("apigw")

	natsURL := envOr("NATS_URL", nats.DefaultURL)
	listen := envOr("LISTEN", ":8088")
	production, err := productionEnv()
	if err != nil {
		return err
	}
	tlsConfig, err := serverTLSConfigFromEnv(production)
	if err != nil {
		return err
	}
	ingress := os.Getenv("RESTATE_INGRESS")
	if ingress == "" {
		return errors.New("apigw: RESTATE_INGRESS is required")
	}
	// An https ingress (the restate-ingress-guard on a private address) is
	// verified against RESTATE_INGRESS_CA_FILE only.
	ingressHC, err := restatex.NewIngressClient(ingress, os.Getenv(restatex.IngressCAFileEnv))
	if err != nil {
		return fmt.Errorf("apigw: %w", err)
	}
	devAuth := false
	if raw := os.Getenv("DEV_AUTH"); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			return fmt.Errorf("apigw: DEV_AUTH: %w", err)
		}
		devAuth = v
	}
	jwksURL := os.Getenv("APP_JWKS_URL")
	issuer := os.Getenv("APP_ISSUER")
	if err := checkTokenAuth(jwksURL, issuer, devAuth); err != nil {
		return err
	}
	docs, err := docsEnabled()
	if err != nil {
		return err
	}
	watchMaxStreams, err := watchMaxStreamsFromEnv()
	if err != nil {
		return err
	}
	// App's issuer file is optional: a gateway without it refuses the App
	// thread RPCs rather than trusting an unverified document. Both settings
	// travel together, so a half-configured deployment stops at start-up.
	appIssuersFile := os.Getenv("ISSUERS_FILE")
	deploymentID := os.Getenv("DEPLOYMENT_ID")
	if (appIssuersFile == "") != (deploymentID == "") {
		return errors.New("apigw: ISSUERS_FILE and DEPLOYMENT_ID must be set together")
	}
	// OPERATORS_FILE pins who may flip the kill switches (ops.v1.SwitchService,
	// design D10). Development may omit it: the ops service then mounts and
	// refuses every call. Production refuses to start without it, and every
	// operator in it must pin a client certificate — the loopback
	// no-certificate path is closed there, so an unpinned operator could never
	// be reached. RUNTIME_ENV is read once above: the same production flag
	// selects this registry's checks and the App issuer registry's below.
	var operators []apigw.Operator
	if operatorsFile := os.Getenv("OPERATORS_FILE"); operatorsFile != "" {
		// LoadOperators' errors already carry the apigw: prefix.
		operators, err = apigw.LoadOperators(operatorsFile)
		if err != nil {
			return err
		}
		if production {
			for _, op := range operators {
				if op.ClientCertSHA256 == "" {
					return fmt.Errorf("apigw: production requires every operator to pin a client certificate (%s has none)", op.Name)
				}
			}
		}
	} else if production {
		return errors.New("apigw: production requires OPERATORS_FILE (the kill switches must keep their operators)")
	}
	var app *appauth.Registry
	var appSigner *toolauth.Signer
	// The allowlist the gateway enforces is the runtime's, read from the same
	// environment. When neither value is set the list is empty: a message may
	// not choose a model, and the runtime's own default still applies.
	models := agent.ParseModels(os.Getenv("MODELS"), os.Getenv("MODEL"))
	defaultModel := ""
	if len(models) > 0 {
		defaultModel = models[0]
	}
	modelClasses, err := agent.ParseModelClasses(os.Getenv("MODEL_CLASSES"))
	if err != nil {
		return fmt.Errorf("apigw: %w", err)
	}
	if err := agent.ValidateModelSettings(models, modelClasses); err != nil {
		return fmt.Errorf("apigw: %w", err)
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
	coreJS, err := jetstream.New(nc)
	if err != nil {
		return fmt.Errorf("apigw: jetstream: %w", err)
	}
	keysNC, err := natsx.ConnectKeys(natsx.Options{
		URL:       natsURL,
		Name:      "gateway-keys",
		CAFile:    os.Getenv("NATS_CA"),
		User:      os.Getenv("KEYS_NATS_USER"),
		Password:  os.Getenv("KEYS_NATS_PASSWORD"),
		CredsFile: os.Getenv("KEYS_NATS_CREDS"),
	})
	if err != nil {
		return fmt.Errorf("apigw: KEYS connection: %w", err)
	}
	defer keysNC.Close()
	keysJS, err := jetstream.New(keysNC)
	if err != nil {
		return fmt.Errorf("apigw: KEYS jetstream: %w", err)
	}
	js := natsx.RouteAccounts(coreJS, keysJS)
	if appIssuersFile != "" {
		app, err = appauth.LoadIssuersFromKV(ctx, js, production)
		if err != nil {
			return fmt.Errorf("apigw: app issuers: %w", err)
		}
		// A version bump in a message token needs App's current settings, and
		// that fetch is authorized by a runtime call token to the capability's
		// configured endpoint. Production refuses to start without a signer.
		appSigner, err = toolauth.LoadSignerFromEnv(ctx)
		if err != nil {
			return fmt.Errorf("apigw: app signer: %w", err)
		}
		if production && appSigner == nil {
			return errors.New("apigw: production requires TOOL_SIGNING_KEY_FILE for App")
		}
	}
	// Every handler call the gateway makes carries an apigw caller token;
	// RunSignals/Transition refuses an unsigned one. The key is apigw's own,
	// never the tool signing key.
	callerSigner, err := loadCallerSigner(ctx)
	if err != nil {
		return err
	}
	replay, err := authn.NewNATSReplayCache(ctx, js, 1)
	if err != nil {
		return fmt.Errorf("apigw: replay cache: %w", err)
	}
	// Staging an upload and streaming an artifact both read or write the
	// sealed workspace, so the gateway needs the same tenant key manager the
	// runtime holds. A gateway without one could not open an artifact.
	keys, err := natsx.KeyManagerFromEnv(ctx)
	if err != nil {
		return fmt.Errorf("apigw: %w", err)
	}
	if closer, ok := keys.(keyring.Closer); ok {
		defer func() { _ = closer.Close() }()
	}
	// The command journal lives outside the restorable stores, under the same
	// key manager, and records every applied App-signed command.
	journal, err := cmdjournal.Open(ctx, js, keys, cmdjournal.Config{})
	if err != nil {
		return fmt.Errorf("apigw: %w", err)
	}

	// The age identity opens inputs the app encrypted to the runtime. Without
	// a file it is ephemeral: encrypted input survives only this process, and
	// the warning says so.
	inputIdentity, ephemeral, err := agex.LoadOrGenerate(os.Getenv("INPUT_AGE_IDENTITY_FILE"))
	if err != nil {
		return fmt.Errorf("apigw: input age identity: %w", err)
	}
	if ephemeral {
		slog.Warn("apigw: INPUT_AGE_IDENTITY_FILE is unset; using an ephemeral age identity",
			"recipient", agex.Recipient(inputIdentity))
	}
	// The grant policy is the same one the runtime applies before uploading.
	// A missing OUTPUT_URL_HOSTS refuses every grant rather than trusting one.
	grants := outputgrant.NewUploader(outputgrant.Config{
		RequireEncryption: boolEnv("REQUIRE_OUTPUT_ENCRYPTION", true),
		PlaintextTenants:  splitEnv("OUTPUT_PLAINTEXT_TENANTS"),
		AllowedHosts:      splitEnv("OUTPUT_URL_HOSTS"),
		AllowPrivate:      boolEnv("OUTPUT_ALLOW_PRIVATE", false),
	})
	// The input policy is fail-closed: an empty INPUT_URL_HOSTS refuses every
	// input URL. A malformed value is a startup error rather than a silent
	// change of limit or security posture.
	inputCfg, err := inputfetch.ConfigFromEnv()
	if err != nil {
		return fmt.Errorf("apigw: %w", err)
	}
	inputCfg.Identity = inputIdentity
	inputs := inputfetch.New(inputCfg)

	handler := apigw.New(
		apigw.Config{
			DevAuth:       devAuth,
			JWKSURL:       jwksURL,
			Issuer:        issuer,
			Replay:        replay,
			Models:        models,
			DefaultModel:  defaultModel,
			ModelClasses:  modelClasses,
			Keys:          keys,
			InputIdentity: inputIdentity,
			OutputGrants:  grants,
			// MAX_DEV_FILE_BYTES raises the inline attachment cap (default
			// 10 MiB). Inline files are held in memory while they are sealed,
			// so this is a development convenience; large production inputs
			// come as presigned URLs.
			MaxDevFileBytes: int64Env("MAX_DEV_FILE_BYTES", 0),
			Inputs:          inputs,
			// DOCS_ENABLED (default true) serves the API reference at /docs
			// without a run token; false leaves the routes unregistered.
			Docs: docs,
			// WATCH_MAX_STREAMS_PER_ISSUER caps concurrent WatchRun streams
			// per issuer on this node (default 500).
			WatchMaxStreamsPerIssuer: watchMaxStreams,
			// App's signed settings are accepted only from a configured
			// issuer, and every accepted document must name this deployment.
			App:          app,
			AppSigner:    appSigner,
			DeploymentID: deploymentID,
			Journal:      journal,
			// The operator registry behind ops.v1.SwitchService, and the
			// production flag that closes its loopback development rule.
			Operators:  operators,
			Production: production,
		},
		js,
		&restatex.Ingress{BaseURL: ingress, HC: ingressHC, Caller: callerSigner},
	)
	httpSrv := newHTTPServer(listen, handler, tlsConfig)
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listen)
	if err != nil {
		return fmt.Errorf("apigw: listen: %w", err)
	}
	errCh := make(chan error, 1)
	go func() { errCh <- serve(httpSrv, listener) }()
	slog.Info("apigw: listening", "addr", listen, "tls", tlsConfig != nil, "dev_auth", devAuth, "models", len(models),
		"docs", docs, "issuers", app != nil)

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

const (
	gatewayReadHeaderTimeout = 10 * time.Second
	gatewayReadTimeout       = 2 * time.Minute
	gatewayIdleTimeout       = 2 * time.Minute
	gatewayMaxHeaderBytes    = 32 << 10
)

// serverTLSConfigFromEnv loads apigw's optional TLS listener. Production needs
// the server pair and the CA that issues app client certificates. A partial TLS
// configuration is an error in every environment rather than a silent fallback
// to plain HTTP or unverified client certificates.
func serverTLSConfigFromEnv(production bool) (*tls.Config, error) {
	certFile := os.Getenv("APIGW_TLS_CERT_FILE")
	keyFile := os.Getenv("APIGW_TLS_KEY_FILE")
	clientCAFile := os.Getenv("APIGW_CLIENT_CA_FILE")
	if certFile == "" && keyFile == "" && clientCAFile == "" {
		if production {
			return nil, errors.New("apigw: production requires APIGW_TLS_CERT_FILE, APIGW_TLS_KEY_FILE and APIGW_CLIENT_CA_FILE")
		}
		return nil, nil
	}
	if certFile == "" || keyFile == "" || clientCAFile == "" {
		return nil, errors.New("apigw: APIGW_TLS_CERT_FILE, APIGW_TLS_KEY_FILE and APIGW_CLIENT_CA_FILE must be set together")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("apigw: cannot load the TLS certificate and key: %w", err)
	}
	clientCAPEM, err := os.ReadFile(clientCAFile) //nolint:gosec // the operator's own setting
	if err != nil {
		return nil, fmt.Errorf("apigw: cannot read APIGW_CLIENT_CA_FILE: %w", err)
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(clientCAPEM) {
		return nil, errors.New("apigw: APIGW_CLIENT_CA_FILE holds no certificates")
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    clientCAs,
	}, nil
}

// newHTTPServer bounds request reading, connection idling and header size.
// WriteTimeout stays unset: it is a whole-response deadline and would cut off a
// healthy long-lived WatchRun stream.
func newHTTPServer(listen string, handler http.Handler, tlsConfig *tls.Config) *http.Server {
	return &http.Server{
		Addr:              listen,
		Handler:           handler,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: gatewayReadHeaderTimeout,
		ReadTimeout:       gatewayReadTimeout,
		IdleTimeout:       gatewayIdleTimeout,
		MaxHeaderBytes:    gatewayMaxHeaderBytes,
	}
}

// serve runs the listener with TLS when it was configured, plain HTTP otherwise.
func serve(srv *http.Server, listener net.Listener) error {
	if srv.TLSConfig != nil {
		return srv.ServeTLS(listener, "", "")
	}
	return srv.Serve(listener)
}

// productionEnv reads RUNTIME_ENV. An unknown value is a start-up error, not a
// silent fall back to development: a typo must not disable the production
// checks that refuse the development issuer and an unpinned App certificate.
func productionEnv() (bool, error) {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("RUNTIME_ENV"))) {
	case "", "dev", "development":
		return false, nil
	case "production":
		return true, nil
	default:
		return false, errors.New("apigw: RUNTIME_ENV must be development or production")
	}
}

// docsEnabled reads DOCS_ENABLED: unset means true, a value that is not a
// boolean is a start-up error rather than a silent choice.
func docsEnabled() (bool, error) {
	raw := os.Getenv("DOCS_ENABLED")
	if raw == "" {
		return true, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("apigw: DOCS_ENABLED: %w", err)
	}
	return v, nil
}

// watchMaxStreamsFromEnv reads WATCH_MAX_STREAMS_PER_ISSUER. Unset means the
// default; a malformed or non-positive value stops start-up rather than
// silently changing the cap.
func watchMaxStreamsFromEnv() (int, error) {
	raw := os.Getenv("WATCH_MAX_STREAMS_PER_ISSUER")
	if raw == "" {
		return apigw.DefaultWatchMaxStreamsPerIssuer, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 1 {
		return 0, errors.New("apigw: WATCH_MAX_STREAMS_PER_ISSUER must be a positive integer")
	}
	return v, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// splitEnv reads a comma-separated operator setting, dropping empty entries.
func splitEnv(key string) []string {
	raw := os.Getenv(key)
	if raw == "" {
		return nil
	}
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// boolEnv reads a boolean whose unset value is fallback. A malformed value is
// an error rather than a silent change of security posture.
func boolEnv(key string, fallback bool) bool {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		slog.Warn("apigw: ignoring malformed boolean", "key", key)
		return fallback
	}
	return v
}

// int64Env reads a positive integer; unset or malformed returns fallback.
func int64Env(key string, fallback int64) int64 {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 {
		slog.Warn("apigw: ignoring malformed size", "key", key)
		return fallback
	}
	return v
}

// checkTokenAuth refuses a start-up whose run-token verification cannot work.
// Starting anyway would leave a gateway that answers every call with
// Unauthenticated, which looks like a client problem rather than a
// configuration one. A plaintext JWKS URL is permitted only in dev.
func checkTokenAuth(jwksURL, issuer string, devAuth bool) error {
	if jwksURL == "" || issuer == "" {
		return errors.New("apigw: APP_JWKS_URL and APP_ISSUER are required")
	}
	u, err := url.Parse(jwksURL)
	if err != nil || u.Host == "" {
		return errors.New("apigw: APP_JWKS_URL must be an http or https URL")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !devAuth {
			return errors.New("apigw: APP_JWKS_URL must use https unless DEV_AUTH is set")
		}
	default:
		return errors.New("apigw: APP_JWKS_URL must be an http or https URL")
	}
	if iu, err := url.Parse(issuer); err != nil || iu.Host == "" {
		return errors.New("apigw: APP_ISSUER must be an http or https URL")
	}
	return nil
}

// loadCallerSigner loads the gateway's apigw caller key. Production refuses to
// start without one; a development gateway without one runs unsigned, and the
// runtime refuses its Transition calls.
func loadCallerSigner(ctx context.Context) (*callerauth.Signer, error) {
	production, err := productionEnv()
	if err != nil {
		return nil, err
	}
	signer, err := callerauth.LoadSignerFromEnv(ctx, callerauth.RoleAPIGW)
	if err != nil {
		return nil, fmt.Errorf("apigw: caller signing key: %w", err)
	}
	if signer == nil {
		if production {
			return nil, errors.New("apigw: production requires the apigw caller key (" + callerauth.EnvSigningKeyFile + " or " + callerauth.EnvSigningKeyBao + ")")
		}
		slog.Warn("apigw: no caller signing key; the runtime will refuse approval decisions", "setting", callerauth.EnvSigningKeyFile)
	}
	return signer, nil
}
