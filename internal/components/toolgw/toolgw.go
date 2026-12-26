// Package toolgw runs the MCP tool gateway as a serve component of
// agent-runtime.
package toolgw

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/baoauth"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/serve"
	"github.com/laenenai/agent-runtime/internal/settings"
	"github.com/laenenai/agent-runtime/internal/toolgw"
)

// Config is one toolgw component's configuration.
type Config struct {
	Addr               string
	JWKSURL            string
	NATS               natsx.Options
	KeysNATS           natsx.Options
	Production         bool
	AllowLocal         bool
	StaleAfter         time.Duration
	MaxRequestBytes    int64
	OpenBaoAddress     string
	OpenBaoToken       string
	OpenBaoTokenSource baoauth.TokenSource
	OpenBaoMount       string
}

// Component is the toolgw serve component.
type Component struct {
	cfg Config
}

// New returns a toolgw component with cfg.
func New(cfg Config) *Component { return &Component{cfg: cfg} }

// Name implements serve.Component.
func (c *Component) Name() string { return "toolgw" }

// Settings returns the component's operator settings.
func (c *Component) Settings() []settings.Setting {
	return []settings.Setting{
		{
			Name:    "toolgw-addr",
			Env:     "TOOLGW_ADDR",
			Default: ":13010",
			Help:    "address of the toolgw MCP listener",
			Kind:    settings.KindString,
		},
		{
			Name:    "toolgw-jwks-url",
			Env:     "TOOLGW_JWKS_URL",
			Default: "",
			Help:    "URL of the runtime's JWKS for verifying tool tokens",
			Kind:    settings.KindString,
		},
		{
			Name:    "nats-url",
			Env:     "NATS_URL",
			Default: nats.DefaultURL,
			Help:    "NATS server URL",
			Kind:    settings.KindString,
		},
		{
			Name:    "nats-ca",
			Env:     "NATS_CA",
			Default: "",
			Help:    "path to the CA certificate for NATS TLS",
			Kind:    settings.KindString,
		},
		{
			Name:    "nats-user",
			Env:     "NATS_USER",
			Default: "",
			Help:    "NATS username",
			Kind:    settings.KindString,
		},
		{
			Name:    "nats-password",
			Env:     "NATS_PASSWORD",
			Default: "",
			Help:    "NATS password",
			Kind:    settings.KindString,
		},
		{
			Name:    "nats-creds",
			Env:     "NATS_CREDS",
			Default: "",
			Help:    "path to a NATS credentials file",
			Kind:    settings.KindString,
		},
		{
			Name:    "keys-nats-user",
			Env:     "KEYS_NATS_USER",
			Default: "",
			Help:    "KEYS account NATS username",
			Kind:    settings.KindString,
		},
		{
			Name:    "keys-nats-password",
			Env:     "KEYS_NATS_PASSWORD",
			Default: "",
			Help:    "KEYS account NATS password",
			Kind:    settings.KindString,
		},
		{
			Name:    "keys-nats-creds",
			Env:     "KEYS_NATS_CREDS",
			Default: "",
			Help:    "path to a KEYS account NATS credentials file",
			Kind:    settings.KindString,
		},
	}
}

// baoAuthConfig assembles the component's OpenBao configuration from the
// environment and the component overrides. The component's own Production
// flag marks the configuration production too, so static-token auth
// triggers the S-14 warning on that flag alone even when RUNTIME_ENV does
// not say production.
func baoAuthConfig(cfg Config) baoauth.Config {
	baoCfg := baoauth.ConfigFromEnv()
	if cfg.OpenBaoAddress != "" {
		baoCfg.Address = cfg.OpenBaoAddress
	}
	if cfg.OpenBaoToken != "" {
		baoCfg.Token = cfg.OpenBaoToken
	}
	if cfg.Production {
		baoCfg.Production = true
	}
	return baoCfg
}

// Start implements serve.Component. It opens the component's own NATS-backed
// watchers and the MCP HTTP listener. Readiness is reported by /healthz and
// /readyz; an invalid configuration fails start-up before a listener opens.
func (c *Component) Start(ctx context.Context, deps *serve.Shared) (serve.Running, error) {
	if c.cfg.Addr == "" {
		return nil, errors.New("toolgw: TOOLGW_ADDR is required")
	}
	if c.cfg.JWKSURL == "" {
		return nil, errors.New("toolgw: TOOLGW_JWKS_URL is required")
	}
	compCtx, cancel := context.WithCancel(ctx)

	nc, err := deps.NATS(c.cfg.NATS)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("toolgw: %w", err)
	}
	coreJS, err := jetstream.New(nc)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("toolgw: jetstream: %w", err)
	}
	keysNC, err := deps.NATS(c.cfg.KeysNATS)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("toolgw: KEYS connection: %w", err)
	}
	keysJS, err := jetstream.New(keysNC)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("toolgw: KEYS jetstream: %w", err)
	}
	js := natsx.RouteAccounts(coreJS, keysJS)
	registry, err := appauth.LoadIssuersFromKV(compCtx, js, c.cfg.Production)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("toolgw: issuer registry: %w", err)
	}
	watcher, err := controls.NewWatcher(compCtx, js)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("toolgw: controls watcher: %w", err)
	}
	baoCfg := baoAuthConfig(c.cfg)
	baoTokens := c.cfg.OpenBaoTokenSource
	if baoTokens == nil && (baoCfg.Address != "" || baoCfg.Token != "" || baoCfg.Auth != "") {
		baoTokens, err = baoauth.NewTokenSource(baoCfg)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("toolgw: OpenBao auth: %w", err)
		}
	}
	baoMount := c.cfg.OpenBaoMount
	if baoMount == "" {
		baoMount = os.Getenv("OPENBAO_TOOLGW_MOUNT")
	}
	gw, err := toolgw.New(compCtx, js, toolgw.Config{
		JWKSURL:            c.cfg.JWKSURL,
		Registry:           registry,
		Controls:           watcher,
		AllowLocal:         c.cfg.AllowLocal,
		StaleAfter:         c.cfg.StaleAfter,
		MaxRequestBytes:    c.cfg.MaxRequestBytes,
		Production:         c.cfg.Production,
		OpenBaoAddress:     baoCfg.Address,
		OpenBaoToken:       baoCfg.Token,
		OpenBaoTokenSource: baoTokens,
		OpenBaoMount:       baoMount,
	})
	if err != nil {
		cancel()
		return nil, err
	}

	mux := http.NewServeMux()
	mux.Handle("/mcp", gw.Handler())
	health := gw.HealthHandler()
	mux.Handle("/healthz", health)
	mux.Handle("/readyz", health)

	ln, err := (&net.ListenConfig{}).Listen(compCtx, "tcp", c.cfg.Addr)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("toolgw: listen: %w", err)
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	r := &running{compCtx: compCtx, cancel: cancel, srv: srv, errCh: make(chan error, 1)}
	go func() { r.errCh <- srv.Serve(ln) }()
	return r, nil
}

type running struct {
	compCtx context.Context
	cancel  context.CancelFunc
	srv     *http.Server
	errCh   chan error
}

// Wait blocks until the server exits or the component's context is cancelled.
func (r *running) Wait() error {
	select {
	case err := <-r.errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-r.compCtx.Done():
		return nil
	}
}

// Stop cancels the component's watchers and shuts down the HTTP server within
// ctx's deadline.
func (r *running) Stop(ctx context.Context) error {
	r.cancel()
	if err := r.srv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
