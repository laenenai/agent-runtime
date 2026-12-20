// Package restatequeryproxy runs the Restate admin query proxy as the serve
// component restate-query-proxy (R3 Task 16e). It is Standalone: it runs in
// its own process (agent-runtime serve restate-query-proxy), never under
// serve all and never beside another component, because it alone holds the
// Restate admin URL and credential.
package restatequeryproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/pflag"

	"github.com/laenenai/agent-runtime/internal/restateadmin"
	"github.com/laenenai/agent-runtime/internal/serve"
	"github.com/laenenai/agent-runtime/internal/settings"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// The component's setting names.
const (
	flagAddr      = "restate-query-proxy-addr"
	flagAdminURL  = "restate-admin-url"
	flagTokenFile = "restate-admin-token-file"
)

// DefaultAddr is the proxy's default listen address: loopback only.
const DefaultAddr = "127.0.0.1:19071"

// AdminSettingNames are the flag names that carry the admin URL or its
// credential; every other component refuses them.
func AdminSettingNames() []string { return []string{flagAdminURL, flagTokenFile} }

// Component is the restate-query-proxy serve component.
type Component struct {
	addr      string
	adminURL  string
	tokenFile string
}

// New returns the component; Configure reads its settings.
func New() *Component { return &Component{} }

// Name implements serve.Component.
func (*Component) Name() string { return "restate-query-proxy" }

// Standalone implements serve.Standalone.
func (*Component) Standalone() bool { return true }

// Settings returns the component's operator settings.
func (*Component) Settings() []settings.Setting {
	return []settings.Setting{
		{
			Name:    flagAddr,
			Env:     "RESTATE_QUERY_PROXY_ADDR",
			Default: DefaultAddr,
			Help:    "restate-query-proxy listen address: loopback or a private IP, never all interfaces",
			Kind:    settings.KindString,
		},
		{
			Name:    flagAdminURL,
			Env:     "RESTATE_ADMIN_URL",
			Default: "",
			Help:    "restate-query-proxy only: the Restate admin API base URL",
			Kind:    settings.KindString,
		},
		{
			Name:    flagTokenFile,
			Env:     "RESTATE_ADMIN_TOKEN_FILE",
			Default: "",
			Help:    "restate-query-proxy only: file holding a bearer token for the Restate admin API",
			Kind:    settings.KindString,
		},
	}
}

// Configure implements serve.Configurable.
func (c *Component) Configure(fs *pflag.FlagSet) error {
	c.addr = settings.String(fs, flagAddr)
	c.adminURL = settings.String(fs, flagAdminURL)
	c.tokenFile = settings.String(fs, flagTokenFile)
	return restateadmin.ValidateListenAddr(c.addr)
}

// Start implements serve.Component. It validates the listen address and the
// admin URL, reads the token file, and listens; a bad setting fails start-up
// before the listener opens.
func (c *Component) Start(ctx context.Context, deps *serve.Shared) (serve.Running, error) {
	if err := restateadmin.ValidateListenAddr(c.addr); err != nil {
		return nil, fmt.Errorf("restate-query-proxy: %w", err)
	}
	if c.adminURL == "" {
		return nil, errors.New("restate-query-proxy: RESTATE_ADMIN_URL is required")
	}
	var token string
	if c.tokenFile != "" {
		raw, err := os.ReadFile(c.tokenFile)
		if err != nil {
			// The path is the operator's own setting; the error names no
			// content.
			return nil, errors.New("restate-query-proxy: cannot read RESTATE_ADMIN_TOKEN_FILE")
		}
		token = strings.TrimSpace(string(raw))
	}
	prov, err := deps.Telemetry(c.Name())
	if err != nil {
		return nil, fmt.Errorf("restate-query-proxy: %w", err)
	}
	refused := telemetry.NewQueryProxyRefusedCounter(prov.Meter)
	proxy, err := restateadmin.NewProxy(restateadmin.ProxyConfig{AdminURL: c.adminURL, Token: token, Refused: &refused})
	if err != nil {
		return nil, fmt.Errorf("restate-query-proxy: %w", err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", c.addr)
	if err != nil {
		return nil, fmt.Errorf("restate-query-proxy: listen: %w", err)
	}
	srv := &http.Server{Handler: proxy, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second}
	compCtx, cancel := context.WithCancel(ctx)
	r := &running{compCtx: compCtx, cancel: cancel, srv: srv, addr: ln.Addr().String(), errCh: make(chan error, 1)}
	go func() { r.errCh <- srv.Serve(ln) }()
	return r, nil
}

type running struct {
	compCtx context.Context
	cancel  context.CancelFunc
	srv     *http.Server
	addr    string
	errCh   chan error
}

// Addr is the bound listen address.
func (r *running) Addr() string { return r.addr }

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

// Stop shuts the server down within ctx's deadline.
func (r *running) Stop(ctx context.Context) error {
	r.cancel()
	if err := r.srv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
