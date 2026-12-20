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
	"time"

	"github.com/spf13/pflag"

	"github.com/laenenai/agent-runtime/internal/restateadmin"
	"github.com/laenenai/agent-runtime/internal/serve"
	"github.com/laenenai/agent-runtime/internal/settings"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// The component's setting names.
const (
	flagAddr            = "restate-query-proxy-addr"
	flagAdminURL        = "restate-admin-url"
	flagAdminTokenFile  = "restate-admin-token-file"
	flagClientTokenFile = "restate-query-proxy-token-file" //nolint:gosec // a flag name, not a credential
)

// DefaultAddr is the proxy's default listen address: loopback only.
const DefaultAddr = "127.0.0.1:19071"

// Server bounds: every phase of a connection and the header size.
const (
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 10 * time.Second
	writeTimeout      = 30 * time.Second
	idleTimeout       = 60 * time.Second
	maxHeaderBytes    = 8 << 10
)

// AdminSettingNames are the flag names that carry the admin URL or its
// credential; every other component refuses them.
func AdminSettingNames() []string { return []string{flagAdminURL, flagAdminTokenFile} }

// ClientTokenFileFlag is the flag naming the token file the proxy and the
// exporter share.
const ClientTokenFileFlag = flagClientTokenFile

// ClientTokenFileSetting is the shared client token file setting; both the
// proxy and the exporter declare it.
func ClientTokenFileSetting() settings.Setting {
	return settings.Setting{
		Name:    flagClientTokenFile,
		Env:     "RESTATE_QUERY_PROXY_TOKEN_FILE",
		Default: "",
		Help:    "restate-query-proxy and restate-exporter: file holding the bearer token the exporter presents to the proxy (required; read at start)",
		Kind:    settings.KindString,
	}
}

// Component is the restate-query-proxy serve component.
type Component struct {
	addr            string
	adminURL        string
	adminTokenFile  string
	clientTokenFile string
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
			Help:    "restate-query-proxy listen address: loopback or a private IP and a port 1-65535, never all interfaces",
			Kind:    settings.KindString,
		},
		{
			Name:    flagAdminURL,
			Env:     "RESTATE_ADMIN_URL",
			Default: "",
			Help:    "restate-query-proxy only: the Restate admin API base URL (no userinfo)",
			Kind:    settings.KindString,
		},
		{
			Name:    flagAdminTokenFile,
			Env:     "RESTATE_ADMIN_TOKEN_FILE",
			Default: "",
			Help:    "restate-query-proxy only: file holding a bearer token for the Restate admin API (optional; read at start)",
			Kind:    settings.KindString,
		},
		ClientTokenFileSetting(),
	}
}

// Configure implements serve.Configurable.
func (c *Component) Configure(fs *pflag.FlagSet) error {
	c.addr = settings.String(fs, flagAddr)
	c.adminURL = settings.String(fs, flagAdminURL)
	c.adminTokenFile = settings.String(fs, flagAdminTokenFile)
	c.clientTokenFile = settings.String(fs, flagClientTokenFile)
	return restateadmin.ValidateListenAddr(c.addr)
}

// Start implements serve.Component. It validates the listen address and the
// admin URL, reads the token files, and listens; a bad setting fails start-up
// before the listener opens. The only Host the proxy answers is its bound
// address (and localhost:<port> when configured with localhost).
func (c *Component) Start(ctx context.Context, deps *serve.Shared) (serve.Running, error) {
	if err := restateadmin.ValidateListenAddr(c.addr); err != nil {
		return nil, fmt.Errorf("restate-query-proxy: %w", err)
	}
	if c.adminURL == "" {
		return nil, errors.New("restate-query-proxy: RESTATE_ADMIN_URL is required")
	}
	clientToken, err := restateadmin.ReadTokenFile("RESTATE_QUERY_PROXY_TOKEN_FILE", c.clientTokenFile)
	if err != nil {
		return nil, fmt.Errorf("restate-query-proxy: %w", err)
	}
	var adminToken string
	if c.adminTokenFile != "" {
		if adminToken, err = restateadmin.ReadTokenFile("RESTATE_ADMIN_TOKEN_FILE", c.adminTokenFile); err != nil {
			return nil, fmt.Errorf("restate-query-proxy: %w", err)
		}
	}
	prov, err := deps.Telemetry(c.Name())
	if err != nil {
		return nil, fmt.Errorf("restate-query-proxy: %w", err)
	}
	refused := telemetry.NewQueryProxyRefusedCounter(prov.Meter)
	host, port, err := net.SplitHostPort(c.addr)
	if err != nil {
		return nil, fmt.Errorf("restate-query-proxy: %w", err)
	}
	hosts := []string{c.addr}
	if host == "localhost" {
		hosts = append(hosts, net.JoinHostPort("127.0.0.1", port), net.JoinHostPort("::1", port))
	}
	proxy, err := restateadmin.NewProxy(restateadmin.ProxyConfig{
		AdminURL:     c.adminURL,
		AdminToken:   adminToken,
		ClientToken:  clientToken,
		AllowedHosts: hosts,
		Refused:      &refused,
	})
	if err != nil {
		return nil, fmt.Errorf("restate-query-proxy: %w", err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", c.addr)
	if err != nil {
		return nil, fmt.Errorf("restate-query-proxy: listen: %w", err)
	}
	srv := newServer(proxy)
	compCtx, cancel := context.WithCancel(ctx)
	r := &running{compCtx: compCtx, cancel: cancel, srv: srv, addr: ln.Addr().String(), errCh: make(chan error, 1)}
	go func() { r.errCh <- srv.Serve(ln) }()
	return r, nil
}

// newServer is the proxy's HTTP server, bounded in every phase.
func newServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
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
