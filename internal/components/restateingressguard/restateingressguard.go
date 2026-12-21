// Package restateingressguard runs the default-deny edge in front of the
// Restate ingress as the serve component restate-ingress-guard (R3 Task
// 16h). It is Standalone: it runs in its own process (agent-runtime serve
// restate-ingress-guard), never under serve all and never beside another
// component, because it alone may reach the Restate ingress; every other
// process reaches Restate through it.
//
// The paths it forwards come from the runtime's registration
// (restatereg.GuardRoutes: the public handlers that require a signed caller),
// never from configuration; internal/ingressguard holds the request policy.
package restateingressguard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/spf13/pflag"

	"github.com/laenenai/agent-runtime/internal/ingressguard"
	"github.com/laenenai/agent-runtime/internal/restateadmin"
	"github.com/laenenai/agent-runtime/internal/restatereg"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/serve"
	"github.com/laenenai/agent-runtime/internal/settings"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// The component's setting names.
const (
	flagAddr        = "restate-ingress-guard-addr"
	flagUpstream    = "restate-ingress-guard-upstream"
	flagTLSCertFile = "restate-ingress-guard-tls-cert-file"
	flagTLSKeyFile  = "restate-ingress-guard-tls-key-file"
)

// DefaultAddr is the guard's default listen address: loopback only.
const DefaultAddr = "127.0.0.1:19072"

// Server bounds: every phase of a connection and the header size. The read
// timeout covers a 16 MiB body on a slow link; the write timeout covers the
// longest upstream call plus the answer.
const (
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 60 * time.Second
	writeTimeout      = ingressguard.UpstreamTimeout + 30*time.Second
	idleTimeout       = 60 * time.Second
	// maxHeaderBytes fits a caller token (callerauth.MaxTokenBytes) and the
	// other two forwarded headers with room to spare.
	maxHeaderBytes = 16 << 10
)

// Component is the restate-ingress-guard serve component.
type Component struct {
	addr        string
	upstream    string
	tlsCertFile string
	tlsKeyFile  string
}

// New returns the component; Configure reads its settings.
func New() *Component { return &Component{} }

// Name implements serve.Component.
func (*Component) Name() string { return "restate-ingress-guard" }

// Standalone implements serve.Standalone.
func (*Component) Standalone() bool { return true }

// Settings returns the component's operator settings.
func (*Component) Settings() []settings.Setting {
	return []settings.Setting{
		{
			Name:    flagAddr,
			Env:     "RESTATE_INGRESS_GUARD_ADDR",
			Default: DefaultAddr,
			Help:    "restate-ingress-guard listen address: loopback or a private IP and a port 1-65535, never all interfaces",
			Kind:    settings.KindString,
		},
		{
			Name:    flagUpstream,
			Env:     "RESTATE_INGRESS_GUARD_UPSTREAM",
			Default: "",
			Help:    "restate-ingress-guard only: the Restate ingress base URL it forwards to (no userinfo or path)",
			Kind:    settings.KindString,
		},
		{
			Name:    flagTLSCertFile,
			Env:     "RESTATE_INGRESS_GUARD_TLS_CERT_FILE",
			Default: "",
			Help:    "restate-ingress-guard: TLS certificate file; required (with the key) on a private address, optional on loopback",
			Kind:    settings.KindString,
		},
		{
			Name:    flagTLSKeyFile,
			Env:     "RESTATE_INGRESS_GUARD_TLS_KEY_FILE",
			Default: "",
			Help:    "restate-ingress-guard: TLS private key file for the certificate",
			Kind:    settings.KindString,
		},
	}
}

// Configure implements serve.Configurable. The guard never holds a Restate
// admin setting: it refuses one in its environment, as the runtime does.
func (c *Component) Configure(fs *pflag.FlagSet) error {
	if err := restatex.RefuseAdminSettings(os.Environ()); err != nil {
		return err
	}
	c.addr = settings.String(fs, flagAddr)
	c.upstream = settings.String(fs, flagUpstream)
	c.tlsCertFile = settings.String(fs, flagTLSCertFile)
	c.tlsKeyFile = settings.String(fs, flagTLSKeyFile)
	return restateadmin.ValidateListenAddr(c.addr)
}

// Routes are the routes the guard forwards: the runtime's signed public
// handlers, each with whether it takes an Idempotency-Key
// (restatereg.GuardRoutes).
func Routes() ([]ingressguard.Route, error) {
	rs, err := restatereg.GuardRoutes()
	if err != nil {
		return nil, err
	}
	out := make([]ingressguard.Route, 0, len(rs))
	for _, r := range rs {
		out = append(out, ingressguard.Route{Handler: r.Handler, IdempotencyKey: r.IdempotencyKey})
	}
	return out, nil
}

// Start implements serve.Component. It validates the listen address, the TLS
// pair and the upstream URL, builds the guard from the registration, and
// listens; a bad setting fails start-up before the listener opens.
func (c *Component) Start(ctx context.Context, deps *serve.Shared) (serve.Running, error) {
	if err := restateadmin.ValidateListenAddr(c.addr); err != nil {
		return nil, fmt.Errorf("restate-ingress-guard: %w", err)
	}
	if c.upstream == "" {
		return nil, errors.New("restate-ingress-guard: RESTATE_INGRESS_GUARD_UPSTREAM is required")
	}
	tlsCfg, err := c.serverTLS()
	if err != nil {
		return nil, fmt.Errorf("restate-ingress-guard: %w", err)
	}
	routes, err := Routes()
	if err != nil {
		return nil, fmt.Errorf("restate-ingress-guard: %w", err)
	}
	var refused *telemetry.IngressGuardRefusedCounter
	if deps != nil {
		prov, err := deps.Telemetry(c.Name())
		if err != nil {
			return nil, fmt.Errorf("restate-ingress-guard: %w", err)
		}
		r := telemetry.NewIngressGuardRefusedCounter(prov.Meter)
		refused = &r
	}
	guard, err := ingressguard.New(ingressguard.Config{Upstream: c.upstream, Routes: routes, Refused: refused})
	if err != nil {
		return nil, fmt.Errorf("restate-ingress-guard: %w", err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", c.addr)
	if err != nil {
		return nil, fmt.Errorf("restate-ingress-guard: listen: %w", err)
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	srv := newServer(guard)
	compCtx, cancel := context.WithCancel(ctx)
	r := &running{compCtx: compCtx, cancel: cancel, srv: srv, addr: ln.Addr().String(), errCh: make(chan error, 1)}
	go func() { r.errCh <- srv.Serve(ln) }()
	return r, nil
}

// serverTLS is the listener's TLS configuration: required on a private
// address, optional on loopback (nil there means plain HTTP). A certificate
// without its key, or a key without its certificate, is refused.
func (c *Component) serverTLS() (*tls.Config, error) {
	if (c.tlsCertFile == "") != (c.tlsKeyFile == "") {
		return nil, fmt.Errorf("%w: RESTATE_INGRESS_GUARD_TLS_CERT_FILE and RESTATE_INGRESS_GUARD_TLS_KEY_FILE go together", restateadmin.ErrInvalidConfig)
	}
	host, _, err := net.SplitHostPort(c.addr)
	if err != nil {
		return nil, fmt.Errorf("%w: listen address must be host:port", restateadmin.ErrInvalidConfig)
	}
	if c.tlsCertFile == "" {
		if !restateadmin.IsLoopbackHost(host) {
			return nil, fmt.Errorf("%w: a private listen address requires TLS (RESTATE_INGRESS_GUARD_TLS_CERT_FILE and RESTATE_INGRESS_GUARD_TLS_KEY_FILE); plain HTTP is for loopback only", restateadmin.ErrInvalidConfig)
		}
		return nil, nil
	}
	return restateadmin.ServerTLSConfig(c.tlsCertFile, c.tlsKeyFile)
}

// newServer is the guard's HTTP server, bounded in every phase.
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
