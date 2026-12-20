// Package restateexporter runs the paused-invocation exporter as the serve
// component restate-exporter (R3 Task 16e). It is Standalone: it runs in its
// own process (agent-runtime serve restate-exporter). It knows only the
// restate-query-proxy's URL and refuses to start with any Restate admin
// setting.
package restateexporter

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/spf13/pflag"

	"github.com/laenenai/agent-runtime/internal/components/restatequeryproxy"
	"github.com/laenenai/agent-runtime/internal/restateadmin"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/serve"
	"github.com/laenenai/agent-runtime/internal/settings"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// The component's setting names.
const (
	flagProxyURL = "restate-query-proxy-url"
	flagInterval = "restate-exporter-interval"
	flagCAFile   = "restate-query-proxy-ca-file"
)

// Component is the restate-exporter serve component.
type Component struct {
	proxyURL  string
	tokenFile string
	caFile    string
	interval  time.Duration
}

// New returns the component; Configure reads its settings.
func New() *Component { return &Component{} }

// Name implements serve.Component.
func (*Component) Name() string { return "restate-exporter" }

// Standalone implements serve.Standalone.
func (*Component) Standalone() bool { return true }

// Settings returns the component's operator settings.
func (*Component) Settings() []settings.Setting {
	return []settings.Setting{
		{
			Name:    flagProxyURL,
			Env:     "RESTATE_QUERY_PROXY_URL",
			Default: "http://" + restatequeryproxy.DefaultAddr,
			Help:    "restate-exporter: base URL of the restate-query-proxy (http on loopback only, otherwise https)",
			Kind:    settings.KindString,
		},
		{
			Name:    flagInterval,
			Env:     "RESTATE_EXPORTER_INTERVAL",
			Default: restateadmin.DefaultInterval.String(),
			Help:    "restate-exporter: how often to poll the paused invocations",
			Kind:    settings.KindDuration,
		},
		restatequeryproxy.ClientTokenFileSetting(),
		{
			Name:    flagCAFile,
			Env:     "RESTATE_QUERY_PROXY_CA_FILE",
			Default: "",
			Help:    "restate-exporter: CA file to verify the proxy's TLS certificate (required for an https proxy URL)",
			Kind:    settings.KindString,
		},
	}
}

// Configure implements serve.Configurable. It refuses any Restate admin
// setting, in the environment or on the command line.
func (c *Component) Configure(fs *pflag.FlagSet) error {
	if err := restatex.RefuseAdminSettings(os.Environ()); err != nil {
		return err
	}
	for _, name := range restatequeryproxy.AdminSettingNames() {
		if settings.String(fs, name) != "" {
			return fmt.Errorf("%w: --%s", restatex.ErrAdminSettingPresent, name)
		}
	}
	c.proxyURL = settings.String(fs, flagProxyURL)
	c.interval = settings.Duration(fs, flagInterval)
	c.tokenFile = settings.String(fs, restatequeryproxy.ClientTokenFileFlag)
	c.caFile = settings.String(fs, flagCAFile)
	return nil
}

// Start implements serve.Component: it registers the gauges on the
// component's meter and polls the proxy until stopped.
func (c *Component) Start(ctx context.Context, deps *serve.Shared) (serve.Running, error) {
	token, err := restateadmin.ReadTokenFile("RESTATE_QUERY_PROXY_TOKEN_FILE", c.tokenFile)
	if err != nil {
		return nil, fmt.Errorf("restate-exporter: %w", err)
	}
	prov, err := deps.Telemetry(c.Name())
	if err != nil {
		return nil, fmt.Errorf("restate-exporter: %w", err)
	}
	failures := telemetry.NewRestateScrapeFailuresCounter(prov.Meter)
	exp, err := restateadmin.NewExporter(restateadmin.ExporterConfig{
		ProxyURL: c.proxyURL,
		CAFile:   c.caFile,
		Token:    token,
		Interval: c.interval,
		Failures: &failures,
	})
	if err != nil {
		return nil, fmt.Errorf("restate-exporter: %w", err)
	}
	unregister, err := telemetry.RegisterRestateGauges(prov.Meter, exp.Snapshot)
	if err != nil {
		return nil, fmt.Errorf("restate-exporter: gauges: %w", err)
	}
	compCtx, cancel := context.WithCancel(ctx)
	r := &running{cancel: cancel, done: make(chan struct{}), unregister: unregister}
	go func() {
		defer close(r.done)
		exp.Run(compCtx)
	}()
	return r, nil
}

type running struct {
	cancel     context.CancelFunc
	done       chan struct{}
	once       sync.Once
	unregister func()
}

// Wait blocks until the poll loop ends.
func (r *running) Wait() error {
	<-r.done
	return nil
}

// Stop ends the poll loop and unregisters the gauges.
func (r *running) Stop(ctx context.Context) error {
	r.cancel()
	select {
	case <-r.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	r.once.Do(r.unregister)
	return nil
}
