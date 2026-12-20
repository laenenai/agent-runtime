// Package serve runs the server components of agent-runtime in one process.
//
// Components start in the order given, wait on an errgroup, and stop in reverse
// start order. If any component fails or panics, the shared context is cancelled
// and every started component is stopped within the shutdown deadline; there is
// no in-process restart. A component that cannot start fails start-up before
// later components start or any listener is accepted.
//
// Components share the process-wide OpenTelemetry exporter pipeline and one NATS
// connection per distinct credential. They do not share listeners, servers,
// health endpoints, keys, caches or watchers.
package serve

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/spf13/pflag"
	"golang.org/x/sync/errgroup"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/settings"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// Component is one server component of agent-runtime.
type Component interface {
	Name() string
	Settings() []settings.Setting
	Start(ctx context.Context, deps *Shared) (Running, error)
}

// Standalone is implemented by a component that must run in its own process:
// "serve all" never selects it, and it is refused alongside any other
// component (the restate-query-proxy, which alone holds the Restate admin
// URL, and the restate-exporter).
type Standalone interface {
	Standalone() bool
}

// Configurable is implemented by a component that reads its settings from the
// serve command's parsed flags before it starts.
type Configurable interface {
	Configure(fs *pflag.FlagSet) error
}

// Configure hands fs to every component in comps that is Configurable.
func Configure(comps []Component, fs *pflag.FlagSet) error {
	for _, c := range comps {
		if cf, ok := c.(Configurable); ok {
			if err := cf.Configure(fs); err != nil {
				return fmt.Errorf("serve: configure %s: %w", componentName(c), err)
			}
		}
	}
	return nil
}

func isStandalone(c Component) bool {
	s, ok := c.(Standalone)
	return ok && s.Standalone()
}

// Running is one started component. Wait blocks until the component exits; Stop
// asks it to shut down within the context's deadline.
type Running interface {
	Wait() error
	Stop(ctx context.Context) error
}

// ErrUnknownComponent is returned when a requested component name is not
// registered.
var ErrUnknownComponent = errors.New("serve: unknown component")

// ErrInvalidSelection is returned for an empty or malformed component selection.
var ErrInvalidSelection = errors.New("serve: invalid component selection")

const shutdownTimeout = 15 * time.Second

// SharedOptions configures process-wide resources. Version and DeploymentID
// default to the values the old single-component binaries used; tests may
// replace the OTel exporters through OTel.
type SharedOptions struct {
	Version      string
	DeploymentID string
	Env          string
	OTel         telemetry.PipelineOptions
}

// Shared holds the process-wide OTel exporter pipeline and the NATS connections
// keyed by credential. Components use it through Telemetry and NATS; they must
// not close shared NATS connections themselves.
type Shared struct {
	pipeline *telemetry.Pipeline
	opts     SharedOptions
	baseCtx  context.Context

	mu            sync.Mutex
	closed        bool
	providers     map[string]*telemetry.Providers
	providerOrder []*telemetry.Providers
	natsConns     map[natsKey]*nats.Conn
}

// NewShared opens the process-wide OTel pipeline. It does not connect NATS until
// a component asks for a connection.
func NewShared(ctx context.Context, opts SharedOptions) (*Shared, error) {
	if opts.Version == "" {
		opts.Version = os.Getenv("SERVICE_VERSION")
	}
	if opts.DeploymentID == "" {
		opts.DeploymentID = os.Getenv("DEPLOYMENT_ID")
	}
	if opts.DeploymentID == "" {
		opts.DeploymentID = "agent-runtime:dev"
	}
	pipeline, err := telemetry.OpenPipeline(ctx, opts.OTel)
	if err != nil {
		return nil, fmt.Errorf("serve: telemetry: %w", err)
	}
	return &Shared{
		pipeline:  pipeline,
		opts:      opts,
		baseCtx:   context.WithoutCancel(ctx),
		providers: make(map[string]*telemetry.Providers),
		natsConns: make(map[natsKey]*nats.Conn),
	}, nil
}

// Telemetry returns the tracer and meter providers for one component. Each
// component gets its own service.name resource; the providers share the
// process-wide exporters.
func (s *Shared) Telemetry(service string) (*telemetry.Providers, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, errors.New("serve: shared is shut down")
	}
	if p, ok := s.providers[service]; ok {
		s.mu.Unlock()
		return p, nil
	}
	s.mu.Unlock()

	p, err := s.pipeline.NewProviders(s.baseCtx, telemetry.Config{
		Service:      service,
		Version:      s.opts.Version,
		DeploymentID: s.opts.DeploymentID,
		Env:          s.opts.Env,
	})
	if err != nil {
		return nil, fmt.Errorf("serve: telemetry %s: %w", service, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		_ = p.Shutdown(s.baseCtx)
		return nil, errors.New("serve: shared is shut down")
	}
	if existing, ok := s.providers[service]; ok {
		_ = p.Shutdown(s.baseCtx)
		return existing, nil
	}
	s.providers[service] = p
	s.providerOrder = append(s.providerOrder, p)
	return p, nil
}

// natsKey is the credential identity of a NATS connection. It deliberately
// leaves Name out when a user or creds file supplies the identity, so components
// using the same user share one connection.
type natsKey struct {
	URL           string
	CAFile        string
	User          string
	Password      string
	CredsFile     string
	RetryOnFailed bool
	Name          string
}

func natsKeyFor(opts natsx.Options) natsKey {
	key := natsKey{
		URL:           opts.URL,
		CAFile:        opts.CAFile,
		User:          opts.User,
		Password:      opts.Password,
		CredsFile:     opts.CredsFile,
		RetryOnFailed: opts.RetryOnFailed,
	}
	if opts.User == "" && opts.CredsFile == "" {
		key.Name = opts.Name
	}
	return key
}

// NATS returns the shared NATS connection for opts' credentials, connecting on
// first use. Components with the same credential share the connection; different
// credentials never do.
func (s *Shared) NATS(opts natsx.Options) (*nats.Conn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("serve: shared is shut down")
	}
	key := natsKeyFor(opts)
	if nc, ok := s.natsConns[key]; ok {
		return nc, nil
	}
	nc, err := natsx.Connect(opts)
	if err != nil {
		return nil, fmt.Errorf("serve: nats: %w", err)
	}
	s.natsConns[key] = nc
	return nc, nil
}

// Shutdown closes every shared NATS connection, flushes and stops every
// component's providers, and then releases the shared OTel exporters. It is
// idempotent.
func (s *Shared) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	providers := s.providerOrder
	conns := make([]*nats.Conn, 0, len(s.natsConns))
	for _, nc := range s.natsConns {
		conns = append(conns, nc)
	}
	s.providerOrder = nil
	s.providers = make(map[string]*telemetry.Providers)
	s.natsConns = make(map[natsKey]*nats.Conn)
	pipeline := s.pipeline
	s.mu.Unlock()

	var errs []error
	for _, nc := range conns {
		nc.Close()
	}
	for i := len(providers) - 1; i >= 0; i-- {
		if err := providers[i].Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if err := pipeline.Shutdown(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Select resolves serve arguments: "all" selects every registered component
// that is not Standalone, otherwise each argument must name a component, and a
// Standalone component must be named alone. An unknown name is refused with
// ErrUnknownComponent and an empty, mixed or duplicate selection is refused with
// ErrInvalidSelection.
func Select(comps []Component, args []string) ([]Component, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("%w: name a component or all", ErrInvalidSelection)
	}
	if len(args) == 1 && args[0] == "all" {
		all := make([]Component, 0, len(comps))
		for _, c := range comps {
			if !isStandalone(c) {
				all = append(all, c)
			}
		}
		return all, nil
	}
	byName := make(map[string]Component, len(comps))
	for _, c := range comps {
		if c != nil {
			byName[c.Name()] = c
		}
	}
	selected := make([]Component, 0, len(args))
	seen := make(map[string]bool, len(args))
	for _, arg := range args {
		if arg == "all" {
			return nil, fmt.Errorf("%w: all must be used alone", ErrInvalidSelection)
		}
		c, ok := byName[arg]
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrUnknownComponent, arg)
		}
		if seen[arg] {
			return nil, fmt.Errorf("%w: duplicate component %q", ErrInvalidSelection, arg)
		}
		seen[arg] = true
		selected = append(selected, c)
	}
	if len(selected) > 1 {
		for _, c := range selected {
			if isStandalone(c) {
				return nil, fmt.Errorf("%w: %q runs in its own process, alone", ErrInvalidSelection, c.Name())
			}
		}
	}
	return selected, nil
}

// Run opens process-wide resources and runs comps under them.
func Run(ctx context.Context, comps []Component) error {
	shared, err := NewShared(ctx, SharedOptions{})
	if err != nil {
		return err
	}
	return runWithShared(ctx, comps, shared)
}

func componentName(c Component) string {
	if c == nil {
		return "<nil>"
	}
	if name := c.Name(); name != "" {
		return name
	}
	return "<unnamed>"
}

func runWithShared(ctx context.Context, comps []Component, shared *Shared) error {
	if shared == nil {
		return errors.New("serve: nil shared")
	}
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	started := make([]Running, 0, len(comps))
	names := make([]string, 0, len(comps))
	for _, c := range comps {
		name := componentName(c)
		r, startErr := startSafe(runCtx, c, shared)
		if startErr != nil {
			stopErr := stopAll(ctx, started, names)
			return shutdownShared(ctx, shared,
				errors.Join(fmt.Errorf("serve: start %s: %w", name, startErr), stopErr))
		}
		started = append(started, r)
		names = append(names, name)
	}

	if len(started) > 0 {
		g, gctx := errgroup.WithContext(runCtx)
		for i := range started {
			name := names[i]
			r := started[i]
			g.Go(func() error {
				if waitErr := waitSafe(r); waitErr != nil {
					return fmt.Errorf("serve: %s: %w", name, waitErr)
				}
				return nil
			})
		}
		waitDone := make(chan struct{})
		go func() {
			select {
			case <-gctx.Done():
				cancelRun()
			case <-waitDone:
			}
		}()
		waitErr := g.Wait()
		close(waitDone)
		cancelRun()
		stopErr := stopAll(ctx, started, names)
		if waitErr != nil && ctx.Err() != nil && errors.Is(waitErr, context.Canceled) {
			waitErr = nil
		}
		return shutdownShared(ctx, shared, errors.Join(waitErr, stopErr))
	}
	return shutdownShared(ctx, shared, nil)
}

func shutdownShared(ctx context.Context, shared *Shared, err error) error {
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	return errors.Join(err, shared.Shutdown(stopCtx))
}

func startSafe(ctx context.Context, c Component, shared *Shared) (r Running, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("panic: %v", rec)
		}
	}()
	if c == nil {
		return nil, errors.New("nil component")
	}
	r, err = c.Start(ctx, shared)
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, errors.New("Start returned a nil Running")
	}
	return r, nil
}

func waitSafe(r Running) (err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("panic: %v", rec)
		}
	}()
	if r == nil {
		return errors.New("nil Running")
	}
	return r.Wait()
}

func stopSafe(ctx context.Context, r Running) (err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("panic: %v", rec)
		}
	}()
	if r == nil {
		return nil
	}
	return r.Stop(ctx)
}

func stopAll(parent context.Context, rs []Running, names []string) error {
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(parent), shutdownTimeout)
	defer cancel()
	var errs []error
	for i := len(rs) - 1; i >= 0; i-- {
		if err := stopOne(stopCtx, rs[i]); err != nil {
			errs = append(errs, fmt.Errorf("serve: stop %s: %w", names[i], err))
		}
	}
	return errors.Join(errs...)
}

func stopOne(ctx context.Context, r Running) error {
	if r == nil {
		return nil
	}
	done := make(chan error, 1)
	go func() { done <- stopSafe(ctx, r) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
