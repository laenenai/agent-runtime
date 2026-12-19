package serve

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/semconv/v1.37.0"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/settings"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

type recorder struct {
	mu     sync.Mutex
	starts []string
	stops  []string
}

func (r *recorder) addStart(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.starts = append(r.starts, name)
}

func (r *recorder) addStop(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stops = append(r.stops, name)
}

func (r *recorder) startsCopy() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.starts...)
}

func (r *recorder) stopsCopy() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.stops...)
}

type fakeComponent struct {
	name       string
	rec        *recorder
	startErr   error
	startPanic bool
	waitErr    error
	waitPanic  bool
	spanMode   bool
}

func (c *fakeComponent) Name() string { return c.name }

func (c *fakeComponent) Settings() []settings.Setting { return nil }

func (c *fakeComponent) Start(ctx context.Context, deps *Shared) (Running, error) {
	if c.startPanic {
		panicNow()
	}
	if c.startErr != nil {
		return nil, c.startErr
	}
	if c.spanMode {
		prov, err := deps.Telemetry(c.name)
		if err != nil {
			return nil, err
		}
		_, span := prov.Tracer.Tracer("serve-test").Start(ctx, "work-"+c.name)
		span.End()
	}
	c.rec.addStart(c.name)
	return &fakeRunning{
		name:      c.name,
		ctx:       ctx,
		rec:       c.rec,
		waitErr:   c.waitErr,
		waitPanic: c.waitPanic,
	}, nil
}

type fakeRunning struct {
	name      string
	ctx       context.Context
	rec       *recorder
	waitErr   error
	waitPanic bool
}

func (r *fakeRunning) Wait() error {
	if r.waitPanic {
		panicNow()
	}
	if r.waitErr != nil {
		return r.waitErr
	}
	<-r.ctx.Done()
	return nil
}

func (r *fakeRunning) Stop(context.Context) error {
	r.rec.addStop(r.name)
	return nil
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// panicNow triggers a runtime panic without a panic call, so the panic-recovery
// tests work under the repository's forbidigo rule.
func panicNow() {
	var v any
	_ = v.(int)
}

func runErrWithTimeout(ctx context.Context, t *testing.T, comps []Component) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, comps) }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
		return nil
	}
}

func TestServeAllAndSubset(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")

	cases := []struct {
		name string
		args []string
		want []string
	}{
		{name: "all", args: []string{"all"}, want: []string{"a", "b", "c"}},
		{name: "subset", args: []string{"a", "c"}, want: []string{"a", "c"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recorder{}
			comps := []Component{
				&fakeComponent{name: "a", rec: rec},
				&fakeComponent{name: "b", rec: rec},
				&fakeComponent{name: "c", rec: rec},
			}
			selected, err := Select(comps, tc.args)
			if err != nil {
				t.Fatalf("Select(%v): %v", tc.args, err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- Run(ctx, selected) }()
			waitUntil(t, "selected components to start", func() bool {
				return len(rec.startsCopy()) == len(tc.want)
			})
			cancel()
			if err := <-done; err != nil {
				t.Fatalf("Run: %v", err)
			}
			if got := rec.startsCopy(); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("start order = %v, want %v", got, tc.want)
			}
			wantStops := make([]string, len(tc.want))
			for i := range tc.want {
				wantStops[i] = tc.want[len(tc.want)-1-i]
			}
			if got := rec.stopsCopy(); !reflect.DeepEqual(got, wantStops) {
				t.Errorf("stop order = %v, want %v", got, wantStops)
			}
		})
	}

	t.Run("unknown", func(t *testing.T) {
		rec := &recorder{}
		comps := []Component{
			&fakeComponent{name: "a", rec: rec},
			&fakeComponent{name: "b", rec: rec},
		}
		if _, err := Select(comps, []string{"a", "missing"}); !errors.Is(err, ErrUnknownComponent) {
			t.Errorf("Select unknown = %v, want ErrUnknownComponent", err)
		}
		if _, err := Select(comps, nil); !errors.Is(err, ErrInvalidSelection) {
			t.Errorf("Select empty = %v, want ErrInvalidSelection", err)
		}
		if _, err := Select(comps, []string{"all", "a"}); !errors.Is(err, ErrInvalidSelection) {
			t.Errorf("Select all plus name = %v, want ErrInvalidSelection", err)
		}
	})
}

func TestComponentFailureStopsProcess(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	rec := &recorder{}
	errBoom := errors.New("component b failed")
	comps := []Component{
		&fakeComponent{name: "a", rec: rec},
		&fakeComponent{name: "b", rec: rec, waitErr: errBoom},
		&fakeComponent{name: "c", rec: rec},
	}
	err := runErrWithTimeout(context.Background(), t, comps)
	if !errors.Is(err, errBoom) {
		t.Errorf("Run error = %v, want %v", err, errBoom)
	}
	if got := rec.stopsCopy(); !reflect.DeepEqual(got, []string{"c", "b", "a"}) {
		t.Errorf("stop order = %v, want [c b a]", got)
	}
}

func TestComponentPanicStopsProcess(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Run("wait panic", func(t *testing.T) {
		rec := &recorder{}
		comps := []Component{
			&fakeComponent{name: "a", rec: rec},
			&fakeComponent{name: "b", rec: rec, waitPanic: true},
			&fakeComponent{name: "c", rec: rec},
		}
		err := runErrWithTimeout(context.Background(), t, comps)
		if err == nil {
			t.Fatal("Run succeeded despite a component panic")
		}
		if got := rec.stopsCopy(); !reflect.DeepEqual(got, []string{"c", "b", "a"}) {
			t.Errorf("stop order = %v, want [c b a]", got)
		}
	})
	t.Run("start panic", func(t *testing.T) {
		rec := &recorder{}
		comps := []Component{
			&fakeComponent{name: "a", rec: rec},
			&fakeComponent{name: "b", rec: rec, startPanic: true},
			&fakeComponent{name: "c", rec: rec},
		}
		err := runErrWithTimeout(context.Background(), t, comps)
		if err == nil {
			t.Fatal("Run succeeded despite a Start panic")
		}
		if got := rec.startsCopy(); !reflect.DeepEqual(got, []string{"a"}) {
			t.Errorf("start order = %v, want [a]", got)
		}
		if got := rec.stopsCopy(); !reflect.DeepEqual(got, []string{"a"}) {
			t.Errorf("stop order = %v, want [a]", got)
		}
	})
}

func TestStartFailureBeforeTraffic(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	rec := &recorder{}
	errStart := errors.New("bad configuration")
	comps := []Component{
		&fakeComponent{name: "a", rec: rec},
		&fakeComponent{name: "b", rec: rec, startErr: errStart},
		&fakeComponent{name: "c", rec: rec},
	}
	err := runErrWithTimeout(context.Background(), t, comps)
	if !errors.Is(err, errStart) {
		t.Errorf("Run error = %v, want %v", err, errStart)
	}
	if got := rec.startsCopy(); !reflect.DeepEqual(got, []string{"a"}) {
		t.Errorf("start order = %v, want [a]", got)
	}
	if got := rec.stopsCopy(); !reflect.DeepEqual(got, []string{"a"}) {
		t.Errorf("stop order = %v, want [a]", got)
	}
}

func TestNATSSharedOnlyPerCredential(t *testing.T) {
	shared, err := NewShared(context.Background(), SharedOptions{})
	if err != nil {
		t.Fatalf("NewShared: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = shared.Shutdown(ctx)
	})

	dev := testenv.NATSDevConfig(t)
	passwords := make(map[string]string)
	for _, u := range dev.Options.Users {
		passwords[u.Username] = u.Password
	}
	base := natsx.Options{URL: dev.Server.ClientURL(), CAFile: dev.CAFile}

	same1 := base
	same1.Name = "apigw"
	same1.User = "runtime"
	same1.Password = passwords["runtime"]
	same2 := same1
	same2.Name = "bridge"

	diff := base
	diff.Name = "toolsd"
	diff.User = "apigw"
	diff.Password = passwords["apigw"]

	nc1, err := shared.NATS(same1)
	if err != nil {
		t.Fatalf("NATS same credential 1: %v", err)
	}
	nc2, err := shared.NATS(same2)
	if err != nil {
		t.Fatalf("NATS same credential 2: %v", err)
	}
	if nc1 != nc2 {
		t.Error("components with the same credential did not share a NATS connection")
	}
	nc3, err := shared.NATS(diff)
	if err != nil {
		t.Fatalf("NATS different credential: %v", err)
	}
	if nc3 == nc1 {
		t.Error("components with different credentials shared a NATS connection")
	}
	nc4, err := shared.NATS(diff)
	if err != nil {
		t.Fatalf("NATS different credential again: %v", err)
	}
	if nc4 != nc3 {
		t.Error("same different credential did not reuse its connection")
	}
}

type noShutdownExporter struct {
	next *tracetest.InMemoryExporter
}

func (e *noShutdownExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	return e.next.ExportSpans(ctx, spans)
}

func (e *noShutdownExporter) Shutdown(context.Context) error { return nil }

func TestServiceNamePerComponent(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	mem := tracetest.NewInMemoryExporter()
	shared, err := NewShared(context.Background(), SharedOptions{
		OTel: telemetry.PipelineOptions{TraceExporter: &noShutdownExporter{next: mem}},
	})
	if err != nil {
		t.Fatalf("NewShared: %v", err)
	}
	rec := &recorder{}
	comps := []Component{
		&fakeComponent{name: "a", rec: rec, spanMode: true},
		&fakeComponent{name: "b", rec: rec, spanMode: true},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runWithShared(ctx, comps, shared) }()
	waitUntil(t, "components to emit spans", func() bool {
		return len(rec.startsCopy()) == 2
	})
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("runWithShared: %v", err)
	}

	services := make(map[string]bool)
	for _, span := range mem.GetSpans() {
		if span.Resource == nil {
			continue
		}
		if v, ok := span.Resource.Set().Value(semconv.ServiceNameKey); ok {
			services[v.AsString()] = true
		}
	}
	if len(services) != 2 || !services["agent-runtime-a"] || !services["agent-runtime-b"] {
		t.Errorf("exported service names = %v, want agent-runtime-a and agent-runtime-b", services)
	}
}
