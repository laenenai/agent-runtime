package node

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/envd"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// The tests here pin the backstop's destroy ordering: the node must not
// destroy an expired sandbox's VM until the runtime confirms the archive it
// staged is durably finalized (SandboxSession/MarkExpired's FinalizeStaged),
// retrying the expiry publication with backoff for at most the confirmation
// window. The mutation "destroy the VM before finalize" destroys during the
// window and turns these tests red.

// destroyTrackingVM records the moment Destroy was called.
type destroyTrackingVM struct {
	client    *envd.Client
	mu        sync.Mutex
	destroyed time.Time
}

func (v *destroyTrackingVM) Envd() *envd.Client { return v.client }

func (v *destroyTrackingVM) Destroy(context.Context) error {
	v.mu.Lock()
	v.destroyed = time.Now()
	v.mu.Unlock()
	return nil
}

func (v *destroyTrackingVM) destroyedAt() time.Time {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.destroyed
}

// capturedLogs records the records a daemon's logger emitted.
type capturedLogs struct {
	mu      sync.Mutex
	records []slog.Record
}

func (c *capturedLogs) Enabled(context.Context, slog.Level) bool { return true }

func (c *capturedLogs) Handle(_ context.Context, r slog.Record) error {
	c.mu.Lock()
	c.records = append(c.records, r)
	c.mu.Unlock()
	return nil
}

func (c *capturedLogs) WithAttrs([]slog.Attr) slog.Handler { return c }

func (c *capturedLogs) WithGroup(string) slog.Handler { return c }

// errorNamed reports whether an ERROR record whose message contains name was
// logged.
func (c *capturedLogs) errorNamed(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range c.records {
		if r.Level == slog.LevelError && strings.Contains(r.Message, name) {
			return true
		}
	}
	return false
}

// backstopTestEnv wires one expiry scenario: a session whose envd serves a
// small archive, a daemon that expires it, and a fake VM tracking destroy.
type backstopTestEnv struct {
	nc    *nats.Conn
	js    jetstream.JetStream
	d     *Daemon
	vm    *destroyTrackingVM
	log   *capturedLogs
	s     *session
	claim string
}

func newBackstopTestEnv(t *testing.T) *backstopTestEnv {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/archive" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("archive-bytes"))
	}))
	t.Cleanup(srv.Close)
	client := envd.NewClient(func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	})
	nc, js := testenv.NATS(t)
	core, err := natsx.WorkspaceBucket(context.Background(), js, internalTenantKey, nodeTestKeys(t))
	if err != nil {
		t.Fatal(err)
	}
	dek, wrapped, err := core.ThreadKey(context.Background(), "th1")
	if err != nil {
		t.Fatal(err)
	}
	logs := &capturedLogs{}
	vm := &destroyTrackingVM{client: client}
	s := &session{
		id: "s1", tenant: internalTenantKey, thread: "th1", claimID: "claim-old",
		dek: dek, wrapped: wrapped, vm: vm,
		ctx: context.Background(), running: make(map[string]bool), results: make(map[string]proto.Result),
	}
	d := &Daemon{
		nc: nc, js: js, cfg: Config{NodeID: "n1", Capacity: 1},
		log: slog.New(logs), free: make(chan struct{}, 1),
	}
	return &backstopTestEnv{nc: nc, js: js, d: d, vm: vm, log: logs, s: s, claim: "claim-old"}
}

// TestBackstopWaitsForArchiveConfirmation is the backstop's destroy
// ordering: while the runtime has not confirmed the staged archive's
// finalization the VM is not destroyed; the confirmation releases it.
func TestBackstopWaitsForArchiveConfirmation(t *testing.T) {
	oldWindow, oldRetry, oldMax := backstopConfirmWindow, backstopConfirmRetry, backstopConfirmRetryMax
	backstopConfirmWindow, backstopConfirmRetry, backstopConfirmRetryMax = 5*time.Second, 250*time.Millisecond, time.Second
	t.Cleanup(func() {
		backstopConfirmWindow, backstopConfirmRetry, backstopConfirmRetryMax = oldWindow, oldRetry, oldMax
	})

	env := newBackstopTestEnv(t)
	confirmed := make(chan time.Time, 1)
	go func() {
		// The runtime's confirmation arrives while the node is waiting:
		// half a second into a five-second window.
		time.Sleep(500 * time.Millisecond)
		confirmed <- time.Now()
		if err := env.nc.Publish(proto.SubjArchived("n1", "s1"), []byte(env.claim)); err != nil {
			t.Error(err)
		}
		_ = env.nc.Flush()
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		env.d.expireSession(context.Background(), env.s)
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("expiry did not finish")
	}

	destroyed := env.vm.destroyedAt()
	if destroyed.IsZero() {
		t.Fatal("the confirmed expiry did not destroy the VM")
	}
	at := <-confirmed
	if destroyed.Before(at) {
		t.Fatalf("the VM was destroyed %v before the archive confirmation arrived", at.Sub(destroyed))
	}
	// A confirmed archive is not lost: no error record.
	if env.log.errorNamed("backstop archive") {
		t.Fatal("a confirmed archive was reported lost")
	}
}

// TestBackstopDestroysAfterUnconfirmedArchive: when the runtime never
// confirms, the node still destroys the VM once the retry window passes —
// resources are bounded — and records the loss: an ERROR log line and the
// agentruntime.sandbox.backstop_archive_lost metric, reason label only.
func TestBackstopDestroysAfterUnconfirmedArchive(t *testing.T) {
	oldWindow, oldRetry, oldMax := backstopConfirmWindow, backstopConfirmRetry, backstopConfirmRetryMax
	backstopConfirmWindow, backstopConfirmRetry, backstopConfirmRetryMax = 1500*time.Millisecond, 250*time.Millisecond, time.Second
	t.Cleanup(func() {
		backstopConfirmWindow, backstopConfirmRetry, backstopConfirmRetryMax = oldWindow, oldRetry, oldMax
	})

	env := newBackstopTestEnv(t)
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)

	expired := time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.d.expireSession(context.Background(), env.s)
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("expiry did not finish")
	}

	if env.vm.destroyedAt().IsZero() {
		t.Fatal("the unconfirmed expiry never destroyed the VM")
	}
	if waited := env.vm.destroyedAt().Sub(expired); waited < backstopConfirmWindow {
		t.Fatalf("the VM was destroyed %v into a %v window", waited, backstopConfirmWindow)
	}
	if !env.log.errorNamed("backstop archive") {
		t.Fatal("the unconfirmed expiry recorded no ERROR")
	}
	value, reason := backstopLostMetric(collect())
	if value != 1 || reason != string(telemetry.BackstopArchiveLostUnconfirmed) {
		t.Fatalf("backstop_archive_lost = %d (%q), want 1 (%q)", value, reason, telemetry.BackstopArchiveLostUnconfirmed)
	}
}

// backstopLostMetric reads the recorded total of
// agentruntime.sandbox.backstop_archive_lost and its reason label.
func backstopLostMetric(points []telemetry.TestMetricPoint) (int64, string) {
	for _, point := range points {
		if point.Name != "agentruntime.sandbox.backstop_archive_lost" {
			continue
		}
		return point.Value, point.Labels["reason"]
	}
	return 0, ""
}
