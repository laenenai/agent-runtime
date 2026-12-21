package tools_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/opscli/tools"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/toolgw"
)

const testProvidersBase = `version: 1
providers:
  - name: toolsd
    endpoint: https://toolsd.example/mcp
    auth: {mode: runtime_token}
    default_policy: {risk: read, approval: none}
    grants:
      - {app: local, tenants: ["*"]}
      - {app: kin, tenants: [t1]}
`

func applyTestRegistry(ctx context.Context, t *testing.T, js jetstream.JetStream) {
	t.Helper()
	doc := `deployment_id: agent-runtime:test
issuers:
  - iss: https://kin.example
    name: kin
    jwks_url: https://kin.example/jwks.json
    dev: true
`
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := appauth.ApplyIssuers(ctx, js, reg, true, io.Discard); err != nil {
		t.Fatal(err)
	}
}

func loadTestProviders(t *testing.T, doc string) []toolgw.Provider {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tool-providers.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	providers, err := toolgw.LoadProvidersFile(path, false)
	if err != nil {
		t.Fatal(err)
	}
	return providers
}

func readTestProvider(ctx context.Context, t *testing.T, js jetstream.JetStream, name string) (toolgw.Provider, bool) {
	t.Helper()
	kv, err := js.KeyValue(ctx, toolgw.KVProviders)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := kv.Get(ctx, name)
	if errors.Is(err, jetstream.ErrKeyNotFound) {
		return toolgw.Provider{}, false
	}
	if err != nil {
		t.Fatal(err)
	}
	p, err := toolgw.DecodeProviderRecord(entry.Value())
	if err != nil {
		t.Fatalf("decode %s: %v", name, err)
	}
	return p, true
}

// TestApplyDiffAndConfirm proves artctl tools apply prints the diff and refuses
// to write a removal, endpoint change, auth-mode change or widened grant
// without --confirm; the same change applies with --confirm and bumps the
// record's generation. A narrowed grant needs no confirmation.
func TestApplyDiffAndConfirm(t *testing.T) {
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	applyTestRegistry(ctx, t, js)

	var out bytes.Buffer
	if err := tools.Apply(ctx, js, loadTestProviders(t, testProvidersBase), false, false, &out); err != nil {
		t.Fatalf("initial apply: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "+ provider toolsd") {
		t.Fatalf("diff = %q, want the added provider", out.String())
	}
	rec, ok := readTestProvider(ctx, t, js, "toolsd")
	if !ok || rec.Generation != 1 {
		t.Fatalf("initial record = %+v, present=%v, want generation 1", rec, ok)
	}

	// A widened grant (t1 -> "*") without --confirm is refused and writes nothing.
	widened := strings.Replace(testProvidersBase, "{app: kin, tenants: [t1]}", `{app: kin, tenants: ["*"]}`, 1)
	out.Reset()
	err := tools.Apply(ctx, js, loadTestProviders(t, widened), false, false, &out)
	if err == nil || !strings.Contains(err.Error(), "--confirm") {
		t.Fatalf("widened grant without --confirm = %v, want an error naming --confirm", err)
	}
	if !strings.Contains(out.String(), "~ provider toolsd grants") {
		t.Fatalf("diff = %q, want the grant change printed", out.String())
	}
	rec, _ = readTestProvider(ctx, t, js, "toolsd")
	if rec.Generation != 1 || len(rec.Grants) != 2 || rec.Grants[1].Tenants[0] != "t1" {
		t.Fatalf("refused widened grant wrote: %+v", rec)
	}

	// With --confirm the widened grant is written and the generation increases.
	out.Reset()
	if err := tools.Apply(ctx, js, loadTestProviders(t, widened), false, true, &out); err != nil {
		t.Fatalf("widened grant with --confirm: %v", err)
	}
	rec, _ = readTestProvider(ctx, t, js, "toolsd")
	if rec.Generation != 2 || rec.Grants[1].Tenants[0] != "*" {
		t.Fatalf("widened grant record = %+v, want generation 2 and *", rec)
	}

	// An endpoint change needs --confirm.
	endpointChanged := strings.Replace(widened, "https://toolsd.example/mcp", "https://toolsd2.example/mcp", 1)
	out.Reset()
	err = tools.Apply(ctx, js, loadTestProviders(t, endpointChanged), false, false, &out)
	if err == nil || !strings.Contains(err.Error(), "--confirm") {
		t.Fatalf("endpoint change without --confirm = %v, want --confirm", err)
	}
	if !strings.Contains(out.String(), "~ provider toolsd endpoint") {
		t.Fatalf("diff = %q, want the endpoint change printed", out.String())
	}
	rec, _ = readTestProvider(ctx, t, js, "toolsd")
	if rec.Generation != 2 || rec.Endpoint != "https://toolsd.example/mcp" {
		t.Fatalf("refused endpoint change wrote: %+v", rec)
	}
	if err := tools.Apply(ctx, js, loadTestProviders(t, endpointChanged), false, true, &out); err != nil {
		t.Fatalf("endpoint change with --confirm: %v", err)
	}
	rec, _ = readTestProvider(ctx, t, js, "toolsd")
	if rec.Generation != 3 || rec.Endpoint != "https://toolsd2.example/mcp" {
		t.Fatalf("endpoint change record = %+v, want generation 3", rec)
	}

	// An auth-mode change needs --confirm.
	authChanged := strings.Replace(endpointChanged, "{mode: runtime_token}", "{mode: none}", 1)
	out.Reset()
	err = tools.Apply(ctx, js, loadTestProviders(t, authChanged), false, false, &out)
	if err == nil || !strings.Contains(err.Error(), "--confirm") {
		t.Fatalf("auth-mode change without --confirm = %v, want --confirm", err)
	}
	if !strings.Contains(out.String(), "~ provider toolsd auth.mode") {
		t.Fatalf("diff = %q, want the auth-mode change printed", out.String())
	}
	rec, _ = readTestProvider(ctx, t, js, "toolsd")
	if rec.Generation != 3 || rec.Auth.Mode != toolgw.AuthRuntimeToken {
		t.Fatalf("refused auth-mode change wrote: %+v", rec)
	}
	if err := tools.Apply(ctx, js, loadTestProviders(t, authChanged), false, true, &out); err != nil {
		t.Fatalf("auth-mode change with --confirm: %v", err)
	}
	rec, _ = readTestProvider(ctx, t, js, "toolsd")
	if rec.Generation != 4 || rec.Auth.Mode != toolgw.AuthNone {
		t.Fatalf("auth-mode change record = %+v, want generation 4", rec)
	}

	// Narrowing a grant needs no --confirm.
	narrowed := strings.Replace(authChanged, `{app: kin, tenants: ["*"]}`, "{app: kin, tenants: [t9]}", 1)
	if err := tools.Apply(ctx, js, loadTestProviders(t, narrowed), false, false, &out); err != nil {
		t.Fatalf("narrowed grant without --confirm: %v", err)
	}
	rec, _ = readTestProvider(ctx, t, js, "toolsd")
	if rec.Generation != 5 || rec.Grants[1].Tenants[0] != "t9" {
		t.Fatalf("narrowed grant record = %+v, want generation 5", rec)
	}

	// A removal needs --confirm and writes nothing without it.
	removed := "version: 1\nproviders: []\n"
	out.Reset()
	err = tools.Apply(ctx, js, loadTestProviders(t, removed), false, false, &out)
	if err == nil || !strings.Contains(err.Error(), "--confirm") {
		t.Fatalf("removal without --confirm = %v, want --confirm", err)
	}
	if !strings.Contains(out.String(), "- provider toolsd") {
		t.Fatalf("diff = %q, want the removal printed", out.String())
	}
	if rec, ok := readTestProvider(ctx, t, js, "toolsd"); !ok || rec.Generation != 5 {
		t.Fatalf("refused removal wrote: %+v, present=%v", rec, ok)
	}
	if err := tools.Apply(ctx, js, loadTestProviders(t, removed), false, true, &out); err != nil {
		t.Fatalf("removal with --confirm: %v", err)
	}
	if _, ok := readTestProvider(ctx, t, js, "toolsd"); ok {
		t.Fatal("provider still present after confirmed removal")
	}
}

// TestProvidersApplyLive proves an applied provider reaches a running
// WatchProviders watcher without a restart, updates bump generation, and a
// confirmed removal drops it; the bucket keeps history 5.
func TestProvidersApplyLive(t *testing.T) {
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	applyTestRegistry(ctx, t, js)

	watchCtx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	changed := make(chan string, 16)
	ps, err := toolgw.WatchProviders(watchCtx, js, func(name string) {
		select {
		case changed <- name:
		default:
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-ps.Ready():
	case <-ctx.Done():
		t.Fatal("providers watch not ready")
	}

	if err := tools.Apply(ctx, js, loadTestProviders(t, testProvidersBase), false, false, io.Discard); err != nil {
		t.Fatalf("apply add: %v", err)
	}
	eventually(t, "added provider visible", func() bool {
		p, ok := ps.Get("toolsd")
		return ok && p.Generation == 1
	})

	updated := strings.Replace(testProvidersBase, "    auth: {mode: runtime_token}", "    auth: {mode: runtime_token}\n    allow: [fx_convert]", 1)
	if err := tools.Apply(ctx, js, loadTestProviders(t, updated), false, false, io.Discard); err != nil {
		t.Fatalf("apply update: %v", err)
	}
	eventually(t, "updated provider visible", func() bool {
		p, ok := ps.Get("toolsd")
		return ok && p.Generation == 2 && len(p.Allow) == 1 && p.Allow[0] == "fx_convert"
	})

	removed := "version: 1\nproviders: []\n"
	if err := tools.Apply(ctx, js, loadTestProviders(t, removed), false, true, io.Discard); err != nil {
		t.Fatalf("apply removal: %v", err)
	}
	eventually(t, "removed provider gone", func() bool {
		_, ok := ps.Get("toolsd")
		return !ok
	})

	stream, err := js.Stream(ctx, "KV_"+toolgw.KVProviders)
	if err != nil {
		t.Fatalf("provider bucket stream: %v", err)
	}
	info, err := stream.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.Config.MaxMsgsPerSubject != 5 {
		t.Fatalf("provider bucket history = %d, want 5", info.Config.MaxMsgsPerSubject)
	}
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("not within 5s: %s", what)
}
