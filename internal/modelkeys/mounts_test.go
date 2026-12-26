package modelkeys_test

import (
	"context"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/modelkeys"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

func TestMountNamesConfigurable(t *testing.T) {
	f, srv := newFakeBao(t)
	f.set("ar-model-keys/app", "configured-key", 1)
	f.set("ar-runtime/telemetry/tenancy-tag", "configured-runtime-secret", 1)
	r, err := modelkeys.New(modelkeys.Config{
		Address: srv.URL, Token: "runtime-token", ModelKeysMount: "ar-model-keys", RuntimeMount: "ar-runtime",
		Now: func() time.Time { return time.Unix(1_000_000, 0) },
	})
	if err != nil {
		t.Fatalf("modelkeys.New: %v", err)
	}
	key, err := r.ModelKey(context.Background(), "model-keys/app")
	if err != nil || key != "configured-key" {
		t.Fatalf("ModelKey = (%q, %v), want the configured-mount key", key, err)
	}
	app, err := telemetry.NewAppName("kin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.TenancyTag(context.Background(), app, tenancy.KeyFor("https://kin.example", "tenant-1")); err != nil {
		t.Fatalf("TenancyTag with configured runtime mount: %v", err)
	}
	if calls := f.callCount(); calls != 2 {
		t.Fatalf("OpenBao reads = %d, want model and runtime reads", calls)
	}
}

func TestDefaultsUnchanged(t *testing.T) {
	f, srv := newFakeBao(t)
	f.set("model-keys/app", "default-key", 1)
	f.set("runtime/telemetry/tenancy-tag", "default-runtime-secret", 1)
	r := newResolver(t, srv, func() time.Time { return time.Unix(1_000_000, 0) })
	key, err := r.ModelKey(context.Background(), "model-keys/app")
	if err != nil || key != "default-key" {
		t.Fatalf("default ModelKey = (%q, %v)", key, err)
	}
	app, _ := telemetry.NewAppName("kin")
	if _, err := r.TenancyTag(context.Background(), app, tenancy.KeyFor("https://kin.example", "tenant-1")); err != nil {
		t.Fatalf("default TenancyTag: %v", err)
	}
}
