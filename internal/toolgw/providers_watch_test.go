package toolgw_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/toolgw"
)

// TestInvalidProviderRecordDroppedOnRead proves WatchProviders runs the full
// provider validation on every record it reads: an invalid overwrite removes
// the provider (fail closed), increments the invalid-records counter with no
// labels, and a later valid write brings it back.
func TestInvalidProviderRecordDroppedOnRead(t *testing.T) {
	valid := toolgw.Provider{
		Name:     "toolsd",
		Endpoint: "https://toolsd.example/mcp",
		Auth:     toolgw.Auth{Mode: toolgw.AuthNone},
		DefaultPolicy: &toolgw.ToolPolicy{
			Risk:     toolgw.RiskRead,
			Approval: toolgw.ApprovalNone,
		},
		Grants:     []toolgw.Grant{{App: toolgw.LocalApp, Tenants: []string{"*"}}},
		Generation: 1,
	}
	badEndpoint := valid
	badEndpoint.Endpoint = "http://toolsd.example/mcp"
	badEndpoint.Dev = false
	badEndpoint.Generation = 2
	badEndpointRaw, err := json.Marshal(badEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	inlineSecretRaw := []byte(`{"name":"toolsd","endpoint":"https://toolsd.example/mcp","auth":{"mode":"none","token":"ghp_canary"},"token":"ghp_canary","grants":[{"app":"local","tenants":["*"]}],"generation":2}`)

	for name, invalid := range map[string][]byte{
		"non-https endpoint": badEndpointRaw,
		"inline secret":      inlineSecretRaw,
	} {
		invalid := invalid
		t.Run(name, func(t *testing.T) {
			collect, restore := telemetry.InstallTestMetricReader()
			t.Cleanup(restore)

			_, js := testenv.NATS(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			kv, err := js.KeyValue(ctx, toolgw.KVProviders)
			if err != nil {
				t.Fatal(err)
			}
			watchCtx, stopWatch := context.WithCancel(ctx)
			defer stopWatch()
			ps, err := toolgw.WatchProviders(watchCtx, js, nil)
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-ps.Ready():
			case <-ctx.Done():
				t.Fatal("providers watch not ready")
			}

			raw, err := toolgw.EncodeProviderRecord(valid)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := kv.Put(ctx, "toolsd", raw); err != nil {
				t.Fatal(err)
			}
			eventually(t, "valid provider loaded", func() bool {
				p, ok := ps.Get("toolsd")
				return ok && p.Generation == 1
			})

			if _, err := kv.Put(ctx, "toolsd", invalid); err != nil {
				t.Fatal(err)
			}
			eventually(t, "invalid provider dropped", func() bool {
				_, ok := ps.Get("toolsd")
				return !ok
			})
			eventually(t, "invalid record counted", func() bool { return invalidCount(collect) >= 1 })

			raw, err = toolgw.EncodeProviderRecord(func() toolgw.Provider {
				p := valid
				p.Generation = 3
				return p
			}())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := kv.Put(ctx, "toolsd", raw); err != nil {
				t.Fatal(err)
			}
			eventually(t, "valid provider restored", func() bool {
				p, ok := ps.Get("toolsd")
				return ok && p.Generation == 3
			})
			if got := invalidCount(collect); got != 1 {
				t.Fatalf("invalid record counter = %d, want 1", got)
			}
		})
	}
}

// TestDevProviderDroppedInProduction proves the node's production flag reaches
// WatchProviders' read-time validation: a record with dev: true is loaded in
// development and dropped, counted and never exposed in production.
func TestDevProviderDroppedInProduction(t *testing.T) {
	devProvider := toolgw.Provider{
		Name:     "devup",
		Endpoint: "https://devup.example/mcp",
		Dev:      true,
		Auth:     toolgw.Auth{Mode: toolgw.AuthNone},
		DefaultPolicy: &toolgw.ToolPolicy{
			Risk:     toolgw.RiskRead,
			Approval: toolgw.ApprovalNone,
		},
		Grants:     []toolgw.Grant{{App: toolgw.LocalApp, Tenants: []string{"*"}}},
		Generation: 1,
	}
	raw, err := toolgw.EncodeProviderRecord(devProvider)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name       string
		production bool
		wantLoaded bool
	}{
		{name: "production", production: true, wantLoaded: false},
		{name: "development", production: false, wantLoaded: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			collect, restore := telemetry.InstallTestMetricReader()
			t.Cleanup(restore)

			_, js := testenv.NATS(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			kv, err := js.KeyValue(ctx, toolgw.KVProviders)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := kv.Put(ctx, devProvider.Name, raw); err != nil {
				t.Fatal(err)
			}
			watchCtx, stopWatch := context.WithCancel(ctx)
			defer stopWatch()
			ps, err := toolgw.WatchProviders(watchCtx, js, nil, tc.production)
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-ps.Ready():
			case <-ctx.Done():
				t.Fatal("providers watch not ready")
			}

			eventually(t, "watch settled", func() bool {
				_, ok := ps.Get(devProvider.Name)
				if tc.wantLoaded {
					return ok
				}
				return !ok && invalidCount(collect) >= 1
			})
			if _, ok := ps.Get(devProvider.Name); ok != tc.wantLoaded {
				t.Fatalf("provider loaded = %v, want %v", ok, tc.wantLoaded)
			}
		})
	}
}

func TestProviderSetStaleOnCoreOnlyOutage(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	_, _ = dev.Core(t)
	coreNC := dev.Connect(t, "toolgw")
	coreJS, err := jetstream.New(coreNC)
	if err != nil {
		t.Fatal(err)
	}
	keysNC := dev.Connect(t, "toolgw-keys")
	keysJS, err := jetstream.New(keysNC)
	if err != nil {
		t.Fatal(err)
	}
	watchCtx, stopWatch := context.WithCancel(context.Background())
	t.Cleanup(stopWatch)
	providers, err := toolgw.WatchProviders(watchCtx, natsx.RouteAccounts(coreJS, keysJS), nil)
	if err != nil {
		t.Fatalf("WatchProviders: %v", err)
	}
	if got := providers.StaleSeconds(); got != 0 {
		t.Fatalf("providers stale before outage: %v", got)
	}
	coreNC.Close()
	if !keysNC.IsConnected() {
		t.Fatal("KEYS disconnected during the CORE-only outage")
	}
	deadline := time.Now().Add(10 * time.Second)
	for providers.StaleSeconds() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if providers.StaleSeconds() == 0 {
		t.Fatal("CORE-only outage did not start the provider stale clock")
	}
}

func invalidCount(collect func() []telemetry.TestMetricPoint) int64 {
	var total int64
	for _, point := range collect() {
		if point.Name != "agentruntime.toolgw.providers.invalid" {
			continue
		}
		if len(point.Labels) != 0 {
			return -1
		}
		total += point.Value
	}
	return total
}
