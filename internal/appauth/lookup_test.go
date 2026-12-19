package appauth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// putIssuerRecord writes one raw issuer record straight into the issuers bucket.
func putIssuerRecord(ctx context.Context, t *testing.T, js jetstream.JetStream, rec map[string]any) {
	t.Helper()
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal issuer record: %v", err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVIssuers)
	if err != nil {
		t.Fatalf("open issuer kv: %v", err)
	}
	key := tenancy.IssuerKeyFor(rec["iss"].(string)).String()
	if _, err := kv.Put(ctx, key, data); err != nil {
		t.Fatalf("put issuer record: %v", err)
	}
}

// TestProductionLookupsValidateKVRecords proves the two certificate lookups do
// not trust raw KV entries: an unpinned entry written into a production bucket
// cannot open the no-certificate path, and a dev entry pinned in production is
// refused by the certificate lookup.
func TestProductionLookupsValidateKVRecords(t *testing.T) {
	t.Parallel()
	t.Run("HasUnpinnedIssuer refuses raw production unpinned entry", func(t *testing.T) {
		t.Parallel()
		_, js := testenv.NATS(t)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		reg, err := appauth.LoadIssuersFromKV(ctx, js, true)
		if err != nil {
			t.Fatalf("LoadIssuersFromKV: %v", err)
		}
		putIssuerRecord(ctx, t, js, map[string]any{
			"deployment_id": deploymentID,
			"generation":    uint64(1),
			"iss":           "https://app.example",
			"name":          "app-example",
			"jwks_url":      "https://app.example/jwks.json",
		})
		if unpinned, err := reg.HasUnpinnedIssuer(ctx); !errors.Is(err, appauth.ErrRefused) {
			t.Fatalf("HasUnpinnedIssuer = (%v, %v), want ErrRefused", unpinned, err)
		}
	})

	t.Run("HasUnpinnedIssuer validates raw non-production entry", func(t *testing.T) {
		t.Parallel()
		_, js := testenv.NATS(t)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		reg, err := appauth.LoadIssuersFromKV(ctx, js, false)
		if err != nil {
			t.Fatalf("LoadIssuersFromKV: %v", err)
		}
		putIssuerRecord(ctx, t, js, map[string]any{
			"deployment_id": deploymentID,
			"generation":    uint64(1),
			"iss":           "https://app.example",
			"name":          "app-example",
			"jwks_url":      "http://app.example/jwks.json",
		})
		if unpinned, err := reg.HasUnpinnedIssuer(ctx); !errors.Is(err, appauth.ErrRefused) {
			t.Fatalf("HasUnpinnedIssuer = (%v, %v), want ErrRefused", unpinned, err)
		}
	})

	t.Run("IssuerByClientCert validates raw production record", func(t *testing.T) {
		t.Parallel()
		_, js := testenv.NATS(t)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		reg, err := appauth.LoadIssuersFromKV(ctx, js, true)
		if err != nil {
			t.Fatalf("LoadIssuersFromKV: %v", err)
		}
		pin := strings.Repeat("a", 64)
		putIssuerRecord(ctx, t, js, map[string]any{
			"deployment_id":      deploymentID,
			"generation":         uint64(1),
			"iss":                "https://app.example",
			"name":               "app-example",
			"jwks_url":           "https://app.example/jwks.json",
			"client_cert_sha256": pin,
			"dev":                true,
		})
		if issuer, err := reg.IssuerByClientCert(ctx, pin); !errors.Is(err, appauth.ErrRefused) {
			t.Fatalf("IssuerByClientCert = (%+v, %v), want ErrRefused", issuer, err)
		}
	})
}

// TestIssuerByClientCertRefusesDuplicatePinsInKV proves a duplicate pin already
// in KV never picks the first matching issuer: the lookup refuses and logs the
// issuer ids without logging the certificate value.
func TestIssuerByClientCertRefusesDuplicatePinsInKV(t *testing.T) {
	previous := slog.Default()
	var logs bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	reg, err := appauth.LoadIssuersFromKV(ctx, js, false)
	if err != nil {
		t.Fatalf("LoadIssuersFromKV: %v", err)
	}
	pin := strings.Repeat("AA:", 32)
	putIssuerRecord(ctx, t, js, map[string]any{
		"deployment_id":      deploymentID,
		"generation":         uint64(1),
		"iss":                "https://a.example",
		"name":               "a-example",
		"jwks_url":           "https://a.example/jwks.json",
		"client_cert_sha256": pin,
	})
	putIssuerRecord(ctx, t, js, map[string]any{
		"deployment_id":      deploymentID,
		"generation":         uint64(1),
		"iss":                "https://b.example",
		"name":               "b-example",
		"jwks_url":           "https://b.example/jwks.json",
		"client_cert_sha256": strings.Repeat("a", 64),
	})
	issuer, err := reg.IssuerByClientCert(ctx, pin)
	if !errors.Is(err, appauth.ErrRefused) {
		t.Fatalf("IssuerByClientCert = (%+v, %v), want ErrRefused", issuer, err)
	}
	if issuer.Iss != "" {
		t.Fatalf("IssuerByClientCert returned issuer %q on duplicate pins", issuer.Iss)
	}
	logged := logs.String()
	if !strings.Contains(logged, "https://a.example") || !strings.Contains(logged, "https://b.example") {
		t.Fatalf("duplicate-pin log lacks issuer names: %q", logged)
	}
	if strings.Contains(logged, strings.Repeat("a", 64)) || strings.Contains(logged, pin) {
		t.Fatalf("duplicate-pin log leaked the certificate pin: %q", logged)
	}
}

// TestInvalidKVRecordLogsAndCounts proves an invalid KV record refuses both
// certificate lookups while logging a rate-limited operator error naming the bad
// issuer without its certificate, and counting agentruntime.registry.invalid on
// every refused lookup.
func TestInvalidKVRecordLogsAndCounts(t *testing.T) {
	lookups := []struct {
		name string
		call func(context.Context, *appauth.Registry, string) error
	}{
		{
			name: "IssuerByClientCert",
			call: func(ctx context.Context, reg *appauth.Registry, pin string) error {
				_, err := reg.IssuerByClientCert(ctx, pin)
				return err
			},
		},
		{
			name: "HasUnpinnedIssuer",
			call: func(ctx context.Context, reg *appauth.Registry, _ string) error {
				_, err := reg.HasUnpinnedIssuer(ctx)
				return err
			},
		},
	}
	for _, lookup := range lookups {
		t.Run(lookup.name, func(t *testing.T) {
			previous := slog.Default()
			var logs bytes.Buffer
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			collect, restore := telemetry.InstallTestMetricReader()
			t.Cleanup(restore)

			_, js := testenv.NATS(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			reg, err := appauth.LoadIssuersFromKV(ctx, js, false)
			if err != nil {
				t.Fatalf("LoadIssuersFromKV: %v", err)
			}
			goodPin := strings.Repeat("a", 64)
			badPin := strings.Repeat("b", 64)
			putIssuerRecord(ctx, t, js, map[string]any{
				"deployment_id":      deploymentID,
				"generation":         uint64(1),
				"iss":                "https://good.example",
				"name":               "good-example",
				"jwks_url":           "https://good.example/jwks.json",
				"client_cert_sha256": goodPin,
			})
			putIssuerRecord(ctx, t, js, map[string]any{
				"deployment_id":      deploymentID,
				"generation":         uint64(1),
				"iss":                "https://bad.example",
				"name":               "bad-example",
				"jwks_url":           "http://bad.example/jwks.json",
				"client_cert_sha256": badPin,
			})

			for i := 0; i < 2; i++ {
				if err := lookup.call(ctx, reg, goodPin); !errors.Is(err, appauth.ErrRefused) {
					t.Fatalf("lookup %d error = %v, want ErrRefused", i+1, err)
				}
			}
			logged := logs.String()
			if got := strings.Count(logged, "invalid issuer registry record"); got != 1 {
				t.Fatalf("invalid-record log lines = %d, want 1: %q", got, logged)
			}
			if !strings.Contains(logged, "https://bad.example") {
				t.Fatalf("invalid-record log lacks bad issuer: %q", logged)
			}
			if strings.Contains(logged, goodPin) || strings.Contains(logged, badPin) {
				t.Fatalf("invalid-record log leaked a certificate pin: %q", logged)
			}

			var total int64
			for _, point := range collect() {
				if point.Name != "agentruntime.registry.invalid" {
					continue
				}
				for key := range point.Labels {
					if key != "reason" {
						t.Errorf("agentruntime.registry.invalid label %q is not allowed", key)
					}
				}
				total += point.Value
			}
			if total != 2 {
				t.Fatalf("agentruntime.registry.invalid = %d, want 2", total)
			}
		})
	}
}
