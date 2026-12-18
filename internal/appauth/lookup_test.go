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
		"jwks_url":           "https://a.example/jwks.json",
		"client_cert_sha256": pin,
	})
	putIssuerRecord(ctx, t, js, map[string]any{
		"deployment_id":      deploymentID,
		"generation":         uint64(1),
		"iss":                "https://b.example",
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
