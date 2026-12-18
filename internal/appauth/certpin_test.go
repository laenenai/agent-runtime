package appauth_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestLoadRejectsNormalizedDuplicateCertPins proves two issuers whose
// client_cert_sha256 values collide after normalization (lowercase, colons
// stripped) are refused at load, while distinct pins are accepted.
func TestLoadRejectsNormalizedDuplicateCertPins(t *testing.T) {
	t.Parallel()
	path := writeRegistryFile(t, registryConfig{
		DeploymentID: deploymentID,
		Issuers: []issuerConfig{
			{
				Iss:              "https://a.example",
				JWKSURL:          "https://a.example/jwks.json",
				ClientCertSHA256: strings.Repeat("AA:", 32),
			},
			{
				Iss:              "https://b.example",
				JWKSURL:          "https://b.example/jwks.json",
				ClientCertSHA256: strings.Repeat("a", 64),
			},
		},
	})
	_, err := appauth.LoadIssuers(path, false)
	requireRefused(t, err)

	distinct := writeRegistryFile(t, registryConfig{
		DeploymentID: deploymentID,
		Issuers: []issuerConfig{
			{
				Iss:              "https://a.example",
				JWKSURL:          "https://a.example/jwks.json",
				ClientCertSHA256: strings.Repeat("AA:", 32),
			},
			{
				Iss:              "https://b.example",
				JWKSURL:          "https://b.example/jwks.json",
				ClientCertSHA256: strings.Repeat("BB:", 32),
			},
		},
	})
	if _, err := appauth.LoadIssuers(distinct, false); err != nil {
		t.Fatalf("LoadIssuers with distinct pins: %v", err)
	}
}

// TestLoadFromKVRejectsNormalizedDuplicateCertPins proves the registry loaded
// from the issuers bucket also refuses two entries whose pins normalize to the
// same value, so a directly written KV state cannot slip past validation.
func TestLoadFromKVRejectsNormalizedDuplicateCertPins(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	kv, err := js.KeyValue(ctx, natsx.KVIssuers)
	if err != nil {
		t.Fatalf("open issuer kv: %v", err)
	}
	records := []map[string]any{
		{
			"deployment_id":      deploymentID,
			"generation":         1,
			"iss":                "https://a.example",
			"name":               "a-example",
			"jwks_url":           "https://a.example/jwks.json",
			"client_cert_sha256": strings.Repeat("AA:", 32),
		},
		{
			"deployment_id":      deploymentID,
			"generation":         1,
			"iss":                "https://b.example",
			"name":               "b-example",
			"jwks_url":           "https://b.example/jwks.json",
			"client_cert_sha256": strings.Repeat("a", 64),
		},
	}
	for _, rec := range records {
		data, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("marshal issuer record: %v", err)
		}
		key := tenancy.IssuerKeyFor(rec["iss"].(string)).String()
		if _, err := kv.Put(ctx, key, data); err != nil {
			t.Fatalf("put issuer record: %v", err)
		}
	}
	_, err = appauth.LoadIssuersFromKV(ctx, js, false)
	if !errors.Is(err, appauth.ErrRefused) {
		t.Fatalf("LoadIssuersFromKV = %v, want ErrRefused", err)
	}
}
