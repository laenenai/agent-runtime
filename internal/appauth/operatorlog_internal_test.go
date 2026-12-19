package appauth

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

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// putLookupRecord writes one raw issuer record into the issuers bucket.
func putLookupRecord(ctx context.Context, t *testing.T, js jetstream.JetStream, rec map[string]any) {
	t.Helper()
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal issuer record: %v", err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVIssuers)
	if err != nil {
		t.Fatalf("open issuer kv: %v", err)
	}
	if _, err := kv.Put(ctx, tenancy.IssuerKeyFor(rec["iss"].(string)).String(), data); err != nil {
		t.Fatalf("put issuer record: %v", err)
	}
}

// TestDuplicatePinWarningRateLimited proves the duplicate-pin warning is logged
// at most once a minute for the same issuer set, and once immediately when the
// set of issuers changes.
func TestDuplicatePinWarningRateLimited(t *testing.T) {
	previous := slog.Default()
	var logs bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	reg, err := LoadIssuersFromKV(ctx, js, false)
	if err != nil {
		t.Fatalf("LoadIssuersFromKV: %v", err)
	}
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	reg.logNow = func() time.Time { return now }

	pinA := strings.Repeat("AA:", 32)
	pinB := strings.Repeat("CC:", 32)
	for _, rec := range []map[string]any{
		{
			"deployment_id":      "agent-runtime:test",
			"generation":         uint64(1),
			"iss":                "https://a.example",
			"name":               "a-example",
			"jwks_url":           "https://a.example/jwks.json",
			"client_cert_sha256": pinA,
		},
		{
			"deployment_id":      "agent-runtime:test",
			"generation":         uint64(1),
			"iss":                "https://b.example",
			"name":               "b-example",
			"jwks_url":           "https://b.example/jwks.json",
			"client_cert_sha256": strings.Repeat("a", 64),
		},
	} {
		putLookupRecord(ctx, t, js, rec)
	}
	call := func(pin string) {
		t.Helper()
		if _, err := reg.IssuerByClientCert(ctx, pin); !errors.Is(err, ErrRefused) {
			t.Fatalf("IssuerByClientCert = %v, want ErrRefused", err)
		}
	}
	warnings := func() int {
		return strings.Count(logs.String(), "duplicate client certificate pins")
	}

	call(pinA)
	call(pinA)
	if got := warnings(); got != 1 {
		t.Fatalf("duplicate-pin warnings after two calls = %d, want 1", got)
	}
	now = now.Add(30 * time.Second)
	call(pinA)
	if got := warnings(); got != 1 {
		t.Fatalf("duplicate-pin warnings after 30 s = %d, want 1", got)
	}
	now = now.Add(31 * time.Second)
	call(pinA)
	if got := warnings(); got != 2 {
		t.Fatalf("duplicate-pin warnings after 61 s = %d, want 2", got)
	}

	// A second duplicate pair changes the issuer set, so it warns immediately
	// even though the minute has not elapsed for the new set.
	for _, rec := range []map[string]any{
		{
			"deployment_id":      "agent-runtime:test",
			"generation":         uint64(1),
			"iss":                "https://c.example",
			"name":               "c-example",
			"jwks_url":           "https://c.example/jwks.json",
			"client_cert_sha256": pinB,
		},
		{
			"deployment_id":      "agent-runtime:test",
			"generation":         uint64(1),
			"iss":                "https://d.example",
			"name":               "d-example",
			"jwks_url":           "https://d.example/jwks.json",
			"client_cert_sha256": strings.Repeat("c", 64),
		},
	} {
		putLookupRecord(ctx, t, js, rec)
	}
	call(pinA)
	if got := warnings(); got != 3 {
		t.Fatalf("duplicate-pin warnings after issuer set changed = %d, want 3", got)
	}
}
