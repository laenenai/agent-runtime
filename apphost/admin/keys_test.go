package admin_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/apphost/apphosttest"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/store"
)

const (
	publisherPublicKey = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
	publisherKeyID     = "pk_21fe31dfa154a261626bf854046fd227"
)

func enrollRequest(app, publicKey string) string {
	return fmt.Sprintf(`{"app":%q,"public_key":%q}`, app, publicKey)
}

func revokeRequest(app, keyID string) string {
	return fmt.Sprintf(`{"app":%q,"key_id":%q}`, app, keyID)
}

func rawPublisherKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	key, err := base64.RawURLEncoding.DecodeString(publisherPublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		t.Fatalf("invalid test key vector: len %d, %v", len(key), err)
	}
	return ed25519.PublicKey(key)
}

func TestRightsKeyedByIssuer(t *testing.T) {
	certificate, pin := apphosttest.NewClientCert(t)
	cfg, registry := newTestConfig(pin)
	handler := newTestHandler(t, cfg)

	allowed := adminRequest(t, handler, certificate, http.MethodPost, enrollPath, enrollRequest("hdm", publisherPublicKey))
	assertResponse(t, allowed, http.StatusOK, `{"key_id":"`+publisherKeyID+`"}`)

	denied := adminRequest(t, handler, certificate, http.MethodPost, enrollPath, enrollRequest("other", publisherPublicKey))
	assertResponse(t, denied, http.StatusForbidden, `{"code":"permission_denied"}`)
	unknown := adminRequest(t, handler, certificate, http.MethodPost, enrollPath, enrollRequest("zzz", publisherPublicKey))
	assertResponse(t, unknown, http.StatusForbidden, `{"code":"permission_denied"}`)
	if denied.status != unknown.status || denied.body != unknown.body {
		t.Errorf("unknown-app response differs from denied app: denied %d %q, unknown %d %q", denied.status, denied.body, unknown.status, unknown.body)
	}

	issuerA := domain.Issuer("https://a.example")
	issuerB := domain.Issuer("https://b.example")
	if _, err := registry.PublisherKey(context.Background(), issuerA, publisherKeyID); err != nil {
		t.Errorf("enrolled key not found at authorized issuer: %v", err)
	}
	if _, err := registry.PublisherKey(context.Background(), issuerB, publisherKeyID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("other issuer lookup error = %v, want ErrNotFound", err)
	}
}

func TestEnrollReturnsKeyIDVector(t *testing.T) {
	certificate, pin := apphosttest.NewClientCert(t)
	cfg, _ := newTestConfig(pin)
	response := adminRequest(t, newTestHandler(t, cfg), certificate, http.MethodPost, enrollPath, enrollRequest("hdm", publisherPublicKey))
	assertResponse(t, response, http.StatusOK, `{"key_id":"`+publisherKeyID+`"}`)
}

func TestEnrollRefusesBadKey(t *testing.T) {
	key := rawPublisherKey(t)
	for _, tc := range []struct {
		name      string
		publicKey string
	}{
		{name: "31 bytes", publicKey: base64.RawURLEncoding.EncodeToString(key[:31])},
		{name: "33 bytes", publicKey: base64.RawURLEncoding.EncodeToString(append(append([]byte(nil), key...), 0))},
		{name: "padded base64", publicKey: base64.URLEncoding.EncodeToString(key)},
		{name: "standard alphabet", publicKey: base64.RawStdEncoding.EncodeToString(key)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			certificate, pin := apphosttest.NewClientCert(t)
			cfg, _ := newTestConfig(pin)
			response := adminRequest(t, newTestHandler(t, cfg), certificate, http.MethodPost, enrollPath, enrollRequest("hdm", tc.publicKey))
			assertResponse(t, response, http.StatusBadRequest, `{"code":"invalid_argument","field":"public_key"}`)
		})
	}
}

func TestRevokeThenLookupNotFound(t *testing.T) {
	certificate, pin := apphosttest.NewClientCert(t)
	cfg, registry := newTestConfig(pin)
	handler := newTestHandler(t, cfg)
	enrolled := adminRequest(t, handler, certificate, http.MethodPost, enrollPath, enrollRequest("hdm", publisherPublicKey))
	if enrolled.status != http.StatusOK {
		t.Fatalf("enroll = %d %q", enrolled.status, enrolled.body)
	}

	revoked := adminRequest(t, handler, certificate, http.MethodPost, revokePath, revokeRequest("hdm", publisherKeyID))
	assertResponse(t, revoked, http.StatusOK, `{}`)
	if _, err := registry.PublisherKey(context.Background(), domain.Issuer("https://a.example"), publisherKeyID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("lookup after revoke error = %v, want ErrNotFound", err)
	}
}

func TestAdminLogsNoKeys(t *testing.T) {
	certificate, pin := apphosttest.NewClientCert(t)
	cfg, _ := newTestConfig(pin)
	var logs bytes.Buffer
	cfg.Logger = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	handler := newTestHandler(t, cfg)
	enrolled := adminRequest(t, handler, certificate, http.MethodPost, enrollPath, enrollRequest("hdm", publisherPublicKey))
	if enrolled.status != http.StatusOK {
		t.Fatalf("enroll = %d %q", enrolled.status, enrolled.body)
	}
	revoked := adminRequest(t, handler, certificate, http.MethodPost, revokePath, revokeRequest("hdm", publisherKeyID))
	if revoked.status != http.StatusOK {
		t.Fatalf("revoke = %d %q", revoked.status, revoked.body)
	}
	for _, canary := range []string{publisherPublicKey, publisherKeyID} {
		if strings.Contains(logs.String(), canary) {
			t.Errorf("admin log contains key material or id: %s", logs.String())
		}
	}
	var entry map[string]any
	decoder := json.NewDecoder(&logs)
	if err := decoder.Decode(&entry); err != nil {
		t.Fatalf("admin did not emit JSON logs: %v", err)
	}
}
