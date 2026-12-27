package admin_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/apphost/apphosttest"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/store"
	"github.com/laenenai/agent-runtime/apphost/store/memstore"
)

func TestAdminGetRefused(t *testing.T) {
	certificate, pin := apphosttest.NewClientCert(t)
	cfg, _ := newTestConfig(pin)
	response := adminRequest(t, newTestHandler(t, cfg), certificate, http.MethodGet, whoamiPath, "")
	assertResponse(t, response, http.StatusMethodNotAllowed, `{"code":"method_not_allowed"}`)
	if got := response.header.Get("Allow"); got != http.MethodPost {
		t.Errorf("Allow = %q, want POST", got)
	}
}

func TestAdminUnknownFieldRefused(t *testing.T) {
	certificate, pin := apphosttest.NewClientCert(t)
	cfg, _ := newTestConfig(pin)
	response := adminRequest(t, newTestHandler(t, cfg), certificate, http.MethodPost, enrollPath, `{"app":"hdm","public_key":"`+publisherPublicKey+`","extra":true}`)
	assertResponse(t, response, http.StatusBadRequest, `{"code":"invalid_argument","field":"body"}`)
}

func TestAdminRequestBodyBoundAndContentType(t *testing.T) {
	certificate, pin := apphosttest.NewClientCert(t)
	cfg, _ := newTestConfig(pin)
	handler := newTestHandler(t, cfg)
	t.Run("oversize", func(t *testing.T) {
		body := strings.Repeat(" ", 16<<10) + `{}`
		response := adminRequest(t, handler, certificate, http.MethodPost, whoamiPath, body)
		assertResponse(t, response, http.StatusBadRequest, `{"code":"invalid_argument","field":"body"}`)
	})
	t.Run("wrong content type", func(t *testing.T) {
		response := performAdminRequest(t, handler, certificate, http.MethodPost, whoamiPath, `{}`, "text/plain")
		assertResponse(t, response, http.StatusBadRequest, `{"code":"invalid_argument","field":"body"}`)
	})
}

type revokeErrorStore struct {
	store.Store
	err error
}

func (s revokeErrorStore) RevokePublisherKey(context.Context, domain.Issuer, domain.PublisherKeyID, string, time.Time) error {
	return s.err
}

func (s revokeErrorStore) EnrollPublisherKey(context.Context, domain.Issuer, ed25519.PublicKey, string, time.Time) (domain.PublisherKeyID, error) {
	return "", s.err
}

func TestStoreErrorsMapped(t *testing.T) {
	for _, tc := range []struct {
		name       string
		err        error
		wantStatus int
		wantBody   string
	}{
		{name: "not found", err: store.ErrNotFound, wantStatus: http.StatusNotFound, wantBody: `{"code":"not_found"}`},
		{name: "conflict", err: store.ErrConflict, wantStatus: http.StatusConflict, wantBody: `{"code":"failed_precondition"}`},
		{name: "internal", err: errors.New("backend canary must not escape"), wantStatus: http.StatusInternalServerError, wantBody: `{"code":"internal"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			certificate, pin := apphosttest.NewClientCert(t)
			cfg, _ := newTestConfig(pin)
			cfg.Store = revokeErrorStore{Store: memstore.New(), err: tc.err}
			response := adminRequest(t, newTestHandler(t, cfg), certificate, http.MethodPost, revokePath, revokeRequest("hdm", publisherKeyID))
			assertResponse(t, response, tc.wantStatus, tc.wantBody)
			if strings.Contains(response.body, "backend canary") {
				t.Fatal("store error text escaped in response")
			}
		})
	}
}
