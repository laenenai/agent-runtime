package admin

import (
	"crypto/ed25519"
	"encoding/base64"
	"log/slog"
	"net/http"
	"regexp"

	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/domain"
)

const (
	whoamiPath = "/admin/v1/whoami"
	enrollPath = "/admin/v1/publisher-keys/enroll"
	revokePath = "/admin/v1/publisher-keys/revoke"
)

var publisherKeyIDPattern = regexp.MustCompile(`^pk_[0-9a-f]{32}$`)

type enrollPublisherKeyRequest struct {
	App       string `json:"app"`
	PublicKey string `json:"public_key"`
}

type revokePublisherKeyRequest struct {
	App   string `json:"app"`
	KeyID string `json:"key_id"`
}

func (s *Server) issuerFor(w http.ResponseWriter, principal Principal, app string, role config.Role) (domain.Issuer, bool) {
	if app == "" {
		writeError(w, http.StatusBadRequest, "invalid_argument", "app")
		return "", false
	}
	issuer, known := s.issuers[app]
	if !principal.Can(app, role) || !known {
		writeError(w, http.StatusForbidden, "permission_denied", "")
		return "", false
	}
	return issuer, true
}

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request, principal Principal) {
	var request enrollPublisherKeyRequest
	if !decodeJSON(w, r, &request) {
		return
	}
	issuer, ok := s.issuerFor(w, principal, request.App, config.RoleKeys)
	if !ok {
		return
	}
	publicKey, err := base64.RawURLEncoding.DecodeString(request.PublicKey)
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		writeError(w, http.StatusBadRequest, "invalid_argument", "public_key")
		return
	}
	keyID, err := s.store.EnrollPublisherKey(r.Context(), issuer, ed25519.PublicKey(publicKey), principal.Admin, s.now())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	s.logger.LogAttrs(r.Context(), slog.LevelInfo, "publisher key enrolled",
		slog.String("admin", principal.Admin), slog.String("app", request.App))
	writeJSON(w, http.StatusOK, struct {
		KeyID domain.PublisherKeyID `json:"key_id"`
	}{KeyID: keyID})
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request, principal Principal) {
	var request revokePublisherKeyRequest
	if !decodeJSON(w, r, &request) {
		return
	}
	issuer, ok := s.issuerFor(w, principal, request.App, config.RoleKeys)
	if !ok {
		return
	}
	if !publisherKeyIDPattern.MatchString(request.KeyID) {
		writeError(w, http.StatusBadRequest, "invalid_argument", "key_id")
		return
	}
	if err := s.store.RevokePublisherKey(r.Context(), issuer, domain.PublisherKeyID(request.KeyID), principal.Admin, s.now()); err != nil {
		writeStoreError(w, err)
		return
	}
	s.logger.LogAttrs(r.Context(), slog.LevelInfo, "publisher key revoked",
		slog.String("admin", principal.Admin), slog.String("app", request.App))
	writeJSON(w, http.StatusOK, struct{}{})
}
