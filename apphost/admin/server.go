// Package admin serves apphost's separate administrative API. A pinned
// client-certificate leaf identifies the administrator, and every storage
// operation is resolved through the granted app's own issuer.
package admin

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/laenenai/agent-runtime/apphost/blob"
	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/store"
)

// Config supplies the authenticated administrators, hosted apps and ports used
// by the administrative API.
type Config struct {
	Admins           []config.Admin
	Apps             []config.App
	Store            store.Store
	Blobs            blob.Store
	Logger           *slog.Logger
	Now              func() time.Time
	AllowSelfApprove bool
}

// Server is an administrative HTTP handler.
type Server struct {
	admins           []config.Admin
	issuers          map[string]domain.Issuer
	store            store.Store
	blobs            blob.Store
	logger           *slog.Logger
	now              func() time.Time
	allowSelfApprove bool
}

// NewServer validates the app issuers once, at the configuration boundary.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, errors.New("apphost/admin: store is required")
	}
	issuers := make(map[string]domain.Issuer, len(cfg.Apps))
	for _, app := range cfg.Apps {
		issuer, err := domain.ParseIssuer(app.Issuer)
		if err != nil {
			return nil, fmt.Errorf("apphost/admin: invalid app issuer: %w", err)
		}
		issuers[app.Name] = issuer
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Server{
		admins: cfg.Admins, issuers: issuers, store: cfg.Store, blobs: cfg.Blobs,
		logger: cfg.Logger, now: cfg.Now, allowSelfApprove: cfg.AllowSelfApprove,
	}, nil
}

// Handler returns the administrative API's authentication and routing handler.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

// TLSConfig loads the admin server key pair. Any client certificate is accepted
// at the TLS layer; Authenticate applies the administrator's pin.
func TLSConfig(certFile, keyFile string) (*tls.Config, error) {
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("apphost/admin: load TLS certificate: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAnyClientCert,
	}, nil
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("x-request-id", freshRequestID())
	w.Header().Set("Cache-Control", "no-store")
	principal, ok := Authenticate(r.TLS, s.admins, s.now())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "")
		return
	}

	switch r.URL.Path {
	case whoamiPath, enrollPath, revokePath, publishPath, approvePath, rejectPath, retirePath, stopPath, resumePath, versionsPath:
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "")
			return
		}
	default:
		writeError(w, http.StatusNotFound, "not_found", "")
		return
	}

	switch r.URL.Path {
	case whoamiPath:
		s.handleWhoami(w, r, principal)
	case enrollPath:
		s.handleEnroll(w, r, principal)
	case revokePath:
		s.handleRevoke(w, r, principal)
	case publishPath:
		s.handlePublish(w, r, principal)
	case approvePath:
		s.handleApprove(w, r, principal)
	case rejectPath:
		s.handleReject(w, r, principal)
	case retirePath:
		s.handleRetire(w, r, principal)
	case stopPath:
		s.handleStop(w, r, principal)
	case resumePath:
		s.handleResume(w, r, principal)
	case versionsPath:
		s.handleVersions(w, r, principal)
	}
}

func (s *Server) handleWhoami(w http.ResponseWriter, r *http.Request, principal Principal) {
	if !decodeJSON(w, r, &struct{}{}) {
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Admin  string                   `json:"admin"`
		Grants map[string][]config.Role `json:"grants"`
	}{Admin: principal.Admin, Grants: principal.grants})
}

func freshRequestID() string {
	var random [16]byte
	_, _ = rand.Read(random[:])
	return hex.EncodeToString(random[:])
}
