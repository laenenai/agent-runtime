package admin

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/domain"
)

const versionsPath = "/admin/v1/versions"

type listVersionsRequest struct {
	App    string `json:"app"`
	Tenant string `json:"tenant,omitempty"`
	Name   string `json:"name,omitempty"`
}

type versionResponse struct {
	Issuer         domain.Issuer         `json:"issuer"`
	Tenant         domain.Tenant         `json:"tenant"`
	Name           domain.QualifiedName  `json:"name"`
	Hash           domain.SkillHash      `json:"hash"`
	State          domain.VersionState   `json:"state"`
	Description    string                `json:"description"`
	Tags           []string              `json:"tags"`
	BlobKey        string                `json:"blob_key"`
	SizeBytes      int64                 `json:"size_bytes"`
	PublishedBy    string                `json:"published_by"`
	PublisherKeyID domain.PublisherKeyID `json:"publisher_key_id"`
	PublishedAt    time.Time             `json:"published_at"`
	Policy         *policyInput          `json:"policy"`
	ApprovedBy     string                `json:"approved_by"`
	ApprovedAt     time.Time             `json:"approved_at"`
	DecidedBy      string                `json:"decided_by"`
	DecidedAt      time.Time             `json:"decided_at"`
}

func (s *Server) issuerForAnyRole(w http.ResponseWriter, principal Principal, app string) (domain.Issuer, bool) {
	if app == "" {
		writeError(w, http.StatusBadRequest, "invalid_argument", "app")
		return "", false
	}
	issuer, known := s.issuers[app]
	allowed := false
	for _, role := range []config.Role{config.RolePublish, config.RoleApprove, config.RoleStop, config.RoleKeys} {
		allowed = allowed || principal.Can(app, role)
	}
	if !known || !allowed {
		writeError(w, http.StatusForbidden, "permission_denied", "")
		return "", false
	}
	return issuer, true
}

func (s *Server) handleVersions(w http.ResponseWriter, r *http.Request, principal Principal) {
	var input listVersionsRequest
	if !decodeJSON(w, r, &input) {
		return
	}
	issuer, ok := s.issuerForAnyRole(w, principal, input.App)
	if !ok {
		return
	}
	var tenant domain.Tenant
	var name domain.QualifiedName
	var err error
	if input.Tenant != "" {
		tenant, err = domain.ParseTenant(input.Tenant)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_argument", "tenant")
			return
		}
	}
	if input.Name != "" {
		_, name, _, ok = parseTenantAndName(input.Tenant, input.Name)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid_argument", "name")
			return
		}
	}
	versions, err := s.store.ListVersions(r.Context(), issuer, tenant, name)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	result := struct {
		Versions []versionResponse `json:"versions"`
	}{Versions: make([]versionResponse, 0, len(versions))}
	for _, version := range versions {
		result.Versions = append(result.Versions, makeVersionResponse(version))
	}
	s.logger.LogAttrs(r.Context(), slog.LevelDebug, "versions listed",
		slog.String("admin", principal.Admin), slog.String("app", input.App), slog.String("route", versionsPath), slog.Int("count", len(result.Versions)))
	writeJSON(w, http.StatusOK, result)
}

func makeVersionResponse(version domain.Version) versionResponse {
	response := versionResponse{
		Issuer: version.Issuer, Tenant: version.Tenant, Name: version.Name, Hash: version.Hash, State: version.State,
		Description: version.Description, Tags: append([]string{}, version.Tags...), BlobKey: version.BlobKey,
		SizeBytes: version.SizeBytes, PublishedBy: version.PublishedBy, PublisherKeyID: version.PublisherKeyID,
		PublishedAt: version.PublishedAt, ApprovedBy: version.ApprovedBy, ApprovedAt: version.ApprovedAt,
		DecidedBy: version.DecidedBy, DecidedAt: version.DecidedAt,
	}
	if version.Policy != nil {
		response.Policy = &policyInput{
			MaxClassification: classificationInput{
				Level: version.Policy.MaxClassification.Level.String(), Compartments: append([]string{}, version.Policy.MaxClassification.Compartments...),
			},
			Tools: append([]string{}, version.Policy.Tools...), RequiresLocalModel: version.Policy.RequiresLocalModel,
		}
	}
	return response
}

func (s *Server) logMutation(r *http.Request, admin, action, app, route string) {
	s.logger.LogAttrs(r.Context(), slog.LevelInfo, action,
		slog.String("admin", admin), slog.String("app", app), slog.String("route", route))
}
