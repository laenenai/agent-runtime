package admin

import (
	"net/http"

	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/domain"
)

const (
	approvePath = "/admin/v1/approve"
	rejectPath  = "/admin/v1/reject"
	retirePath  = "/admin/v1/retire"
)

type versionLocator struct {
	App    string `json:"app"`
	Tenant string `json:"tenant,omitempty"`
	Name   string `json:"name"`
	Hash   string `json:"hash"`
}

type classificationInput struct {
	Level        string   `json:"level"`
	Compartments []string `json:"compartments"`
}

type policyInput struct {
	MaxClassification  classificationInput `json:"max_classification"`
	Tools              []string            `json:"tools"`
	RequiresLocalModel bool                `json:"requires_local_model"`
}

type approveVersionRequest struct {
	versionLocator
	Policy policyInput `json:"policy"`
}

func parseTenantAndName(rawTenant, rawName string) (domain.Tenant, domain.QualifiedName, string, bool) {
	name, err := domain.ParseQualifiedName(rawName)
	if err != nil {
		return "", "", "name", false
	}
	tenant := domain.Tenant("")
	if rawTenant != "" {
		tenant, err = domain.ParseTenant(rawTenant)
		if err != nil {
			return "", "", "tenant", false
		}
	}
	if err := domain.ValidateTenantFor(name, tenant); err != nil {
		return "", "", "tenant", false
	}
	return tenant, name, "", true
}

func parseLocator(w http.ResponseWriter, input versionLocator) (domain.Tenant, domain.QualifiedName, domain.SkillHash, bool) {
	tenant, name, field, ok := parseTenantAndName(input.Tenant, input.Name)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_argument", field)
		return "", "", "", false
	}
	hash, err := domain.ParseSkillHash(input.Hash)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", "hash")
		return "", "", "", false
	}
	return tenant, name, hash, true
}

func parseApprovalPolicy(w http.ResponseWriter, input policyInput) (domain.Policy, bool) {
	if _, err := domain.ParseLabel(input.MaxClassification.Level, input.MaxClassification.Compartments); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", "policy.max_classification")
		return domain.Policy{}, false
	}
	policy, err := domain.ParsePolicy(input.MaxClassification.Level, input.MaxClassification.Compartments, input.Tools, input.RequiresLocalModel)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", "policy.tools")
		return domain.Policy{}, false
	}
	return policy, true
}

func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request, principal Principal) {
	var input approveVersionRequest
	if !decodeJSON(w, r, &input) {
		return
	}
	issuer, ok := s.issuerFor(w, principal, input.App, config.RoleApprove)
	if !ok {
		return
	}
	tenant, name, hash, ok := parseLocator(w, input.versionLocator)
	if !ok {
		return
	}
	policy, ok := parseApprovalPolicy(w, input.Policy)
	if !ok {
		return
	}
	published, err := s.store.GetVersion(r.Context(), issuer, tenant, name, hash)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	selfApprove := published.PublishedBy == principal.Admin
	if selfApprove && !s.allowSelfApprove {
		writeError(w, http.StatusForbidden, "permission_denied", "")
		return
	}
	if _, err := s.store.Approve(r.Context(), issuer, tenant, name, hash, policy, principal.Admin, s.now(), selfApprove); err != nil {
		writeStoreError(w, err)
		return
	}
	s.logMutation(r, principal.Admin, "version approved", input.App, approvePath)
	writeJSON(w, http.StatusOK, struct{}{})
}

func (s *Server) handleReject(w http.ResponseWriter, r *http.Request, principal Principal) {
	s.handleRejectOrRetire(w, r, principal, false)
}

func (s *Server) handleRetire(w http.ResponseWriter, r *http.Request, principal Principal) {
	s.handleRejectOrRetire(w, r, principal, true)
}

func (s *Server) handleRejectOrRetire(w http.ResponseWriter, r *http.Request, principal Principal, retire bool) {
	var input versionLocator
	if !decodeJSON(w, r, &input) {
		return
	}
	issuer, ok := s.issuerFor(w, principal, input.App, config.RoleApprove)
	if !ok {
		return
	}
	tenant, name, hash, ok := parseLocator(w, input)
	if !ok {
		return
	}
	var err error
	action, route := "version rejected", rejectPath
	if retire {
		action, route = "version retired", retirePath
		_, err = s.store.Retire(r.Context(), issuer, tenant, name, hash, principal.Admin, s.now())
	} else {
		_, err = s.store.Reject(r.Context(), issuer, tenant, name, hash, principal.Admin, s.now())
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	s.logMutation(r, principal.Admin, action, input.App, route)
	writeJSON(w, http.StatusOK, struct{}{})
}
