package admin

import (
	"net/http"
	"regexp"
	"time"

	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/store"
)

const (
	stopPath   = "/admin/v1/stop"
	resumePath = "/admin/v1/resume"
)

var spacePattern = regexp.MustCompile(`^spc_[0-9A-HJKMNP-TV-Z]{26}$`)

type stopVersionRequest struct {
	versionLocator
	Space           string `json:"space,omitempty"`
	Reason          string `json:"reason"`
	DurationSeconds int64  `json:"duration_seconds"`
}

type resumeVersionRequest struct {
	versionLocator
	Space string `json:"space,omitempty"`
}

func parseStopTarget(w http.ResponseWriter, input versionLocator, space string) (domain.StopTarget, domain.Tenant, bool) {
	tenant, name, field, ok := parseTenantAndName(input.Tenant, input.Name)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_argument", field)
		return domain.StopTarget{}, "", false
	}
	target := domain.StopTarget{Name: name, Space: space}
	if input.Hash != "" {
		hash, err := domain.ParseSkillHash(input.Hash)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_argument", "hash")
			return domain.StopTarget{}, "", false
		}
		target.Hash = hash
	}
	if space != "" && !spacePattern.MatchString(space) {
		writeError(w, http.StatusBadRequest, "invalid_argument", "space")
		return domain.StopTarget{}, "", false
	}
	return target, tenant, true
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request, principal Principal) {
	var input stopVersionRequest
	if !decodeJSON(w, r, &input) {
		return
	}
	issuer, ok := s.issuerFor(w, principal, input.App, config.RoleStop)
	if !ok {
		return
	}
	target, tenant, ok := parseStopTarget(w, input.versionLocator, input.Space)
	if !ok {
		return
	}
	if reasonLength := len([]rune(input.Reason)); reasonLength == 0 || reasonLength > domain.MaxReasonChars {
		writeError(w, http.StatusBadRequest, "invalid_argument", "reason")
		return
	}
	if input.DurationSeconds < 0 || input.DurationSeconds > int64(domain.MaxStopDuration/time.Second) {
		writeError(w, http.StatusBadRequest, "invalid_argument", "duration_seconds")
		return
	}
	s.applyStop(w, r, principal, issuer, tenant, store.StopRequest{
		Target: target, Action: domain.ActionStop, Reason: input.Reason,
		Duration: time.Duration(input.DurationSeconds) * time.Second, By: principal.Admin, Decided: s.now(),
	}, input.App, "skill stopped", stopPath)
}

func (s *Server) handleResume(w http.ResponseWriter, r *http.Request, principal Principal) {
	var input resumeVersionRequest
	if !decodeJSON(w, r, &input) {
		return
	}
	issuer, ok := s.issuerFor(w, principal, input.App, config.RoleStop)
	if !ok {
		return
	}
	target, tenant, ok := parseStopTarget(w, input.versionLocator, input.Space)
	if !ok {
		return
	}
	s.applyStop(w, r, principal, issuer, tenant, store.StopRequest{
		Target: target, Action: domain.ActionResume, By: principal.Admin, Decided: s.now(),
	}, input.App, "skill resumed", resumePath)
}

func (s *Server) applyStop(w http.ResponseWriter, r *http.Request, principal Principal, issuer domain.Issuer, tenant domain.Tenant, input store.StopRequest, app, action, route string) {
	decision, err := s.store.ApplyStop(r.Context(), issuer, tenant, input)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	s.logMutation(r, principal.Admin, action, app, route)
	writeJSON(w, http.StatusOK, struct {
		Seq int64 `json:"seq"`
	}{Seq: decision.Seq})
}
