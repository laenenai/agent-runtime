package delivery

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/laenenai/agent-runtime/apphost/blob"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/ratelimit"
	"github.com/laenenai/agent-runtime/apphost/store"
	"github.com/laenenai/agent-runtime/apphost/vhost"
)

const (
	bundlePathPrefix   = "/skills/v1/bundles/"
	bundleAuditTimeout = 5 * time.Second
	bundleWriteTimeout = 30 * time.Second
)

// ParseBundlePath matches the two raw bundle segments, then percent-decodes
// each exactly once. In particular, an escaped slash in name never becomes a
// path separator before the segment count has been checked.
func ParseBundlePath(escapedPath string) (domain.QualifiedName, domain.SkillHash, bool) {
	if !strings.HasPrefix(escapedPath, bundlePathPrefix) {
		return "", "", false
	}
	rawName, rawHash, found := strings.Cut(strings.TrimPrefix(escapedPath, bundlePathPrefix), "/")
	if !found || rawName == "" || rawHash == "" || strings.Contains(rawHash, "/") {
		return "", "", false
	}
	decodedName, err := url.PathUnescape(rawName)
	if err != nil {
		return "", "", false
	}
	decodedHash, err := url.PathUnescape(rawHash)
	if err != nil {
		return "", "", false
	}
	name, nameErr := domain.ParseQualifiedName(decodedName)
	hash, hashErr := domain.ParseSkillHash(decodedHash)
	if nameErr != nil || hashErr != nil {
		return "", "", false
	}
	return name, hash, true
}

// BundleHandler serves one verified bundle after authentication, rate
// limiting, syntactic validation, visibility, approval and stop checks. The
// semaphore covers the verified read, audit and response write; waiting is
// bounded by the request context, and an acquired slot is released on every path.
func (s *Service) BundleHandler(host *vhost.Host, blobs blob.Store, maxConcurrent int) http.Handler {
	semaphore := make(chan struct{}, maxConcurrent)
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		claims, err := host.Authenticate(request.Context(), request.Header.Get("Authorization"), ratelimit.ScopeFetch)
		if err != nil {
			vhost.WriteJSONError(w, http.StatusUnauthorized, "unauthenticated")
			return
		}
		if s.store == nil || blobs == nil {
			vhost.WriteJSONError(w, http.StatusInternalServerError, "internal")
			return
		}

		issuer := domain.Issuer(host.App.Issuer)
		audit := s.startAudit(issuer, "GetBundle")
		status, code, outcome := http.StatusInternalServerError, "internal", "internal"
		var data []byte
		var etag, retryHeader string
		slotHeld := false
		defer func(ctx context.Context) {
			// This defer runs after the audit and after any response body write.
			// Until then the verified bundle still counts against the memory cap.
			defer func() {
				if slotHeld {
					<-semaphore
				}
			}()
			if status == http.StatusOK {
				// The write deadline is set before the ok audit: a connection that
				// cannot bound the write answers the uniform internal error, and
				// its audit row says internal, never ok.
				timeout := s.bundleWriteTimeout
				if timeout == 0 {
					timeout = bundleWriteTimeout
				}
				if err := http.NewResponseController(w).SetWriteDeadline(s.now().Add(timeout)); err != nil {
					status, code, outcome = http.StatusInternalServerError, "internal", "internal"
					data = nil
				}
			}
			if status == http.StatusOK {
				// Delivery is fail-closed on its mandatory ok audit. This append
				// finishes before any success header or bundle byte is written.
				audit.Outcome = outcome
				auditCtx, cancelAudit := context.WithTimeout(context.WithoutCancel(ctx), bundleAuditTimeout)
				auditErr := s.store.AppendDeliveryAudit(auditCtx, audit)
				cancelAudit()
				if auditErr != nil {
					vhost.WriteJSONError(w, http.StatusInternalServerError, "internal")
					return
				}
				w.Header().Set("Content-Type", "application/gzip")
				w.Header().Set("Cache-Control", "private, immutable")
				w.Header().Set("Content-Length", strconv.Itoa(len(data)))
				w.Header().Set("ETag", `"`+etag+`"`)
				w.WriteHeader(status)
				if _, err := w.Write(data); err != nil {
					// The delivery was already audited ok. Record the subsequent
					// write failure best-effort, without masking the original delivery.
					failedAudit := audit
					failedAudit.Outcome = "write_failed"
					failedCtx, cancelFailed := context.WithTimeout(context.WithoutCancel(ctx), bundleAuditTimeout)
					_ = s.store.AppendDeliveryAudit(failedCtx, failedAudit)
					cancelFailed()
				}
				return
			}
			audit.Outcome = outcome
			// A client cancellation does not cancel the mandatory delivery audit.
			// Bound its independent lifetime so a failed audit cannot hang the answer.
			auditCtx, cancelAudit := context.WithTimeout(context.WithoutCancel(ctx), bundleAuditTimeout)
			defer cancelAudit()
			if err := s.store.AppendDeliveryAudit(auditCtx, audit); err != nil {
				status, code = http.StatusInternalServerError, "internal"
				data, retryHeader = nil, ""
			}
			if retryHeader != "" {
				w.Header().Set("Retry-After", retryHeader)
			}
			vhost.WriteJSONError(w, status, code)
		}(request.Context())

		if s.limiter == nil {
			return
		}
		allowed, retryAfter := s.limiter.Allow(ratelimit.ScopeFetch, ratelimit.Key{
			App: host.App.Name, Deployment: claims.Issuer, Tenant: claims.Tenant,
			Thread: claims.Thread, MJTI: claims.MJTI,
		})
		if !allowed {
			status, code, outcome = http.StatusTooManyRequests, "rate_limited", "rate_limited"
			retryHeader = retryAfterSeconds(retryAfter)
			return
		}

		name, hash, ok := ParseBundlePath(request.URL.EscapedPath())
		if !ok {
			status, code, outcome = http.StatusBadRequest, "invalid_argument", "invalid_argument"
			return
		}
		caller, err := verifiedCaller(claims)
		if err != nil {
			return
		}
		// Visibility is decided from the parsed name and verified claims only.
		// An invisible name creates no registry or blob lookup.
		if !domain.Visible(name, caller) {
			status, code, outcome = http.StatusNotFound, "not_found", "not_found"
			return
		}
		issuer, err = domain.ParseIssuer(host.App.Issuer)
		if err != nil {
			return
		}
		tenant := caller.Tenant
		if level, _ := name.Level(); level == domain.NamePlatform {
			tenant = ""
		}
		version, err := s.store.GetVersion(request.Context(), issuer, tenant, name, hash)
		if errors.Is(err, store.ErrNotFound) {
			status, code, outcome = http.StatusNotFound, "not_found", "not_found"
			return
		}
		if err != nil {
			return
		}
		// Approval deliberately precedes the stop lookup: a stopped pending,
		// rejected or retired version has the same uniform 404 as an absent one.
		if version.State != domain.VersionApproved {
			status, code, outcome = http.StatusNotFound, "not_found", "not_found"
			return
		}
		stops, err := s.store.StopsFor(request.Context(), issuer, version.Tenant, version.Name)
		if err != nil {
			return
		}
		for _, stop := range stops {
			if stop.InEffect(s.now()) && stop.Covers(version.Name, version.Hash, caller.Space) {
				status, code, outcome = http.StatusForbidden, "skill_stopped", "skill_stopped"
				return
			}
		}

		select {
		case semaphore <- struct{}{}:
			slotHeld = true
		case <-request.Context().Done():
			return
		}
		data, err = blob.VerifiedGet(request.Context(), blobs, issuer, version.Hash)
		if err != nil {
			if errors.Is(err, blob.ErrIntegrity) || errors.Is(err, blob.ErrNotFound) {
				s.logger.Error("bundle delivery", "app", host.App.Name, "outcome", "integrity")
			}
			return
		}
		status, code, outcome = http.StatusOK, "", "ok"
		etag = string(version.Hash)
	})
}
