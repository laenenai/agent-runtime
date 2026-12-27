package admin_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/laenenai/agent-runtime/apphost/admin"
	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/domain"
)

func locatorFor(_ *publishFixture, name domain.QualifiedName, hash domain.SkillHash) testLocator {
	return testLocator{App: "hdm", Tenant: string(tenantA), Name: string(name), Hash: string(hash)}
}

func TestApproverOfAppACannotApproveOrStopAppB(t *testing.T) {
	f := newPublishFixture(t)
	locator := locatorFor(f, orgName, minimalHash)
	locator.App = "other"
	approved := postJSON(t, f.handler(t), f.certificate, approveEndpoint, testApproveRequest{testLocator: locator, Policy: publicPolicy()})
	assertResponse(t, approved, http.StatusForbidden, `{"code":"permission_denied"}`)
	stopped := postJSON(t, f.handler(t), f.certificate, stopEndpoint, map[string]any{
		"app": "other", "tenant": string(tenantA), "name": string(orgName), "reason": "cross issuer", "duration_seconds": 0,
	})
	assertResponse(t, stopped, http.StatusForbidden, `{"code":"permission_denied"}`)
}

func TestStopperCannotApprove(t *testing.T) {
	f := newPublishFixture(t)
	f.cfg.Admins[0].Grants = map[string][]config.Role{"hdm": {config.RoleStop}}
	response := postJSON(t, f.handler(t), f.certificate, approveEndpoint, testApproveRequest{testLocator: locatorFor(f, orgName, minimalHash), Policy: publicPolicy()})
	assertResponse(t, response, http.StatusForbidden, `{"code":"permission_denied"}`)
}

func TestPublisherCannotApprove(t *testing.T) {
	f := newPublishFixture(t)
	f.cfg.Admins[0].Grants = map[string][]config.Role{"hdm": {config.RolePublish}}
	response := postJSON(t, f.handler(t), f.certificate, approveEndpoint, testApproveRequest{testLocator: locatorFor(f, orgName, minimalHash), Policy: publicPolicy()})
	assertResponse(t, response, http.StatusForbidden, `{"code":"permission_denied"}`)
}

func TestApproveValidatesPolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*testPolicy)
	}{
		{name: "level secret", mutate: func(policy *testPolicy) { policy.MaxClassification.Level = "secret" }},
		{name: "33 tools", mutate: func(policy *testPolicy) {
			policy.Tools = make([]string, 33)
			for i := range policy.Tools {
				policy.Tools[i] = fmt.Sprintf("builtin/tool-%02d", i)
			}
		}},
		{name: "duplicate tools", mutate: func(policy *testPolicy) { policy.Tools = []string{"builtin/shell", "builtin/shell"} }},
		{name: "TG-3 provider", mutate: func(policy *testPolicy) { policy.Tools = []string{"weather/forecast"} }},
		{name: "bad compartment", mutate: func(policy *testPolicy) { policy.MaxClassification.Compartments = []string{"Bad"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPublishFixture(t)
			policy := publicPolicy()
			tc.mutate(&policy)
			response := postJSON(t, f.handler(t), f.certificate, approveEndpoint, testApproveRequest{testLocator: locatorFor(f, orgName, minimalHash), Policy: policy})
			if response.status != http.StatusBadRequest {
				t.Fatalf("status = %d %q, want 400", response.status, response.body)
			}
			var body admin.ErrorBody
			if err := json.Unmarshal([]byte(response.body), &body); err != nil {
				t.Fatal(err)
			}
			if body.Code != "invalid_argument" || body.Field == "" {
				t.Errorf("error = %+v, want invalid_argument with a field", body)
			}
			assertResponseHeaders(t, response)
		})
	}
}

func TestTransitionsOverHTTP(t *testing.T) {
	f := newPublishFixture(t)
	seedPendingVersion(t, f, orgName, minimalHash)
	first := approveVersion(t, f, minimalHash, publicPolicy())
	if first.status != http.StatusOK {
		t.Fatalf("first approve = %d %q", first.status, first.body)
	}
	second := approveVersion(t, f, minimalHash, publicPolicy())
	assertResponse(t, second, http.StatusConflict, `{"code":"failed_precondition"}`)

	pendingName := domain.QualifiedName("org/pending-retire")
	seedPendingVersion(t, f, pendingName, "sha256:1111111111111111111111111111111111111111111111111111111111111111")
	retired := postJSON(t, f.handler(t), f.certificate, retireEndpoint, locatorFor(f, pendingName, "sha256:1111111111111111111111111111111111111111111111111111111111111111"))
	assertResponse(t, retired, http.StatusConflict, `{"code":"failed_precondition"}`)
}

func TestRejectOverHTTP(t *testing.T) {
	f := newPublishFixture(t)
	seedPendingVersion(t, f, orgName, minimalHash)
	response := postJSON(t, f.handler(t), f.certificate, rejectEndpoint, locatorFor(f, orgName, minimalHash))
	if response.status != http.StatusOK {
		t.Fatalf("reject = %d %q", response.status, response.body)
	}
	version, err := f.store.GetVersion(context.Background(), f.issuer(), tenantA, orgName, minimalHash)
	if err != nil {
		t.Fatal(err)
	}
	if version.State != domain.VersionRejected {
		t.Errorf("state = %q, want rejected", version.State)
	}
}
