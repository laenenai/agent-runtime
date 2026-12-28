package admin_test

import (
	"context"
	"crypto/tls"
	"net/http"
	"testing"

	"github.com/laenenai/agent-runtime/apphost/apphosttest"
	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/domain"
)

func addSecondApprover(t *testing.T, f *publishFixture) tls.Certificate {
	t.Helper()
	certificate, pin := apphosttest.NewClientCert(t)
	f.cfg.Admins = append(f.cfg.Admins, config.Admin{
		Name: "approver", ClientCertSHA256: pin,
		Grants: map[string][]config.Role{"hdm": {config.RoleApprove}},
	})
	return certificate
}

func approveVersionAs(t *testing.T, f *publishFixture, certificate tls.Certificate, hash domain.SkillHash) testResponse {
	t.Helper()
	return postJSON(t, f.handler(t), certificate, approveEndpoint, testApproveRequest{
		testLocator: locatorFor(f, orgName, hash), Policy: publicPolicy(),
	})
}

func publishApprovalCandidate(t *testing.T, f *publishFixture) domain.SkillHash {
	t.Helper()
	meta := f.validMeta()
	response := postPublish(t, f.handler(t), f.certificate, meta, minimalBundle(t))
	if response.status != http.StatusOK {
		t.Fatalf("publish = %d %q", response.status, response.body)
	}
	return minimalHash
}

func approvalAudit(t *testing.T, f *publishFixture) []bool {
	t.Helper()
	entries, err := f.store.AdminAudit(context.Background(), f.issuer())
	if err != nil {
		t.Fatal(err)
	}
	var selfApproved []bool
	for _, entry := range entries {
		if entry.Action == "approve" {
			selfApproved = append(selfApproved, entry.SelfApprove)
		}
	}
	return selfApproved
}

func TestSelfApprovalRefusedByDefault(t *testing.T) {
	f := newPublishFixture(t)
	hash := publishApprovalCandidate(t, f)
	response := approveVersionAs(t, f, f.certificate, hash)
	assertResponse(t, response, http.StatusForbidden, `{"code":"permission_denied"}`)
	version, err := f.store.GetVersion(context.Background(), f.issuer(), tenantA, orgName, hash)
	if err != nil {
		t.Fatal(err)
	}
	if version.State != domain.VersionPending || version.Policy != nil || version.ApprovedBy != "" {
		t.Errorf("refused approval changed version: state=%s policy=%v approved_by=%q", version.State, version.Policy, version.ApprovedBy)
	}
	if got := approvalAudit(t, f); len(got) != 0 {
		t.Errorf("refused approval wrote audit flags %v", got)
	}
}

func TestSelfApprovalFlagAllowedAndAudited(t *testing.T) {
	f := newPublishFixture(t)
	f.cfg.AllowSelfApprove = true
	hash := publishApprovalCandidate(t, f)
	response := approveVersionAs(t, f, f.certificate, hash)
	if response.status != http.StatusOK {
		t.Fatalf("self-approval with deployment flag = %d %q", response.status, response.body)
	}
	if got := approvalAudit(t, f); len(got) != 1 || !got[0] {
		t.Errorf("approval audit self flags = %v, want [true]", got)
	}
}

func TestSecondAdminCanApprove(t *testing.T) {
	f := newPublishFixture(t)
	approver := addSecondApprover(t, f)
	hash := publishApprovalCandidate(t, f)
	response := approveVersionAs(t, f, approver, hash)
	if response.status != http.StatusOK {
		t.Fatalf("second-admin approval = %d %q", response.status, response.body)
	}
	if got := approvalAudit(t, f); len(got) != 1 || got[0] {
		t.Errorf("second-admin audit self flags = %v, want [false]", got)
	}
}
