package admin_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/store"
)

func TestVersionsHideSignatureAndSkillMDAndIncludePolicy(t *testing.T) {
	f := newPublishFixture(t)
	approver := addSecondApprover(t, f)
	meta := f.validMeta()
	published := postPublish(t, f.handler(t), f.certificate, meta, minimalBundle(t))
	if published.status != http.StatusOK {
		t.Fatalf("publish = %d %q", published.status, published.body)
	}
	if response := approveVersionAs(t, f, approver, minimalHash); response.status != http.StatusOK {
		t.Fatalf("approve = %d %q", response.status, response.body)
	}
	response := postJSON(t, f.handler(t), f.certificate, versionsEndpoint, map[string]string{
		"app": "hdm", "tenant": string(tenantA), "name": string(orgName),
	})
	if response.status != http.StatusOK {
		t.Fatalf("versions = %d %q", response.status, response.body)
	}
	var document struct {
		Versions []map[string]any `json:"versions"`
	}
	if err := json.Unmarshal([]byte(response.body), &document); err != nil {
		t.Fatal(err)
	}
	if len(document.Versions) != 1 {
		t.Fatalf("versions count = %d, want 1", len(document.Versions))
	}
	version := document.Versions[0]
	if _, present := version["signature"]; present {
		t.Error("versions response contains signature")
	}
	if _, present := version["skill_md"]; present {
		t.Error("versions response contains SKILL.md")
	}
	policy, ok := version["policy"].(map[string]any)
	if !ok {
		t.Fatalf("policy = %#v, want an object", version["policy"])
	}
	classification, ok := policy["max_classification"].(map[string]any)
	if !ok || classification["level"] != "public" {
		t.Errorf("policy classification = %#v, want public", policy["max_classification"])
	}
}

func TestVersionsAcceptsAnyRoleOnTheApp(t *testing.T) {
	f := newPublishFixture(t)
	f.cfg.Admins[0].Grants = map[string][]config.Role{"hdm": {config.RolePublish}}
	response := postJSON(t, f.handler(t), f.certificate, versionsEndpoint, map[string]string{"app": "hdm", "tenant": string(tenantA)})
	assertResponse(t, response, http.StatusOK, `{"versions":[]}`)
}

func TestVersionsRefusesAppWithoutRole(t *testing.T) {
	f := newPublishFixture(t)
	response := postJSON(t, f.handler(t), f.certificate, versionsEndpoint, map[string]string{"app": "other", "tenant": string(tenantA)})
	assertResponse(t, response, http.StatusForbidden, `{"code":"permission_denied"}`)
}

func TestVersionsFiltersByTenant(t *testing.T) {
	f := newPublishFixture(t)
	for _, scope := range []struct {
		tenant domain.Tenant
		name   domain.QualifiedName
	}{
		{tenant: tenantA, name: "org/tenant-a"},
		{tenant: "tenant-b", name: "org/tenant-b"},
		{tenant: "", name: "platform/root"},
	} {
		_, created, err := f.store.CreateVersion(context.Background(), store.NewVersion{
			Issuer: f.issuer(), Tenant: scope.tenant, Name: scope.name, Hash: minimalHash,
			BlobKey: "bundles/v1/seed", SizeBytes: 1, Signature: make([]byte, ed25519.SignatureSize),
			PublishedBy: "seed", PublishedAt: time.Now(),
		})
		if err != nil || !created {
			t.Fatalf("seed version for tenant %q: created %v, %v", scope.tenant, created, err)
		}
	}
	for _, tc := range []struct {
		name     string
		tenant   domain.Tenant
		wantName domain.QualifiedName
	}{
		{name: "tenant A only", tenant: tenantA, wantName: "org/tenant-a"},
		{name: "tenant B only", tenant: "tenant-b", wantName: "org/tenant-b"},
		{name: "platform only", tenant: "", wantName: "platform/root"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := postJSON(t, f.handler(t), f.certificate, versionsEndpoint, map[string]string{"app": "hdm", "tenant": string(tc.tenant)})
			if response.status != http.StatusOK {
				t.Fatalf("versions = %d %q", response.status, response.body)
			}
			var document struct {
				Versions []struct {
					Name domain.QualifiedName `json:"name"`
				} `json:"versions"`
			}
			if err := json.Unmarshal([]byte(response.body), &document); err != nil {
				t.Fatal(err)
			}
			if len(document.Versions) != 1 || document.Versions[0].Name != tc.wantName {
				t.Errorf("versions for tenant %q = %+v, want only %q", tc.tenant, document.Versions, tc.wantName)
			}
		})
	}
}
