package admin_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/laenenai/agent-runtime/apphost/config"
)

func TestVersionsHideSignatureAndSkillMDAndIncludePolicy(t *testing.T) {
	f := newPublishFixture(t)
	meta := f.validMeta()
	published := postPublish(t, f.handler(t), f.certificate, meta, minimalBundle(t))
	if published.status != http.StatusOK {
		t.Fatalf("publish = %d %q", published.status, published.body)
	}
	if response := approveVersion(t, f, minimalHash, publicPolicy()); response.status != http.StatusOK {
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
