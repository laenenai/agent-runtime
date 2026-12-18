package appauth_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/appauth"
)

var allCapabilities = []appauth.Capability{
	appauth.CapContext,
	appauth.CapSkills,
	appauth.CapMemory,
	appauth.CapLanding,
	appauth.CapSignals,
	appauth.CapConnections,
	appauth.CapJobs,
	appauth.CapFiles,
	appauth.CapRestore,
}

func writeRawRegistryFile(t *testing.T, doc string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write registry: %v", err)
	}
	return path
}

func TestCapabilitiesDefaultOff(t *testing.T) {
	t.Parallel()
	path := writeRegistryFile(t, registryConfig{
		DeploymentID: deploymentID,
		Issuers:      []issuerConfig{{Iss: issuerID, JWKSURL: "https://app.example/jwks.json"}},
	})
	r, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("LoadIssuers: %v", err)
	}
	iss, ok := r.Lookup(issuerID)
	if !ok {
		t.Fatalf("Lookup(%q) = false", issuerID)
	}
	for _, c := range allCapabilities {
		if iss.Has(c) {
			t.Errorf("Has(%q) = true, want false by default", c)
		}
		if ep, ok := iss.Endpoint(c); ok || ep != (appauth.Endpoint{}) {
			t.Errorf("Endpoint(%q) = (%+v, %v), want zero and false", c, ep, ok)
		}
	}
	if len(iss.Capabilities) != 0 {
		t.Errorf("Capabilities = %v, want empty", iss.Capabilities)
	}
	if len(iss.DefaultTools) != 0 {
		t.Errorf("DefaultTools = %v, want empty", iss.DefaultTools)
	}
	if iss.SkillsDir != "" {
		t.Errorf("SkillsDir = %q, want empty", iss.SkillsDir)
	}
	if iss.Quotas != (appauth.Quotas{}) {
		t.Errorf("Quotas = %+v, want zero", iss.Quotas)
	}
}

func TestCapabilityNeedsEndpointAndAudience(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		doc  string
	}{
		{
			name: "missing endpoint",
			doc: `deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    name: app-example
    jwks_url: https://app.example/jwks.json
    capabilities:
      context:
        audience: app-context
`,
		},
		{
			name: "missing audience",
			doc: `deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    name: app-example
    jwks_url: https://app.example/jwks.json
    capabilities:
      context:
        endpoint: https://app.example/svc
`,
		},
		{
			name: "empty endpoint",
			doc: `deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    name: app-example
    jwks_url: https://app.example/jwks.json
    capabilities:
      context:
        endpoint: ""
        audience: app-context
`,
		},
		{
			name: "empty audience",
			doc: `deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    name: app-example
    jwks_url: https://app.example/jwks.json
    capabilities:
      context:
        endpoint: https://app.example/svc
        audience: ""
`,
		},
		{
			name: "unknown capability",
			doc: `deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    name: app-example
    jwks_url: https://app.example/jwks.json
    capabilities:
      telemetry:
        endpoint: https://app.example/svc
        audience: app-telemetry
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := writeRawRegistryFile(t, tc.doc)
			_, err := appauth.LoadIssuers(path, false)
			requireRefused(t, err)
		})
	}
}

func TestEndpointOriginMustMatchIss(t *testing.T) {
	t.Parallel()
	t.Run("different origin refused", func(t *testing.T) {
		t.Parallel()
		path := writeRawRegistryFile(t, `deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    name: app-example
    jwks_url: https://app.example/jwks.json
    capabilities:
      context:
        endpoint: https://other.example/svc
        audience: app-context
`)
		_, err := appauth.LoadIssuers(path, false)
		requireRefused(t, err)
	})

	t.Run("same origin accepted", func(t *testing.T) {
		t.Parallel()
		path := writeRawRegistryFile(t, `deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    name: app-example
    jwks_url: https://app.example/jwks.json
    capabilities:
      context:
        endpoint: https://app.example/svc
        audience: app-context
`)
		if _, err := appauth.LoadIssuers(path, false); err != nil {
			t.Fatalf("LoadIssuers with matching origin: %v", err)
		}
	})

	t.Run("dev override refused in production", func(t *testing.T) {
		t.Parallel()
		path := writeRawRegistryFile(t, `deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    name: app-example
    jwks_url: https://app.example/jwks.json
    dev: true
    capabilities:
      context:
        endpoint: http://127.0.0.1:18096/svc
        audience: app-context
`)
		if _, err := appauth.LoadIssuers(path, true); !errors.Is(err, appauth.ErrRefused) {
			t.Fatalf("LoadIssuers(production) with dev override = %v, want ErrRefused", err)
		}
		if _, err := appauth.LoadIssuers(path, false); err != nil {
			t.Fatalf("LoadIssuers(development) with dev override: %v", err)
		}
	})
}

func TestDuplicateAcrossEntriesRefused(t *testing.T) {
	t.Parallel()
	table := []struct {
		name string
		doc  string
	}{
		{
			name: "audience",
			doc: `deployment_id: agent-runtime:test
issuers:
  - iss: https://a.example
    name: a-example
    jwks_url: https://a.example/jwks.json
    capabilities:
      context:
        endpoint: https://a.example/svc
        audience: shared-aud
  - iss: https://b.example
    name: b-example
    jwks_url: https://b.example/jwks.json
    capabilities:
      context:
        endpoint: https://b.example/svc
        audience: shared-aud
`,
		},
		{
			name: "jwks_url",
			doc: `deployment_id: agent-runtime:test
issuers:
  - iss: https://a.example
    name: a-example
    jwks_url: https://jwks.example/jwks.json
    capabilities:
      context:
        endpoint: https://a.example/svc
        audience: a-aud
  - iss: https://b.example
    name: b-example
    jwks_url: https://jwks.example/jwks.json
    capabilities:
      context:
        endpoint: https://b.example/svc
        audience: b-aud
`,
		},
		{
			name: "client_cert_sha256",
			doc: `deployment_id: agent-runtime:test
issuers:
  - iss: https://a.example
    name: a-example
    jwks_url: https://a.example/jwks.json
    client_cert_sha256: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
    capabilities:
      context:
        endpoint: https://a.example/svc
        audience: a-aud
  - iss: https://b.example
    name: b-example
    jwks_url: https://b.example/jwks.json
    client_cert_sha256: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
    capabilities:
      context:
        endpoint: https://b.example/svc
        audience: b-aud
`,
		},
		{
			name: "endpoint_origin",
			doc: `deployment_id: agent-runtime:test
issuers:
  - iss: https://a.example/one
    name: a-example
    jwks_url: https://a.example/jwks-1.json
    capabilities:
      context:
        endpoint: https://a.example/svc
        audience: a-aud
  - iss: https://a.example/two
    name: a-example
    jwks_url: https://a.example/jwks-2.json
    capabilities:
      context:
        endpoint: https://a.example/svc
        audience: b-aud
`,
		},
	}
	for _, tc := range table {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := writeRawRegistryFile(t, tc.doc)
			_, err := appauth.LoadIssuers(path, false)
			requireRefused(t, err)
		})
	}
}

func TestDuplicateKeyThumbprintRefused(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srvA := newJWKS(t, iss.jwks(t))
	srvB := newJWKS(t, iss.jwks(t))
	path := writeRegistryFile(t, registryConfig{
		DeploymentID: deploymentID,
		Issuers: []issuerConfig{
			{Iss: "https://a.example", JWKSURL: srvA.URL()},
			{Iss: "https://b.example", JWKSURL: srvB.URL()},
		},
	})
	r, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("LoadIssuers: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	verify := func(issuerID string) error {
		t.Helper()
		raw := iss.mint(t, typMessage, iss.kid, claimsFor(issuerID, deploymentID, now, 900*time.Second))
		_, _, err := r.Verify(context.Background(), raw, typMessage, 900*time.Second, now)
		return err
	}
	if err := verify("https://a.example"); err != nil {
		t.Fatalf("first issuer with the shared key: %v", err)
	}
	requireRefused(t, verify("https://b.example"))
}

func TestSharedAudienceAcrossActClassesRefused(t *testing.T) {
	t.Parallel()
	path := writeRawRegistryFile(t, `deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    name: app-example
    jwks_url: https://app.example/jwks.json
    capabilities:
      context:
        endpoint: https://app.example/svc
        audience: shared-aud
      memory:
        endpoint: https://app.example/svc
        audience: shared-aud
`)
	_, err := appauth.LoadIssuers(path, false)
	requireRefused(t, err)
}

func TestDefaultToolsEmptyByDefault(t *testing.T) {
	t.Parallel()
	t.Run("empty when omitted", func(t *testing.T) {
		t.Parallel()
		path := writeRegistryFile(t, registryConfig{
			DeploymentID: deploymentID,
			Issuers:      []issuerConfig{{Iss: issuerID, JWKSURL: "https://app.example/jwks.json"}},
		})
		r, err := appauth.LoadIssuers(path, false)
		if err != nil {
			t.Fatalf("LoadIssuers: %v", err)
		}
		iss, _ := r.Lookup(issuerID)
		if len(iss.DefaultTools) != 0 {
			t.Fatalf("DefaultTools = %v, want empty", iss.DefaultTools)
		}
	})

	t.Run("configured list preserved", func(t *testing.T) {
		t.Parallel()
		path := writeRegistryFile(t, registryConfig{
			DeploymentID: deploymentID,
			Issuers: []issuerConfig{{
				Iss:          issuerID,
				JWKSURL:      "https://app.example/jwks.json",
				DefaultTools: []string{"mcp/search", "files_read"},
				SkillsDir:    "/srv/skills/app",
				Quotas:       &appauth.Quotas{RunsPerMinute: 120, ConcurrentRuns: 50},
			}},
		})
		r, err := appauth.LoadIssuers(path, false)
		if err != nil {
			t.Fatalf("LoadIssuers: %v", err)
		}
		iss, _ := r.Lookup(issuerID)
		wantTools := []string{"mcp/search", "files_read"}
		if !reflect.DeepEqual(iss.DefaultTools, wantTools) {
			t.Fatalf("DefaultTools = %v, want %v", iss.DefaultTools, wantTools)
		}
		if iss.SkillsDir != "/srv/skills/app" {
			t.Errorf("SkillsDir = %q, want /srv/skills/app", iss.SkillsDir)
		}
		if iss.Quotas != (appauth.Quotas{RunsPerMinute: 120, ConcurrentRuns: 50}) {
			t.Errorf("Quotas = %+v, want 120/50", iss.Quotas)
		}
	})
}

// TestCapabilityGatesObjectTyps covers CAP-3: a capability-owned object type is
// refused without its capability, and accepted with it.
func TestCapabilityGatesObjectTyps(t *testing.T) {
	t.Parallel()
	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	now := time.Now().UTC().Truncate(time.Second)
	claims := claimsFor(issuerID, deploymentID, now, 300*time.Second)
	raw := iss.mint(t, "app-job+jwt", iss.kid, claims)

	offPath := writeRegistryFile(t, registryConfig{
		DeploymentID: deploymentID,
		Issuers:      []issuerConfig{{Iss: issuerID, JWKSURL: srv.URL(), Dev: true}},
	})
	off, err := appauth.LoadIssuers(offPath, false)
	if err != nil {
		t.Fatalf("LoadIssuers without jobs: %v", err)
	}
	_, _, err = off.Verify(context.Background(), raw, "app-job+jwt", 300*time.Second, now)
	requireRefused(t, err)
	_, _, unknownErr := off.Verify(context.Background(), raw, "app-unknown+jwt", 300*time.Second, now)
	requireRefused(t, unknownErr)
	if err.Error() != unknownErr.Error() {
		t.Fatalf("capability refusal %q differs from unknown typ refusal %q", err, unknownErr)
	}

	onPath := writeRegistryFile(t, registryConfig{
		DeploymentID: deploymentID,
		Issuers: []issuerConfig{{
			Iss:     issuerID,
			JWKSURL: srv.URL(),
			Dev:     true,
			Capabilities: map[appauth.Capability]appauth.Endpoint{
				appauth.CapJobs: {URL: srv.URL(), Audience: "jobs-aud"},
			},
		}},
	})
	on, err := appauth.LoadIssuers(onPath, false)
	if err != nil {
		t.Fatalf("LoadIssuers with jobs: %v", err)
	}
	if _, _, err := on.Verify(context.Background(), raw, "app-job+jwt", 300*time.Second, now); err != nil {
		t.Fatalf("Verify with jobs enabled: %v", err)
	}
}

func TestProductionIssuerRules(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		doc  string
	}{
		{
			name: "dev entry",
			doc: `deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    name: app-example
    jwks_url: https://app.example/jwks.json
    client_cert_sha256: ` + strings.Repeat("a", 64) + `
    dev: true
`,
		},
		{
			name: "missing client cert",
			doc: `deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    name: app-example
    jwks_url: https://app.example/jwks.json
    capabilities:
      context:
        endpoint: https://app.example/svc
        audience: app-context
`,
		},
		{
			name: "plain http public endpoint",
			doc: `deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    name: app-example
    jwks_url: https://app.example/jwks.json
    client_cert_sha256: ` + strings.Repeat("a", 64) + `
    capabilities:
      context:
        endpoint: http://app.example/svc
        audience: app-context
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := writeRawRegistryFile(t, tc.doc)
			_, err := appauth.LoadIssuers(path, true)
			requireRefused(t, err)
		})
	}

	t.Run("production accepts pinned https", func(t *testing.T) {
		t.Parallel()
		path := writeRawRegistryFile(t, `deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    name: app-example
    jwks_url: https://app.example/jwks.json
    client_cert_sha256: `+strings.Repeat("a", 64)+`
    capabilities:
      context:
        endpoint: https://app.example/svc
        audience: app-context
`)
		if _, err := appauth.LoadIssuers(path, true); err != nil {
			t.Fatalf("LoadIssuers(production) with a complete entry: %v", err)
		}
	})
}
