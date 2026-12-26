package config_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/apphost/config"
)

const (
	validCert = "testdata/valid.crt"
	validKey  = "testdata/valid.key"
	otherCert = "testdata/other.crt"
	otherKey  = "testdata/other.key"
)

func appBlock(name, issuer, audience string) string {
	certFile, keyFile := otherCert, otherKey
	if name == "hdm" {
		certFile, keyFile = validCert, validKey
	}
	return appBlockCertificate(name, issuer, audience, certFile, keyFile)
}

func appBlockCertificate(name, issuer, audience, certFile, keyFile string) string {
	return fmt.Sprintf(`  - name: %s
    issuer: %s
    tls_cert_file: %s
    tls_key_file: %s
    skills_audience: %s
    runtimes:
      - deployment_id: agent-runtime:prod-eu-1
        jwks_url: https://runtime.example.eu/.well-known/jwks.json
`, name, issuer, certFile, keyFile, strings.TrimSpace(audience))
}

func oneAppYAML() []byte {
	return []byte("apps:\n" + appBlock("hdm", "https://hdm.apphost.example.eu", "hdm-skills"))
}

func twoAppsYAML(first, second string) []byte {
	return []byte("apps:\n" + first + second)
}

func TestLoadApps(t *testing.T) {
	apps, err := config.LoadApps(oneAppYAML(), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 1 {
		t.Fatalf("len(apps) = %d, want 1", len(apps))
	}
	app := apps[0]
	if app.Name != "hdm" || app.Host != "hdm.apphost.example.eu" || app.SkillsAudience != "hdm-skills" {
		t.Errorf("unexpected loaded app identity fields")
	}
	if len(app.Runtimes) != 1 || app.Runtimes[0].DeploymentID != "agent-runtime:prod-eu-1" {
		t.Errorf("runtimes = %#v", app.Runtimes)
	}
}

func TestLoadAppsRefuses(t *testing.T) {
	hdm := appBlock("hdm", "https://hdm.apphost.example.eu", "hdm-skills")
	emptyRuntimes := strings.Replace(hdm, `    runtimes:
      - deployment_id: agent-runtime:prod-eu-1
        jwks_url: https://runtime.example.eu/.well-known/jwks.json
`, "    runtimes: []\n", 1)
	duplicateDeployment := strings.Replace(hdm, `      - deployment_id: agent-runtime:prod-eu-1
        jwks_url: https://runtime.example.eu/.well-known/jwks.json
`, `      - deployment_id: agent-runtime:prod-eu-1
        jwks_url: https://runtime.example.eu/.well-known/jwks.json
      - deployment_id: agent-runtime:prod-eu-1
        jwks_url: https://other-runtime.example.eu/jwks.json
`, 1)
	badDeployment := strings.Replace(hdm, "agent-runtime:prod-eu-1", "bad deployment", 1)
	httpJWKS := strings.Replace(hdm, "https://runtime.example.eu", "http://runtime.example.eu", 1)
	unknownField := hdm + "    unknown_field: hidden-value\n"

	for _, tc := range []struct {
		name       string
		raw        []byte
		production bool
	}{
		{name: "duplicate name", raw: twoAppsYAML(hdm, appBlock("hdm", "https://beta.apphost.example.eu", "beta-skills"))},
		{name: "duplicate issuer", raw: twoAppsYAML(hdm, appBlock("beta", "https://hdm.apphost.example.eu", "beta-skills"))},
		{name: "duplicate host", raw: twoAppsYAML(hdm, appBlock("beta", "https://hdm.apphost.example.eu:443", "beta-skills"))},
		{name: "duplicate skills_audience", raw: twoAppsYAML(hdm, appBlock("beta", "https://beta.apphost.example.eu", "hdm-skills"))},
		{name: "duplicate leaf certificate", raw: twoAppsYAML(
			appBlockCertificate("hdm", "https://hdm.apphost.example.eu", "hdm-skills", validCert, validKey),
			appBlockCertificate("beta", "https://beta.apphost.example.eu", "beta-skills", validCert, validKey),
		)},
		{name: "certificate hostname", raw: []byte("apps:\n" + appBlockCertificate("hdm", "https://hdm.apphost.example.eu", "hdm-skills", "testdata/wrong-host.crt", "testdata/wrong-host.key"))},
		{name: "issuer http", raw: []byte("apps:\n" + appBlock("hdm", "http://hdm.apphost.example.eu", "hdm-skills"))},
		{name: "issuer path", raw: []byte("apps:\n" + appBlock("hdm", "https://hdm.apphost.example.eu/x", "hdm-skills"))},
		{name: "issuer query", raw: []byte("apps:\n" + appBlock("hdm", "https://hdm.apphost.example.eu?q", "hdm-skills"))},
		{name: "issuer fragment", raw: []byte("apps:\n" + appBlock("hdm", "https://hdm.apphost.example.eu#f", "hdm-skills"))},
		{name: "issuer userinfo", raw: []byte("apps:\n" + appBlock("hdm", "https://user@hdm.apphost.example.eu", "hdm-skills"))},
		{name: "issuer uppercase host", raw: []byte("apps:\n" + appBlock("hdm", "https://HDM.apphost.example.eu", "hdm-skills"))},
		{name: "empty runtimes", raw: []byte("apps:\n" + emptyRuntimes)},
		{name: "duplicate deployment id", raw: []byte("apps:\n" + duplicateDeployment)},
		{name: "bad deployment id", raw: []byte("apps:\n" + badDeployment)},
		{name: "production non-loopback http JWKS", raw: []byte("apps:\n" + httpJWKS), production: true},
		{name: "unknown YAML field", raw: []byte("apps:\n" + unknownField)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := config.LoadApps(tc.raw, tc.production)
			if !errors.Is(err, config.ErrInvalidConfig) {
				t.Errorf("LoadApps() error = %v, want errors.Is(err, ErrInvalidConfig)", err)
			}
		})
	}

	if _, err := config.LoadApps([]byte("apps:\n"+httpJWKS), false); err != nil {
		t.Errorf("non-production HTTP JWKS must be allowed: %v", err)
	}
	loopbackJWKS := strings.Replace(hdm, "https://runtime.example.eu", "http://127.0.0.1:8080", 1)
	if _, err := config.LoadApps([]byte("apps:\n"+loopbackJWKS), true); err != nil {
		t.Errorf("production loopback HTTP JWKS must be allowed: %v", err)
	}
}

func TestConfigErrorsNeverEchoValues(t *testing.T) {
	const offending = "https://evil.example/path"
	raw := twoAppsYAML(
		appBlock("hdm", "https://hdm.apphost.example.eu", "hdm-skills"),
		appBlock("beta", offending, "beta-skills"),
	)
	_, err := config.LoadApps(raw, false)
	if !errors.Is(err, config.ErrInvalidConfig) {
		t.Fatalf("LoadApps() error = %v, want ErrInvalidConfig", err)
	}
	if !strings.Contains(err.Error(), "apps[1].issuer") {
		t.Errorf("error does not name the field path: %v", err)
	}
	if strings.Contains(err.Error(), offending) {
		t.Errorf("error echoes the offending issuer value")
	}
}
