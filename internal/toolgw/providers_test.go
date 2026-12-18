package toolgw_test

import (
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/toolgw"
)

const okProviderAuth = `    auth:
      mode: oauth_client_credentials
      token_url: https://github.example/login/oauth/access_token
      client_id: Iv1.0123456789abcdef
      client_secret_ref: toolgw/providers/github#client_secret
      scopes: [repo:read]
`

const okProvider = `version: 1
providers:
  - name: github
    endpoint: https://api.github.example/mcp
` + okProviderAuth + `    allow: [search_issues]
    tools:
      search_issues: {risk: read, approval: none}
    timeout: 10s
    max_response_bytes: 65536
    rate_limit: {per_second: 5, burst: 10}
    grants: [{app: kin, tenants: ["*"]}]
`

func TestProvidersFileIsStrict(t *testing.T) {
	t.Parallel()

	if _, err := toolgw.ParseProviders([]byte(okProvider), false); err != nil {
		t.Fatalf("valid file refused: %v", err)
	}

	bad := map[string]string{
		"unknown key":          strings.Replace(okProvider, "    timeout: 10s", "    timeout: 10s\n    retries: 3", 1),
		"duplicate":            okProvider + "  - name: github\n    endpoint: https://api.github.example/mcp2\n    auth: {mode: none}\n    grants: [{app: local, tenants: [\"*\"]}]\n",
		"reserved app":         strings.Replace(okProvider, "name: github", "name: app", 1),
		"reserved builtin":     strings.Replace(okProvider, "name: github", "name: builtin", 1),
		"reserved mcp":         strings.Replace(okProvider, "name: github", "name: mcp", 1),
		"reserved local":       strings.Replace(okProvider, "name: github", "name: local", 1),
		"bad name":             strings.Replace(okProvider, "name: github", "name: Git_Hub", 1),
		"plain http":           strings.Replace(okProvider, "https://api", "http://api", 1),
		"userinfo":             strings.Replace(okProvider, "https://api", "https://u:p@api", 1),
		"fragment":             strings.Replace(okProvider, "/mcp", "/mcp#frag", 1),
		"inline token":         strings.Replace(okProvider, "#client_secret", "#client_secret\n      token: ghp_inline", 1),
		"inline secret":        strings.Replace(okProvider, "#client_secret", "#client_secret\n      client_secret: ghp_inline", 1),
		"malformed ref":        strings.Replace(okProvider, "toolgw/providers/github#client_secret", "toolgw/providers/github", 1),
		"ref outside prefix":   strings.Replace(okProvider, "toolgw/providers/github#client_secret", "secret/providers/github#client_secret", 1),
		"bearer no ref":        strings.Replace(okProvider, okProviderAuth, "    auth: {mode: bearer}\n", 1),
		"service no path":      strings.Replace(okProvider, okProviderAuth, "    auth: {mode: service, openbao_path: toolgw/github}\n", 1),
		"unknown auth mode":    strings.Replace(okProvider, "mode: oauth_client_credentials", "mode: mystery", 1),
		"write no approval":    strings.Replace(okProvider, "{risk: read, approval: none}", "{risk: write, approval: none}", 1),
		"destructive single":   strings.Replace(okProvider, "{risk: read, approval: none}", "{risk: destructive, approval: single}", 1),
		"timeout too long":     strings.Replace(okProvider, "timeout: 10s", "timeout: 10m", 1),
		"response cap too big": strings.Replace(okProvider, "max_response_bytes: 65536", "max_response_bytes: 9000000", 1),
		"empty grant":          strings.Replace(okProvider, `tenants: ["*"]`, "tenants: []", 1),
		"missing version":      strings.Replace(okProvider, "version: 1\n", "", 1),
		"unknown version":      strings.Replace(okProvider, "version: 1", "version: 2", 1),
	}
	for name, doc := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := toolgw.ParseProviders([]byte(doc), false); err == nil {
				t.Error("accepted")
			}
		})
	}

	// Production refuses dev: true, while development accepts the same file.
	devDoc := strings.Replace(okProvider,
		"    endpoint: https://api.github.example/mcp\n",
		"    endpoint: http://api.github.example/mcp\n    dev: true\n", 1)
	if _, err := toolgw.ParseProviders([]byte(devDoc), false); err != nil {
		t.Fatalf("dev file refused in development: %v", err)
	}
	if _, err := toolgw.ParseProviders([]byte(devDoc), true); err == nil {
		t.Fatal("dev: true accepted in production")
	}

	// Grants must name local or an existing registry name, checked at apply.
	providers, err := toolgw.ParseProviders([]byte(okProvider), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := toolgw.ValidateGrants(providers, map[string]bool{"kin": true}); err != nil {
		t.Fatalf("grant naming a registry entry refused: %v", err)
	}
	if err := toolgw.ValidateGrants(providers, map[string]bool{"other": true}); err == nil {
		t.Fatal("grant naming an unknown registry entry accepted")
	}
	localDoc := strings.Replace(okProvider, "app: kin", "app: local", 1)
	localProviders, err := toolgw.ParseProviders([]byte(localDoc), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := toolgw.ValidateGrants(localProviders, nil); err != nil {
		t.Fatalf("local grant refused: %v", err)
	}
}

func TestDevProvidersFileLoads(t *testing.T) {
	t.Parallel()
	if _, err := toolgw.LoadProvidersFile("../../deploy/dev/tool-providers.yaml", false); err != nil {
		t.Fatal(err)
	}
}
