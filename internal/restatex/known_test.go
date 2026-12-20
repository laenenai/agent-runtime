package restatex_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/restatex"
)

// TestKnownHandler: the registered handler set answers for a registered
// handler and refuses anything else, so an exporter label can be bounded by it.
func TestKnownHandler(t *testing.T) {
	t.Parallel()
	known := restatex.RegisteredHandlers()
	cases := []struct {
		service, handler string
		svcOK, handlerOK bool
	}{
		{"Run", "Run", true, true},
		{"RunSignals", "Ack", true, true},
		{"SandboxSession", "Destroy", true, true},
		{"Run", "NoSuchHandler", true, false},
		{"NoSuchService", "Run", false, false},
		{"", "", false, false},
	}
	for _, c := range cases {
		if got := known.Service(c.service); got != c.svcOK {
			t.Errorf("Service(%q) = %v, want %v", c.service, got, c.svcOK)
		}
		if got := known.Handler(c.service, c.handler); got != c.handlerOK {
			t.Errorf("Handler(%q, %q) = %v, want %v", c.service, c.handler, got, c.handlerOK)
		}
	}
	// cmd/runtime TestRegisteredHandlersMatchDefinitions pins the exact set.
	if n := len(known.Pairs()); n < 30 {
		t.Errorf("only %d registered handlers", n)
	}
	labels := []struct{ svc, h, wantSvc, wantH string }{
		{"Run", "Run", "Run", "Run"},
		{"Run", "Bogus", "Run", "other"},
		{"Bogus", "Run", "other", "other"},
		{"other", "other", "other", "other"},
	}
	for _, l := range labels {
		if s, h := known.Labels(l.svc, l.h); s != l.wantSvc || h != l.wantH {
			t.Errorf("Labels(%q, %q) = %q, %q; want %q, %q", l.svc, l.h, s, h, l.wantSvc, l.wantH)
		}
	}
	for _, bad := range []string{"Run", "/Run", "Run/", "a/b/c", "other/x"} {
		if _, err := restatex.NewHandlerSet(bad); err == nil {
			t.Errorf("NewHandlerSet(%q) accepted a malformed pair", bad)
		}
	}
}

// TestRefuseAdminSettings: any Restate admin setting (the admin URL, its
// credentials) in an environment is refused, naming the variable but never
// its value; anything else passes.
func TestRefuseAdminSettings(t *testing.T) {
	t.Parallel()
	// The restate CLI's own admin address and credential variables (v1.8.1
	// cli/src/cli_env.rs) are refused too.
	for _, name := range []string{
		"RESTATE_ADMIN_URL", "RESTATE_ADMIN_TOKEN_FILE", "RESTATE_ADMIN_TOKEN", "RESTATE_ADMIN_ANYTHING",
		"RESTATE_AUTH_TOKEN", "RESTATE_HOST", "RESTATE_HOST_SCHEME", "RESTATE_ENVIRONMENT",
		"RESTATE_CLI_CONFIG", "RESTATE_CLI_CONFIG_HOME",
	} {
		err := restatex.RefuseAdminSettings([]string{"PATH=/bin", name + "=secret-value-123"})
		if !errors.Is(err, restatex.ErrAdminSettingPresent) {
			t.Errorf("%s: err = %v, want ErrAdminSettingPresent", name, err)
			continue
		}
		if !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "secret-value-123") {
			t.Errorf("%s: error %q must name the variable and not its value", name, err)
		}
	}
	// An empty value is still a setting someone put there.
	if err := restatex.RefuseAdminSettings([]string{"RESTATE_ADMIN_URL="}); !errors.Is(err, restatex.ErrAdminSettingPresent) {
		t.Errorf("empty RESTATE_ADMIN_URL: err = %v, want refusal", err)
	}
	ok := []string{"PATH=/bin", "RESTATE_INGRESS=http://x", "AR_RESTATE_ADMIN_PORT=19070", "RESTATE_IDENTITY_PUBLIC_KEY=k", "RESTATE_QUERY_PROXY_URL=http://127.0.0.1:19071", "RESTATE_INGRESS_URL=http://x", "RESTATE_HOSTNAME=x", "RESTATE_QUERY_PROXY_TOKEN_FILE=/x"}
	if err := restatex.RefuseAdminSettings(ok); err != nil {
		t.Errorf("RefuseAdminSettings(%v) = %v, want nil", ok, err)
	}
}
