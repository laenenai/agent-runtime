package main

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/laenenai/agent-runtime/internal/restateadmin"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/serve"
)

func execute(t *testing.T, args ...string) error {
	t.Helper()
	root, err := newRootCmd(components())
	if err != nil {
		t.Fatalf("newRootCmd: %v", err)
	}
	root.SetArgs(args)
	root.SetOut(io.Discard)
	root.SetErr(&bytes.Buffer{})
	return root.Execute()
}

// TestServeAllExcludesRestateAdminComponents (R3 Task 16e): both restate
// components are registered, and serve all selects neither: each runs as its
// own process, started on its own.
func TestServeAllExcludesRestateAdminComponents(t *testing.T) {
	comps := components()
	registered := map[string]bool{}
	for _, c := range comps {
		registered[c.Name()] = true
	}
	for _, name := range []string{"restate-query-proxy", "restate-exporter"} {
		if !registered[name] {
			t.Errorf("%s is not registered", name)
		}
	}
	all, err := serve.Select(comps, []string{"all"})
	if err != nil {
		t.Fatalf("Select(all): %v", err)
	}
	for _, c := range all {
		if c.Name() == "restate-query-proxy" || c.Name() == "restate-exporter" {
			t.Errorf("serve all selects %s", c.Name())
		}
	}
}

// TestRestateComponentsRunAlone: the proxy and the exporter cannot share a
// process.
func TestRestateComponentsRunAlone(t *testing.T) {
	err := execute(t, "serve", "restate-query-proxy", "restate-exporter")
	if !errors.Is(err, serve.ErrInvalidSelection) {
		t.Fatalf("serve restate-query-proxy restate-exporter = %v, want ErrInvalidSelection", err)
	}
}

// TestServeProxyRefusesUnspecifiedBind: serve restate-query-proxy on all
// interfaces is refused before it listens.
func TestServeProxyRefusesUnspecifiedBind(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	err := execute(t, "serve", "restate-query-proxy", "--restate-query-proxy-addr", "0.0.0.0:19071", "--restate-admin-url", "http://127.0.0.1:1")
	if !errors.Is(err, restateadmin.ErrInvalidConfig) {
		t.Fatalf("serve restate-query-proxy on 0.0.0.0 = %v, want ErrInvalidConfig", err)
	}
}

// TestServeExporterRefusesAdminURL: the exporter process refuses the admin
// URL in its environment.
func TestServeExporterRefusesAdminURL(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("RESTATE_ADMIN_URL", "http://127.0.0.1:1")
	err := execute(t, "serve", "restate-exporter")
	if !errors.Is(err, restatex.ErrAdminSettingPresent) {
		t.Fatalf("serve restate-exporter with RESTATE_ADMIN_URL = %v, want ErrAdminSettingPresent", err)
	}
}
