package main

import (
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/sandbox/node"
)

// TestNewVMManagerDevBackendGate proves the flag rules that keep the
// development-grade backends from starting by accident: docker and local both
// need --allow-dev-backends, and local still needs --insecure-local on top.
func TestNewVMManagerDevBackendGate(t *testing.T) {
	cases := []struct {
		name          string
		backend       string
		allowDev      bool
		insecureLocal bool
		want          string
	}{
		{"docker needs the dev flag", "docker", false, false, "allow-dev-backends"},
		{"local needs the dev flag", "local", false, true, "allow-dev-backends"},
		{"local still needs insecure-local", "local", true, false, "insecure-local"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, cleanup, err := newVMManager(tc.backend, "test-node", tc.allowDev, tc.insecureLocal, node.FirecrackerConfig{})
			cleanup()
			if err == nil {
				t.Fatalf("newVMManager(%q, allowDev=%t, insecureLocal=%t) = nil error, want a refusal",
					tc.backend, tc.allowDev, tc.insecureLocal)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to mention %q", err, tc.want)
			}
		})
	}
}

// TestNewVMManagerRejectsUnknownBackend proves a typo cannot silently select a
// backend: the only names sandboxd accepts are the three it documents.
func TestNewVMManagerRejectsUnknownBackend(t *testing.T) {
	_, cleanup, err := newVMManager("containerd", "test-node", false, false, node.FirecrackerConfig{})
	cleanup()
	if err == nil {
		t.Fatal("newVMManager(\"containerd\") = nil error, want a refusal")
	}
	if !strings.Contains(err.Error(), "unknown backend") {
		t.Errorf("error = %q, want it to mention an unknown backend", err)
	}
}
