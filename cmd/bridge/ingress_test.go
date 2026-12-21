package main

import (
	"flag"
	"io"
	"testing"
)

// TestBridgeIngressRequired (R3 Task 16h review): the bridge reaches Restate
// only through the ingress guard, so an unset --restate-ingress (and unset
// RESTATE_INGRESS) is a start-up error, never a fall-through to Restate's own
// ingress at 127.0.0.1:8080.
func TestBridgeIngressRequired(t *testing.T) {
	t.Setenv("RESTATE_INGRESS", "")
	fs := flag.NewFlagSet("bridge", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfg := bindFlags(fs)
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if cfg.restateIngress != "" {
		t.Fatalf("--restate-ingress defaults to %q, want no default", cfg.restateIngress)
	}
	if _, err := newIngress(cfg, nil); err == nil {
		t.Fatal("an unset ingress was accepted")
	}

	t.Setenv("RESTATE_INGRESS", "http://127.0.0.1:19072")
	fs = flag.NewFlagSet("bridge", flag.ContinueOnError)
	cfg = bindFlags(fs)
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	ing, err := newIngress(cfg, nil)
	if err != nil || ing.BaseURL != "http://127.0.0.1:19072" {
		t.Fatalf("RESTATE_INGRESS = guard: ingress %v, %v", ing, err)
	}
}
