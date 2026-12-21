package main

import (
	"sort"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/components/restateingressguard"
	"github.com/laenenai/agent-runtime/internal/ingressguard"
)

// approvedGuardExceptions are the routes the restate ingress guard forwards
// although they are not signed public handlers, each with Kin's written
// approval and its reason. It is EMPTY, and must stay so: no /restate/*
// route (awakeables, signals, invocation, attach, output) and no unsigned
// handler goes through the guard (R3 Task 16h, Kin). Adding an entry needs
// Kin's written approval, quoted here with the reason, and the matching
// guard code change.
var approvedGuardExceptions = map[string]string{}

// TestIngressGuardRoutesAreTheSignedPublicHandlers (R3 Task 16h): the
// ingress guard forwards exactly the signed public handlers of the
// registration: every public handler (publicHandlers, which
// TestRestateHandlersIngressVisibility pins to restateDefinitions) whose
// audience a production registry must list (requiredCallers), plus the
// approved exceptions (none). Its paths are each such handler's
// "/Service/Handler" and "/send" form, and none is a /restate/ route.
func TestIngressGuardRoutesAreTheSignedPublicHandlers(t *testing.T) {
	t.Parallel()
	if len(approvedGuardExceptions) != 0 {
		t.Fatalf("approvedGuardExceptions = %v: an exception needs Kin's written approval and the reason here", approvedGuardExceptions)
	}
	signed := map[string]bool{}
	for _, rc := range requiredCallers() {
		signed[rc.aud] = true
	}
	var want []string
	for _, h := range publicHandlers {
		if signed[h] {
			want = append(want, h)
		}
	}
	sort.Strings(want)
	got, err := restateingressguard.Routes()
	if err != nil {
		t.Fatalf("Routes: %v", err)
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("guard routes:\n%s\nwant the signed public handlers:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for aud := range signed {
		found := false
		for _, h := range publicHandlers {
			found = found || h == aud
		}
		if !found {
			t.Errorf("requiredCallers lists %s, which is not a public handler", aud)
		}
	}
	g, err := ingressguard.New(ingressguard.Config{Upstream: "http://127.0.0.1:1", Routes: got})
	if err != nil {
		t.Fatalf("ingressguard.New: %v", err)
	}
	var wantPaths []string
	for _, r := range want {
		wantPaths = append(wantPaths, "/"+r, "/"+r+"/send")
	}
	sort.Strings(wantPaths)
	paths := g.Paths()
	if strings.Join(paths, " ") != strings.Join(wantPaths, " ") {
		t.Fatalf("guard paths = %v, want %v", paths, wantPaths)
	}
	for _, p := range paths {
		if strings.HasPrefix(strings.ToLower(p), "/restate") {
			t.Errorf("the guard forwards %s", p)
		}
	}
}
