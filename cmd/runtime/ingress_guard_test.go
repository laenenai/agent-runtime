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

// wantGuardRoutes is the guard's route set, written out by hand so the test
// is an oracle independent of the registration it checks: the signed public
// gates, and which of them take an Idempotency-Key. A change to the guard's
// routes changes this list in the same commit, where a reviewer sees it.
var wantGuardRoutes = []ingressguard.Route{
	{Handler: "AppControl/Cancel"},
	{Handler: "AppControl/EndThread"},
	{Handler: "ApprovalDeliveryGate/Deliver"},
	{Handler: "RunGate/Abandon", IdempotencyKey: true},
	{Handler: "RunGate/Cancel"},
	{Handler: "RunSignalsGate/QueueState"},
	{Handler: "RunSignalsGate/Transition"},
	{Handler: "SandboxGate/DeliverResult", IdempotencyKey: true},
	{Handler: "SandboxGate/GetAssignment"},
	{Handler: "SandboxGate/StopCommand"},
	{Handler: "ThreadGate/Capabilities"},
	{Handler: "ThreadGate/Claim"},
	{Handler: "ThreadGate/CreateThread"},
	{Handler: "ThreadGate/End"},
	{Handler: "ThreadGate/Owner"},
	{Handler: "ThreadGate/PutSettings"},
	{Handler: "ThreadGate/Send"},
	{Handler: "ThreadGate/Settings"},
}

// unsignedPublicRatchet is every public handler that is not a signed gate:
// the guard does not forward them. It is a RATCHET: it may only shrink. R3
// Task 16g signs each behind a gate, so it is now empty; nothing may be added.
var unsignedPublicRatchet []string

// TestIngressGuardRoutesAreTheSignedPublicHandlers (R3 Task 16h): the guard
// forwards exactly wantGuardRoutes (Idempotency-Key on DeliverResult and
// RunGate/Abandon only),
// at exactly "/Service/Handler" with no /send form and no /restate/ route;
// every one of them is a public handler a production registry must sign
// (requiredCallers); and every other public handler of the registration is
// on the unsigned ratchet, which holds nothing else.
func TestIngressGuardRoutesAreTheSignedPublicHandlers(t *testing.T) {
	t.Parallel()
	if len(approvedGuardExceptions) != 0 {
		t.Fatalf("approvedGuardExceptions = %v: an exception needs Kin's written approval and the reason here", approvedGuardExceptions)
	}
	got, err := restateingressguard.Routes()
	if err != nil {
		t.Fatalf("Routes: %v", err)
	}
	render := func(rs []ingressguard.Route) string {
		var out []string
		for _, r := range rs {
			s := r.Handler
			if r.IdempotencyKey {
				s += " +idempotency-key"
			}
			out = append(out, s)
		}
		sort.Strings(out)
		return strings.Join(out, "\n")
	}
	if render(got) != render(wantGuardRoutes) {
		t.Fatalf("guard routes:\n%s\nwant:\n%s", render(got), render(wantGuardRoutes))
	}

	public := map[string]bool{}
	for _, def := range restateDefinitions(testRestateServices()) {
		for name, h := range def.Handlers() {
			if p := h.GetOptions().IngressPrivate; p != nil && !*p {
				public[def.Name()+"/"+name] = true
			}
		}
	}
	signed := map[string]bool{}
	for _, rc := range requiredCallers() {
		signed[rc.aud] = true
	}
	guarded := map[string]bool{}
	for _, r := range wantGuardRoutes {
		guarded[r.Handler] = true
		if !public[r.Handler] || !signed[r.Handler] {
			t.Errorf("guard route %s is not a signed public handler (public %v, signed %v)", r.Handler, public[r.Handler], signed[r.Handler])
		}
	}
	ratchet := map[string]bool{}
	for _, h := range unsignedPublicRatchet {
		ratchet[h] = true
		if !public[h] || signed[h] || guarded[h] {
			t.Errorf("%s is on the unsigned ratchet but is no longer an unsigned public handler: remove it (the ratchet only shrinks)", h)
		}
	}
	for h := range public {
		if !guarded[h] && !ratchet[h] {
			t.Errorf("public handler %s is neither a signed gate the guard forwards nor on the unsigned ratchet: sign it behind a gate (the ratchet never grows)", h)
		}
	}

	g, err := ingressguard.New(ingressguard.Config{Upstream: "http://127.0.0.1:1", Routes: got})
	if err != nil {
		t.Fatalf("ingressguard.New: %v", err)
	}
	var wantPaths []string
	for _, r := range wantGuardRoutes {
		wantPaths = append(wantPaths, "/"+r.Handler)
	}
	sort.Strings(wantPaths)
	if paths := g.Paths(); strings.Join(paths, " ") != strings.Join(wantPaths, " ") {
		t.Fatalf("guard paths = %v, want %v", paths, wantPaths)
	}
}
