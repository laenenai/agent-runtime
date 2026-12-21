package session_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
)

func withCommand(r proto.Result, id string) proto.Result {
	r.CommandID = id
	return r
}

// TestVerifyResult is the trust boundary between an untrusted sandbox node and
// a waiting sandbox session, checked inside Restate: only the node the session
// was assigned to may claim it, and only a result naming the session's current
// command may answer. A result that fits the session but names no current
// command (a node returning a wrong command id, a result after its command
// timed out, a redelivery) is stale; anything else is a mismatch.
func TestVerifyResult(t *testing.T) {
	t.Parallel()
	active := session.Assignment{NodeID: "n1", Status: "active", CommandID: "c1", Waiter: "inv1"}
	pending := session.Assignment{Status: "pending", CommandID: "c0", Waiter: "inv0"}
	idle := session.Assignment{NodeID: "n1", Status: "active"}
	cmd := proto.Result{Kind: proto.ResultCommand, SessionID: "s1", CommandID: "c1"}
	const ok, stale, mismatch = "ok", "stale", "mismatch"
	cases := []struct {
		name, node, sid string
		a               session.Assignment
		r               proto.Result
		want            string
	}{
		{"good command", "n1", "s1", active, cmd, ok},
		{"wrong node", "n2", "s1", active, cmd, mismatch},
		{"wrong command id", "n1", "s1", active, withCommand(cmd, "cX"), stale},
		{"empty command id", "n1", "s1", active, withCommand(cmd, ""), stale},
		{"no command waiting", "n1", "s1", idle, cmd, stale},
		{"no waiting invocation", "n1", "s1", session.Assignment{NodeID: "n1", Status: "active", CommandID: "c1"}, cmd, stale},
		{"sid mismatch", "n1", "s2", active, cmd, mismatch},
		{"claim while pending", "n3", "s1", pending, proto.Result{Kind: proto.ResultAssigned, SessionID: "s1", CommandID: "c0", NodeID: "n3"}, ok},
		{"claim with wrong command id", "n3", "s1", pending, proto.Result{Kind: proto.ResultAssigned, SessionID: "s1", CommandID: "c1", NodeID: "n3"}, stale},
		{"claim spoofs node", "n3", "s1", pending, proto.Result{Kind: proto.ResultAssigned, SessionID: "s1", CommandID: "c0", NodeID: "n1"}, mismatch},
		{"claim when active", "n1", "s1", active, proto.Result{Kind: proto.ResultAssigned, SessionID: "s1", CommandID: "c1", NodeID: "n1"}, mismatch},
		{"command while pending", "n3", "s1", pending, proto.Result{Kind: proto.ResultCommand, SessionID: "s1", CommandID: "c0"}, mismatch},
		{"unknown kind", "n1", "s1", active, proto.Result{Kind: "other", SessionID: "s1", CommandID: "c1"}, mismatch},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := session.VerifyResult(c.node, c.sid, c.a, c.r)
			got := ok
			switch {
			case err != nil && errors.Is(err, session.ErrStaleResult):
				got = stale
			case err != nil:
				got = mismatch
			}
			if got != c.want {
				t.Fatalf("VerifyResult = %v (%s), want %s", err, got, c.want)
			}
		})
	}
}

// TestVerifyResultExpiry pins the backstop rule: only the node of the active
// sandbox may report an expiry, and only for the claim that created it (M2);
// a late expiry of an earlier sandbox, or of an inactive one, is stale.
func TestVerifyResultExpiry(t *testing.T) {
	t.Parallel()
	active := session.Assignment{NodeID: "n1", Status: "active", ClaimID: "k2"}
	expired := proto.Result{Kind: proto.ResultExpired, SessionID: "s1", NodeID: "n1", CommandID: "k2"}

	if err := session.VerifyResult("n1", "s1", active, expired); err != nil {
		t.Errorf("VerifyResult(current claim) = %v, want nil", err)
	}
	if err := session.VerifyResult("n2", "s1", active, expired); err == nil || errors.Is(err, session.ErrStaleResult) {
		t.Errorf("an expiry from another node = %v, want a mismatch", err)
	}
	earlier := withCommand(expired, "k1")
	if err := session.VerifyResult("n1", "s1", active, earlier); !errors.Is(err, session.ErrStaleResult) {
		t.Errorf("an expiry of an earlier sandbox = %v, want stale", err)
	}
	if err := session.VerifyResult("n1", "s1", active, withCommand(expired, "")); !errors.Is(err, session.ErrStaleResult) {
		t.Errorf("an expiry naming no claim = %v, want stale", err)
	}
	inactive := session.Assignment{NodeID: "n1", Status: "expired", ClaimID: "k2"}
	if err := session.VerifyResult("n1", "s1", inactive, expired); !errors.Is(err, session.ErrStaleResult) {
		t.Errorf("an expiry of an inactive sandbox = %v, want stale", err)
	}
}

// TestAcceptedBackstopArchive (R3 Task 16c, M-b): MarkExpired records only
// the claim-fenced backstop key of the session's current claim.
func TestAcceptedBackstopArchive(t *testing.T) {
	t.Parallel()
	a := session.Assignment{Thread: "th1", ClaimID: "k2"}
	for key, want := range map[string]string{
		proto.BackstopArchiveKey("th1", "k2"): proto.BackstopArchiveKey("th1", "k2"),
		proto.BackstopArchiveKey("th1", "k1"): "",
		proto.BackstopArchiveKey("th2", "k2"): "",
		"threads/th1/workspace.tar.gz":        "",
		"":                                    "",
	} {
		if got := session.AcceptedBackstopArchive(a, proto.Result{ArchiveKey: key}); got != want {
			t.Errorf("archive %q accepted as %q, want %q", key, got, want)
		}
	}
	if got := session.AcceptedBackstopArchive(session.Assignment{Thread: "th1"}, proto.Result{ArchiveKey: "threads/th1/backstop/.tar.gz"}); got != "" {
		t.Errorf("an assignment with no claim accepted %q", got)
	}
}

// secretFields are the JSON names of the assignment's internal fields: a
// command id names the session's signals, and the waiting invocation's id is
// what an ingress caller would need to act on it.
var secretFields = []string{"command_id", "waiter", "claim_id", "last_command", "awakeable", "delivery", "signal", "invocation"}

// TestNoHandlerOutputCarriesSecrets (R3 Task 16c, I2): no SandboxSession or
// SandboxGate handler answers a type with a field named like an internal one,
// at any depth.
func TestNoHandlerOutputCarriesSecrets(t *testing.T) {
	t.Parallel()
	for _, recv := range []any{&session.Object{}, &session.Gate{}} {
		rt := reflect.TypeOf(recv)
		for i := 0; i < rt.NumMethod(); i++ {
			m := rt.Method(i)
			if m.Type.NumIn() < 2 || !strings.Contains(m.Type.In(1).String(), "restate") {
				continue // not a handler
			}
			for o := 0; o < m.Type.NumOut(); o++ {
				for _, name := range jsonNames(m.Type.Out(o), map[reflect.Type]bool{}) {
					if name == "Result.command_id" {
						// The node's own echo of a finished command; Do
						// clears it before answering
						// (TestForgedWakesFlood checks the value).
						continue
					}
					for _, secret := range secretFields {
						if strings.Contains(name, secret) {
							t.Errorf("%s/%s answers a field %q", rt.Elem().Name(), m.Name, name)
						}
					}
				}
			}
		}
	}
}

// jsonNames lists the JSON field names of t, recursively, as
// "<type>.<field>".
func jsonNames(t reflect.Type, seen map[reflect.Type]bool) []string {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Array || t.Kind() == reflect.Map {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || seen[t] {
		return nil
	}
	seen[t] = true
	var out []string
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name := strings.Split(f.Tag.Get("json"), ",")[0]
		if name == "-" {
			continue
		}
		if name == "" {
			name = strings.ToLower(f.Name)
		}
		out = append(out, t.Name()+"."+name)
		out = append(out, jsonNames(f.Type, seen)...)
	}
	return out
}
