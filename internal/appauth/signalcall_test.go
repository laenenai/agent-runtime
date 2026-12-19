package appauth_test

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/appauth"
)

// TestScopeActTable (AUD-5, runtime side) checks every row of the contract's
// §2.6 table, keyed by scope: run.signal accepts act = runtime only, a skill
// or tool actor is refused for it, and an audience shared between a
// runtime-act capability (signals) and a skill/tool-act one is refused at
// load.
func TestScopeActTable(t *testing.T) {
	t.Parallel()
	signer, _, _ := callSigner(t)
	now := time.Date(2026, 12, 17, 10, 30, 0, 0, time.UTC)
	b := callBinding()
	runtimeAct := appauth.Act{Kind: "runtime", Name: "agent-runtime"}
	toolAct := appauth.Act{Kind: "tool", Name: "mcp/con_" + ulid + "/search"}
	acts := map[string]appauth.Act{"runtime": runtimeAct, "skill": skillAct(), "tool": toolAct}

	runtimeOnly := []string{
		"skills.fetch", "skills.status", "skills.search", "threads.settings",
		"run.context", "run.land", "run.transcript_grant",
		"jobs.report", "connect.report", "commands.sync", "connections.report",
	}
	skillOrTool := []string{
		"memory.search", "memory.write", "memory.forget",
		"data.document_search", "data.document_read", "data.space_search",
		"files.read", "files.write",
	}
	for _, scope := range runtimeOnly {
		for kind, act := range acts {
			_, err := appauth.MintCall(signer, deploymentID, b, "app-aud", scope, act, now)
			if want := kind == "runtime"; (err == nil) != want {
				t.Errorf("MintCall(%s, act %s) error = %v, want allowed %v", scope, kind, err, want)
			}
		}
	}
	for _, scope := range skillOrTool {
		for kind, act := range acts {
			_, err := appauth.MintCall(signer, deploymentID, b, "app-aud", scope, act, now)
			if want := kind != "runtime"; (err == nil) != want {
				t.Errorf("MintCall(%s, act %s) error = %v, want allowed %v", scope, kind, err, want)
			}
		}
	}

	// run.signal: runtime only, and only through MintSignalCall, which binds
	// sig and sseq (change P-1). A plain MintCall for it would carry neither.
	if _, err := appauth.MintSignalCall(signer, deploymentID, b, "app-agents", "sg_0123456789abcdef0123456789abcdef", 1, now); err != nil {
		t.Errorf("MintSignalCall: %v", err)
	}
	if _, err := appauth.MintCall(signer, deploymentID, b, "app-agents", "run.signal", runtimeAct, now); !errors.Is(err, appauth.ErrRefused) {
		t.Errorf("MintCall(run.signal) without sig/sseq: %v, want ErrRefused", err)
	}
	for _, kind := range []string{"skill", "tool"} {
		if _, err := appauth.MintCall(signer, deploymentID, b, "app-agents", "run.signal", acts[kind], now); !errors.Is(err, appauth.ErrRefused) {
			t.Errorf("MintCall(run.signal, act %s): %v, want ErrRefused", kind, err)
		}
	}

	path := writeRawRegistryFile(t, `deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    name: app-example
    jwks_url: https://app.example/jwks.json
    capabilities:
      signals:
        endpoint: https://app.example/svc
        audience: shared-aud
      memory:
        endpoint: https://app.example/svc
        audience: shared-aud
`)
	_, err := appauth.LoadIssuers(path, false)
	requireRefused(t, err)
}

// TestSignalCallTokenClaims proves a run.signal call token carries sig (the
// signal_id) and sseq (the seq) as a JSON integer, and that MintSignalCall
// refuses a malformed signal id or a seq outside 1..2^53-1.
func TestSignalCallTokenClaims(t *testing.T) {
	t.Parallel()
	signer, _, _ := callSigner(t)
	now := time.Date(2026, 12, 17, 10, 30, 0, 0, time.UTC)
	b := callBinding()
	const sig = "sg_0123456789abcdef0123456789abcdef"
	raw, err := appauth.MintSignalCall(signer, deploymentID, b, "app-agents", sig, appauth.MaxSignalSeq, now)
	if err != nil {
		t.Fatalf("MintSignalCall: %v", err)
	}
	_, claims := decodeCompact(t, raw)
	if claims["sig"] != sig {
		t.Errorf("sig = %v, want %s", claims["sig"], sig)
	}
	if got, ok := claims["sseq"].(float64); !ok || got != float64(appauth.MaxSignalSeq) {
		t.Errorf("sseq = %v, want %d", claims["sseq"], appauth.MaxSignalSeq)
	}
	if claims["scope"] != "run.signal" {
		t.Errorf("scope = %v, want run.signal", claims["scope"])
	}
	act, _ := claims["act"].(map[string]any)
	if act["kind"] != "runtime" || act["name"] != "agent-runtime" {
		t.Errorf("act = %v, want runtime/agent-runtime", act)
	}
	if appauth.MaxSignalSeq != 1<<53-1 {
		t.Fatalf("MaxSignalSeq = %d, want 2^53-1", uint64(appauth.MaxSignalSeq))
	}

	for _, tc := range []struct {
		name string
		sig  string
		seq  uint64
	}{
		{"zero_seq", sig, 0},
		{"seq_over_bound", sig, appauth.MaxSignalSeq + 1},
		{"seq_max_uint", sig, math.MaxUint64},
		{"empty_sig", "", 1},
		{"bad_sig", "sg_XYZ", 1},
		{"long_sig", sig + "00", 1},
	} {
		if _, err := appauth.MintSignalCall(signer, deploymentID, b, "app-agents", tc.sig, tc.seq, now); !errors.Is(err, appauth.ErrRefused) {
			t.Errorf("%s: MintSignalCall error = %v, want ErrRefused", tc.name, err)
		}
	}

	// Every other scope carries neither claim.
	plain, err := appauth.MintCall(signer, deploymentID, b, "app-aud", "run.land", appauth.Act{Kind: "runtime", Name: "agent-runtime"}, now)
	if err != nil {
		t.Fatalf("MintCall: %v", err)
	}
	_, plainClaims := decodeCompact(t, plain)
	if _, ok := plainClaims["sig"]; ok {
		t.Error("a run.land token carries sig")
	}
	if _, ok := plainClaims["sseq"]; ok {
		t.Error("a run.land token carries sseq")
	}
}
