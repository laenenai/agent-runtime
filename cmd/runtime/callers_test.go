package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/runsignals"
)

func clearCallerEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		callerauth.EnvSigningKeyFile, callerauth.EnvSigningKeyID, callerauth.EnvSigningKeyBao,
		callerauth.EnvRegistryFile, callerauth.EnvRegistryBao,
	} {
		t.Setenv(k, "")
	}
}

func writeCallerKey(t *testing.T, dir string) (string, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "caller.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, pub
}

// TestEmptyCallerRegistryFailsProduction (R3 Task 16b): a production runtime
// with no caller registry, an empty one, or one that does not list apigw for
// RunSignalsGate/Transition, AppControl/Cancel, AppControl/EndThread and every
// ThreadGate handler (and runtime-internal for the RunSignals gate), refuses to
// start; so does one with a
// registry but no runtime-internal key.
func TestEmptyCallerRegistryFailsProduction(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	keyFile, pub := writeCallerKey(t, dir)

	clearCallerEnv(t)
	t.Setenv(callerauth.EnvSigningKeyFile, keyFile)
	t.Setenv(callerauth.EnvSigningKeyID, "rt-1")
	if _, _, err := loadCallerAuth(ctx, true); err == nil {
		t.Error("production started with no caller registry")
	}

	empty := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(empty, []byte(`{"callers":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(callerauth.EnvRegistryFile, empty)
	if _, _, err := loadCallerAuth(ctx, true); err == nil {
		t.Error("production started with an empty caller registry")
	}

	_, apigwPub := writeCallerKey(t, t.TempDir())
	write := func(name, apigwAllow string) string {
		path := filepath.Join(dir, name)
		doc := `{"callers":{` +
			`"runtime-internal":{"keys":{"rt-1":"` + callerauth.EncodePublicKey(pub) + `"},"allow":["RunSignalsGate/Transition"]},` +
			`"apigw":{"keys":{"gw-1":"` + callerauth.EncodePublicKey(apigwPub) + `"},"allow":[` + apigwAllow + `]}}}`
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// M3: apigw must be listed for every public signed handler it calls.
	// R3 Task 16d adds the ThreadGate handlers.
	apigwAllow := []string{
		"RunSignalsGate/Transition", "AppControl/Cancel", "AppControl/EndThread",
		"ThreadGate/Send", "ThreadGate/End", "ThreadGate/CreateThread", "ThreadGate/PutSettings", "ThreadGate/Claim",
	}
	allowExcept := func(drop string, extra ...string) string {
		var parts []string
		for _, a := range apigwAllow {
			if a != drop {
				parts = append(parts, `"`+a+`"`)
			}
		}
		for _, a := range extra {
			parts = append(parts, `"`+a+`"`)
		}
		return strings.Join(parts, ",")
	}
	cases := map[string]string{
		"old handler": allowExcept("RunSignalsGate/Transition", "RunSignals/Transition"),
		// Every required aud plus the now-private Thread/Send: refused because
		// Thread/Send is in no role's permitted set (Kin I1).
		"old Thread/Send": allowExcept("", "Thread/Send"),
	}
	for _, a := range apigwAllow {
		cases["no "+a] = allowExcept(a)
	}
	for name, allow := range cases {
		t.Setenv(callerauth.EnvRegistryFile, write("partial.json", allow))
		if _, _, err := loadCallerAuth(ctx, true); err == nil {
			t.Errorf("production started with a registry whose apigw entry has %s", name)
		}
	}
	good := write("registry.json", allowExcept(""))
	t.Setenv(callerauth.EnvRegistryFile, good)
	signer, reg, err := loadCallerAuth(ctx, true)
	if err != nil {
		t.Fatalf("production with a registry and a key: %v", err)
	}
	if signer.Caller() != callerauth.RoleRuntimeInternal || !reg.Allows(callerauth.RoleRuntimeInternal, runsignals.TransitionAudience) {
		t.Error("the loaded signer or registry is wrong")
	}

	t.Setenv(callerauth.EnvSigningKeyFile, "")
	if _, _, err := loadCallerAuth(ctx, true); err == nil {
		t.Error("production started without its runtime-internal key")
	}
}

// TestDevCallerAuthTrustsOnlyItself: a development runtime with nothing
// configured signs with an ephemeral key and trusts only that key.
func TestDevCallerAuthTrustsOnlyItself(t *testing.T) {
	clearCallerEnv(t)
	signer, reg, err := loadCallerAuth(context.Background(), false)
	if err != nil {
		t.Fatalf("dev start: %v", err)
	}
	if signer == nil || !reg.Allows(callerauth.RoleRuntimeInternal, runsignals.TransitionAudience) || reg.Allows(callerauth.RoleAPIGW, runsignals.TransitionAudience) {
		t.Errorf("dev registry callers = %v, want runtime-internal only", reg.Callers())
	}
}

// TestCallerRegistryRefusesUnpermittedPairs (Kin I1): a registry that lists a
// (role, aud) pair outside that role's permitted set, or an aud no role may
// call, stops the runtime, in production and in development. A leaked bridge
// or runtime-internal key must never be able to start a run as a tenant
// because an operator listed it for ThreadGate/Send.
func TestCallerRegistryRefusesUnpermittedPairs(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	keyFile, pub := writeCallerKey(t, dir)
	_, apigwPub := writeCallerKey(t, t.TempDir())
	_, bridgePub := writeCallerKey(t, t.TempDir())
	clearCallerEnv(t)
	t.Setenv(callerauth.EnvSigningKeyFile, keyFile)
	t.Setenv(callerauth.EnvSigningKeyID, "rt-1")

	required := `"RunSignalsGate/Transition","AppControl/Cancel","AppControl/EndThread",` +
		`"ThreadGate/Send","ThreadGate/End","ThreadGate/CreateThread","ThreadGate/PutSettings","ThreadGate/Claim"`
	write := func(apigwAllow, runtimeAllow, bridgeAllow string) string {
		path := filepath.Join(dir, "registry.json")
		doc := `{"callers":{` +
			`"runtime-internal":{"keys":{"rt-1":"` + callerauth.EncodePublicKey(pub) + `"},"allow":[` + runtimeAllow + `]},` +
			`"apigw":{"keys":{"gw-1":"` + callerauth.EncodePublicKey(apigwPub) + `"},"allow":[` + apigwAllow + `]},` +
			`"bridge":{"keys":{"br-1":"` + callerauth.EncodePublicKey(bridgePub) + `"},"allow":[` + bridgeAllow + `]}}}`
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	rt := `"RunSignalsGate/Transition"`
	t.Setenv(callerauth.EnvRegistryFile, write(required, rt, ""))
	if _, _, err := loadCallerAuth(ctx, true); err != nil {
		t.Fatalf("production with exactly the permitted pairs: %v", err)
	}
	for name, reg := range map[string][3]string{
		"bridge on ThreadGate/Send":             {required, rt, `"ThreadGate/Send"`},
		"runtime-internal on ThreadGate/Send":   {required, rt + `,"ThreadGate/Send"`, ""},
		"runtime-internal on AppControl/Cancel": {required, rt + `,"AppControl/Cancel"`, ""},
		"apigw on an unknown aud":               {required + `,"Nope/Handler"`, rt, ""},
		"bridge on an unknown aud":              {required, rt, `"Nope/Handler"`},
	} {
		t.Setenv(callerauth.EnvRegistryFile, write(reg[0], reg[1], reg[2]))
		if _, _, err := loadCallerAuth(ctx, true); err == nil {
			t.Errorf("production started with a registry listing %s", name)
		}
		if _, _, err := loadCallerAuth(ctx, false); err == nil {
			t.Errorf("development started with a registry listing %s", name)
		}
	}
}

// TestRequiredCallersArePermitted: every pair production requires is one the
// registry may list, so a correct registry can pass both checks.
func TestRequiredCallersArePermitted(t *testing.T) {
	t.Parallel()
	permitted := permittedCallers()
	for _, need := range requiredCallers() {
		if !permitted[need.role][need.aud] {
			t.Errorf("%s for %s is required but not permitted", need.role, need.aud)
		}
	}
}
