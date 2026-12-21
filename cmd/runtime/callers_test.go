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

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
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
// start; so does one with a registry but no runtime-internal key. R3 Task 16c:
// it also refuses a registry that does not list runtime-internal for
// SandboxGate/StopCommand or the bridge for SandboxGate/DeliverResult and
// GetAssignment, or that lists another caller for any of the three.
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
	_, bridgePub := writeCallerKey(t, t.TempDir())
	const (
		// R3 Task 16g: the runtime's own goroutines cancel runs (in-flight
		// stopper), abandon stuck runs (sweep) and read queue state (ops
		// scanner) through signed gates.
		runtime16g   = `"RunGate/Cancel","RunGate/Abandon","RunSignalsGate/QueueState"`
		runtimeAllow = `"RunSignalsGate/Transition","SandboxGate/StopCommand",` + runtime16g
		bridgeAllow  = `"SandboxGate/DeliverResult","SandboxGate/GetAssignment"`
	)
	writeFull := func(name, apigwAllow, rtAllow, brAllow string) string {
		path := filepath.Join(dir, name)
		doc := `{"callers":{` +
			`"runtime-internal":{"keys":{"rt-1":"` + callerauth.EncodePublicKey(pub) + `"},"allow":[` + rtAllow + `]},` +
			`"bridge":{"keys":{"br-1":"` + callerauth.EncodePublicKey(bridgePub) + `"},"allow":[` + brAllow + `]},` +
			`"apigw":{"keys":{"gw-1":"` + callerauth.EncodePublicKey(apigwPub) + `"},"allow":[` + apigwAllow + `]}}}`
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write := func(name, apigwAllow string) string { return writeFull(name, apigwAllow, runtimeAllow, bridgeAllow) }
	// M3: apigw must be listed for every public signed handler it calls.
	// R3 Task 16d adds the ThreadGate handlers; R3 Task 16g the ThreadGate
	// reads, RunGate/Cancel and ApprovalDeliveryGate/Deliver.
	apigwAllow := []string{
		"RunSignalsGate/Transition", "AppControl/Cancel", "AppControl/EndThread",
		"ThreadGate/Send", "ThreadGate/End", "ThreadGate/CreateThread", "ThreadGate/PutSettings", "ThreadGate/Claim",
		"ThreadGate/Capabilities", "ThreadGate/Settings", "ThreadGate/Owner", "RunGate/Cancel", "ApprovalDeliveryGate/Deliver",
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
	// 16c: runtime-internal must be listed for the sandbox stop, the bridge
	// for result delivery and the relay read; each of the three is listed for
	// its one caller only (M1). Every fixture below is the full good registry
	// with exactly one thing wrong, so each tests what its name says.
	full := allowExcept("")
	for name, path := range map[string]string{
		"runtime without stop":         writeFull("partial.json", full, `"RunSignalsGate/Transition",`+runtime16g, bridgeAllow),
		"bridge without delivery":      writeFull("partial2.json", full, runtimeAllow, `"SandboxGate/GetAssignment"`),
		"bridge without the read":      writeFull("partial3.json", full, runtimeAllow, `"SandboxGate/DeliverResult"`),
		"delivery under apigw too":     writeFull("partial4.json", full+`,"SandboxGate/DeliverResult"`, runtimeAllow, bridgeAllow),
		"delivery under runtime too":   writeFull("partial5.json", full, runtimeAllow+`,"SandboxGate/DeliverResult"`, bridgeAllow),
		"read under apigw too":         writeFull("partial6.json", full+`,"SandboxGate/GetAssignment"`, runtimeAllow, bridgeAllow),
		"stop under the bridge too":    writeFull("partial7.json", full, runtimeAllow, bridgeAllow+`,"SandboxGate/StopCommand"`),
		"stop under apigw too":         writeFull("partial8.json", full+`,"SandboxGate/StopCommand"`, runtimeAllow, bridgeAllow),
		"old public mark expired only": writeFull("partial9.json", full, runtimeAllow, `"SandboxSession/MarkExpired"`),
		// R3 Task 16g: the runtime's own gate calls are required; Abandon and
		// QueueState are runtime-internal's alone, Deliver and the
		// ThreadGate reads apigw's alone.
		"runtime without cancel":     writeFull("p10.json", full, `"RunSignalsGate/Transition","SandboxGate/StopCommand","RunGate/Abandon","RunSignalsGate/QueueState"`, bridgeAllow),
		"runtime without abandon":    writeFull("p11.json", full, `"RunSignalsGate/Transition","SandboxGate/StopCommand","RunGate/Cancel","RunSignalsGate/QueueState"`, bridgeAllow),
		"runtime without queue read": writeFull("p12.json", full, `"RunSignalsGate/Transition","SandboxGate/StopCommand","RunGate/Cancel","RunGate/Abandon"`, bridgeAllow),
		"abandon under apigw too":    writeFull("p13.json", full+`,"RunGate/Abandon"`, runtimeAllow, bridgeAllow),
		"queue read under apigw too": writeFull("p14.json", full+`,"RunSignalsGate/QueueState"`, runtimeAllow, bridgeAllow),
		"deliver under runtime too":  writeFull("p15.json", full, runtimeAllow+`,"ApprovalDeliveryGate/Deliver"`, bridgeAllow),
		"owner under runtime too":    writeFull("p16.json", full, runtimeAllow+`,"ThreadGate/Owner"`, bridgeAllow),
		"old public Run/Cancel":      writeFull("p17.json", full+`,"Run/Cancel"`, runtimeAllow, bridgeAllow),
		"old public deliver":         writeFull("p18.json", full+`,"ApprovalDelivery/Deliver"`, runtimeAllow, bridgeAllow),
	} {
		t.Setenv(callerauth.EnvRegistryFile, path)
		if _, _, err := loadCallerAuth(ctx, true); err == nil {
			t.Errorf("production started with a registry where %s", name)
		}
	}
	good := write("registry.json", full)
	t.Setenv(callerauth.EnvRegistryFile, good)
	signer, reg, err := loadCallerAuth(ctx, true)
	if err != nil {
		t.Fatalf("production with a registry and a key: %v", err)
	}
	if signer.Caller() != callerauth.RoleRuntimeInternal || !reg.Allows(callerauth.RoleRuntimeInternal, runsignals.TransitionAudience) ||
		!reg.Allows(callerauth.RoleBridge, session.DeliverResultAudience) || !reg.Allows(callerauth.RoleBridge, session.GetAssignmentAudience) ||
		!reg.Allows(callerauth.RoleRuntimeInternal, session.StopCommandAudience) {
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
	if signer == nil || !reg.Allows(callerauth.RoleRuntimeInternal, runsignals.TransitionAudience) || reg.Allows(callerauth.RoleAPIGW, runsignals.TransitionAudience) ||
		!reg.Allows(callerauth.RoleRuntimeInternal, session.StopCommandAudience) || reg.Allows(callerauth.RoleBridge, session.DeliverResultAudience) {
		t.Errorf("dev registry callers = %v, want runtime-internal only", reg.Callers())
	}
	// R3 Task 16g: and for every gate its own goroutines call.
	for _, aud := range []string{agent.RunGateCancelAudience, agent.RunGateAbandonAudience, runsignals.QueueStateAudience} {
		if !reg.Allows(callerauth.RoleRuntimeInternal, aud) {
			t.Errorf("dev registry does not trust the runtime's own key for %s", aud)
		}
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
		`"ThreadGate/Send","ThreadGate/End","ThreadGate/CreateThread","ThreadGate/PutSettings","ThreadGate/Claim",` +
		`"ThreadGate/Capabilities","ThreadGate/Settings","ThreadGate/Owner","RunGate/Cancel","ApprovalDeliveryGate/Deliver"`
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
	// R3 Task 16c: runtime-internal also stops sandbox commands; the bridge
	// delivers results and reads the relay view.
	rt := `"RunSignalsGate/Transition","SandboxGate/StopCommand","RunGate/Cancel","RunGate/Abandon","RunSignalsGate/QueueState"`
	br := `"SandboxGate/DeliverResult","SandboxGate/GetAssignment"`
	t.Setenv(callerauth.EnvRegistryFile, write(required, rt, br))
	if _, _, err := loadCallerAuth(ctx, true); err != nil {
		t.Fatalf("production with exactly the permitted pairs: %v", err)
	}
	for name, reg := range map[string][3]string{
		"bridge on ThreadGate/Send":             {required, rt, br + `,"ThreadGate/Send"`},
		"runtime-internal on ThreadGate/Send":   {required, rt + `,"ThreadGate/Send"`, br},
		"runtime-internal on AppControl/Cancel": {required, rt + `,"AppControl/Cancel"`, br},
		"apigw on an unknown aud":               {required + `,"Nope/Handler"`, rt, br},
		"bridge on an unknown aud":              {required, rt, br + `,"Nope/Handler"`},
		"apigw on SandboxGate/DeliverResult":    {required + `,"SandboxGate/DeliverResult"`, rt, br},
		"bridge on SandboxGate/StopCommand":     {required, rt, br + `,"SandboxGate/StopCommand"`},
		// R3 Task 16g.
		"bridge on RunGate/Cancel":                   {required, rt, br + `,"RunGate/Cancel"`},
		"bridge on RunGate/Abandon":                  {required, rt, br + `,"RunGate/Abandon"`},
		"apigw on RunGate/Abandon":                   {required + `,"RunGate/Abandon"`, rt, br},
		"apigw on RunSignalsGate/QueueState":         {required + `,"RunSignalsGate/QueueState"`, rt, br},
		"runtime-internal on ApprovalDeliveryGate":   {required, rt + `,"ApprovalDeliveryGate/Deliver"`, br},
		"runtime-internal on ThreadGate/Settings":    {required, rt + `,"ThreadGate/Settings"`, br},
		"bridge on ThreadGate/Capabilities":          {required, rt, br + `,"ThreadGate/Capabilities"`},
		"apigw on the now-private Run/Cancel":        {required + `,"Run/Cancel"`, rt, br},
		"apigw on the now-private Thread/Settings":   {required + `,"Thread/Settings"`, rt, br},
		"runtime on the now-private Run/Abandon":     {required, rt + `,"Run/Abandon"`, br},
		"runtime on the now-private QueueState read": {required, rt + `,"RunSignals/QueueState"`, br},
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
