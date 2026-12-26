package apigw_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"

	opsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/ops/v1"
	opsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/ops/v1/opsv1connect"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// opsGatewayCfg is the gateway configuration the operator-auth tests share: a
// working run-token verifier (the legacy services stay mounted) plus the
// operator registry under test and the production flag that closes the
// loopback development rule.
func opsGatewayCfg(operators []apigw.Operator, production bool) apigw.Config {
	return apigw.Config{
		DevAuth:    true,
		JWKSURL:    testJWKSURL,
		Issuer:     authtest.DefaultIssuer,
		Replay:     authn.NewMemoryReplayCache(),
		Operators:  operators,
		Production: production,
	}
}

// startOpsTLSServer mounts the gateway of the operators registry under test on
// a TLS test server that requests (but does not require) a client
// certificate, so one test can present a pinned certificate, an unpinned one,
// or none at all. It returns the server and the JetStream context the
// switches are written to.
func startOpsTLSServer(t *testing.T, operators []apigw.Operator) (*httptest.Server, jetstream.JetStream) {
	t.Helper()
	return startOpsTLSServerCfg(t, opsGatewayCfg(operators, false))
}

// startOpsTLSServerCfg is startOpsTLSServer for a full gateway configuration,
// so a test can also name the issuer registry its tenants belong to.
func startOpsTLSServerCfg(t *testing.T, cfg apigw.Config) (*httptest.Server, jetstream.JetStream) {
	t.Helper()
	_, js := testenv.NATS(t)
	srv := httptest.NewUnstartedServer(apigw.New(cfg, js, &fakeSender{}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, js
}

// opsClientWith returns an ops client that presents cert, or none when nil.
func opsClientWith(t *testing.T, srv *httptest.Server, cert *tls.Certificate) opsv1connect.SwitchServiceClient {
	t.Helper()
	if cert == nil {
		return opsv1connect.NewSwitchServiceClient(srv.Client(), srv.URL)
	}
	return opsv1connect.NewSwitchServiceClient(clientWithCert(t, srv, *cert), srv.URL)
}

// opsStopTool builds one tool stop. A tenant scope names the issuer its tenant
// key is derived from, the way the issuer-known rule demands.
func opsStopTool(name, tenant, reason string) *connect.Request[opsv1.StopRequest] {
	issuer := ""
	if tenant != "" {
		issuer = authtest.DefaultIssuer
	}
	return connect.NewRequest(&opsv1.StopRequest{
		Kind: "tool", Name: name, Tenant: tenant, Issuer: issuer, Reason: reason,
	})
}

// opsSwitchKeys lists the controls bucket's keys, so a test can prove which
// calls actually wrote a switch.
func opsSwitchKeys(ctx context.Context, t *testing.T, js jetstream.JetStream) []string {
	t.Helper()
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("controls bucket: %v", err)
	}
	keys, err := kv.Keys(ctx)
	if err != nil && !errors.Is(err, jetstream.ErrNoKeysFound) {
		t.Fatalf("list the switches: %v", err)
	}
	return keys
}

// TestOperatorCertAuth proves the ops service takes its caller from the pinned
// operator certificate: the pinned certificate is accepted, a different one is
// unauthenticated, and so is a peer without any certificate when every
// configured operator is pinned — the loopback development rule needs an
// unpinned operator to accept at all.
func TestOperatorCertAuth(t *testing.T) {
	t.Parallel()
	cert := approvalClientCert(t, "ops-oncall")
	wrong := approvalClientCert(t, "ops-impersonator")
	srv, js := startOpsTLSServer(t, []apigw.Operator{{
		Name:             "oncall",
		ClientCertSHA256: approvalCertPin(cert),
		PlatformAdmin:    true,
	}})
	ctx := controlTestContext(t)

	if _, err := opsClientWith(t, srv, &cert).Stop(ctx, opsStopTool("python", "", "pinned operator")); err != nil {
		t.Fatalf("Stop with the pinned certificate: %v", err)
	}
	for name, c := range map[string]opsv1connect.SwitchServiceClient{
		"wrong certificate": opsClientWith(t, srv, &wrong),
		"no certificate":    opsClientWith(t, srv, nil),
	} {
		if _, err := c.Stop(ctx, opsStopTool("python", "", "refused")); connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Errorf("%s: code = %v, want Unauthenticated (err: %v)", name, connect.CodeOf(err), err)
		}
	}
	if keys := opsSwitchKeys(ctx, t, js); len(keys) != 1 {
		t.Fatalf("the controls bucket holds %v, want only the accepted stop", keys)
	}
}

// TestLoopbackNoCertDevOnly proves a loopback peer without a certificate is
// accepted as the registry's unpinned development operator only on a
// non-production deployment: dev artctl needs zero setup, and the same
// registry on a production gateway refuses it.
func TestLoopbackNoCertDevOnly(t *testing.T) {
	t.Parallel()
	operators := []apigw.Operator{{Name: "dev", PlatformAdmin: true}}

	_, js := testenv.NATS(t)
	dev := httptest.NewServer(apigw.New(opsGatewayCfg(operators, false), js, &fakeSender{}))
	t.Cleanup(dev.Close)
	ctx := controlTestContext(t)
	ops := opsv1connect.NewSwitchServiceClient(dev.Client(), dev.URL)
	if _, err := ops.Stop(ctx, opsStopTool("python", "", "dev loopback stop")); err != nil {
		t.Fatalf("dev loopback without a certificate: %v", err)
	}
	if keys := opsSwitchKeys(ctx, t, js); len(keys) != 1 {
		t.Fatalf("the dev stop wrote %v, want the one switch", keys)
	}

	_, jsProd := testenv.NATS(t)
	prod := httptest.NewServer(apigw.New(opsGatewayCfg(operators, true), jsProd, &fakeSender{}))
	t.Cleanup(prod.Close)
	opsProd := opsv1connect.NewSwitchServiceClient(prod.Client(), prod.URL)
	if _, err := opsProd.Stop(ctx, opsStopTool("python", "", "prod loopback stop")); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("production loopback without a certificate: code = %v, want Unauthenticated (err: %v)",
			connect.CodeOf(err), err)
	}
	if keys := opsSwitchKeys(ctx, t, jsProd); len(keys) != 0 {
		t.Fatalf("the refused production stop wrote %v", keys)
	}
}

// TestLoadOperatorsFile proves the operator file's validation: only known
// members, a required unique name, a well-formed unique pin, at most one
// unpinned operator (the loopback development identity), a scope (platform or
// at least one issuer-qualified tenant scope), and a normalised pin on the way
// out. A tenant scope names both the issuer and the tenant id; a bare tenant
// string is refused, and so is an unknown member inside the scope.
func TestLoadOperatorsFile(t *testing.T) {
	t.Parallel()
	rawPin := approvalCertPin(approvalClientCert(t, "ops-load"))
	valid := fmt.Sprintf(`operators:
  - name: oncall
    client_cert_sha256: %q
    platform_admin: true
  - name: acme-admin
    tenants:
      - issuer: https://a.example
        tenant: t1
      - issuer: https://b.example
        tenant: t1
`, strings.ToUpper(rawPin))
	path := opsOperatorFile(t, valid)
	ops, err := apigw.LoadOperators(path)
	if err != nil {
		t.Fatalf("LoadOperators: %v", err)
	}
	if len(ops) != 2 {
		t.Fatalf("LoadOperators returned %d operators, want 2", len(ops))
	}
	if got := ops[0]; got.Name != "oncall" || got.ClientCertSHA256 != rawPin || !got.PlatformAdmin {
		t.Errorf("operator 0 = %+v, want oncall with the normalised pin and platform scope", got)
	}
	if got := ops[1]; got.Name != "acme-admin" || got.ClientCertSHA256 != "" || got.PlatformAdmin {
		t.Errorf("operator 1 = %+v, want acme-admin, unpinned, tenant-scoped", got)
	}
	want := []apigw.OperatorTenant{
		{Issuer: "https://a.example", Tenant: "t1"},
		{Issuer: "https://b.example", Tenant: "t1"},
	}
	if !slices.Equal(ops[1].Tenants, want) {
		t.Errorf("operator 1 tenants = %v, want the same tenant id under both issuers", ops[1].Tenants)
	}

	tests := []struct {
		name string
		doc  string
		want error // errors.Is when non-nil
	}{
		{
			name: "no operators",
			doc:  "operators: []\n",
		},
		{
			name: "unknown member",
			doc:  "operators:\n  - name: oncall\n    role: platform_admin\n",
		},
		{
			name: "missing name",
			doc:  "operators:\n  - platform_admin: true\n",
		},
		{
			name: "duplicate name",
			doc:  "operators:\n  - name: oncall\n    platform_admin: true\n  - name: oncall\n    platform_admin: true\n",
		},
		{
			name: "pin is not a sha-256",
			doc:  "operators:\n  - name: oncall\n    client_cert_sha256: " + strings.Repeat("zz", 32) + "\n    platform_admin: true\n",
		},
		{
			name: "duplicate pin",
			doc: fmt.Sprintf("operators:\n  - name: oncall\n    client_cert_sha256: %q\n    platform_admin: true\n  - name: other\n    client_cert_sha256: %q\n    platform_admin: true\n",
				strings.Repeat("ab", 32), strings.Repeat("ab", 32)),
		},
		{
			name: "two unpinned operators",
			doc:  "operators:\n  - name: oncall\n    platform_admin: true\n  - name: other\n    platform_admin: true\n",
		},
		{
			name: "no scope",
			doc:  "operators:\n  - name: oncall\n",
		},
		{
			name: "tenant is not a valid id",
			doc:  "operators:\n  - name: oncall\n    tenants:\n      - issuer: https://a.example\n        tenant: a.b\n",
			want: natsx.ErrInvalidID,
		},
		{
			name: "tenant scope without an issuer",
			doc:  "operators:\n  - name: oncall\n    tenants:\n      - tenant: t1\n",
		},
		{
			name: "duplicate tenant scope",
			doc:  "operators:\n  - name: oncall\n    tenants:\n      - issuer: https://a.example\n        tenant: t1\n      - issuer: https://a.example\n        tenant: t1\n",
		},
		{
			name: "unknown member in a tenant scope",
			doc:  "operators:\n  - name: oncall\n    tenants:\n      - issuer: https://a.example\n        tenant: t1\n        org: x\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := apigw.LoadOperators(opsOperatorFile(t, tt.doc))
			if err == nil {
				t.Fatalf("LoadOperators accepted %q", tt.name)
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Errorf("LoadOperators error = %v, want it to wrap the invalid-id sentinel", err)
			}
		})
	}

	if _, err := apigw.LoadOperators(filepath.Join(t.TempDir(), "absent.yaml")); err == nil {
		t.Fatal("LoadOperators accepted a missing file")
	}
}

// TestLoadOperatorsRefusesBareTenant proves the registry refuses the pre-C-1
// tenant entry — a bare tenant string — at load, with an error that names the
// expected shape. Loaded, such an entry would let the operator act on the
// tenant under any trusted issuer, and two issuers may mint the same tenant id.
func TestLoadOperatorsRefusesBareTenant(t *testing.T) {
	t.Parallel()
	doc := "operators:\n  - name: acme-admin\n    tenants: [t1]\n"
	_, err := apigw.LoadOperators(opsOperatorFile(t, doc))
	if err == nil {
		t.Fatal("LoadOperators accepted a bare tenant string")
	}
	if !strings.Contains(err.Error(), "issuer") {
		t.Errorf("LoadOperators error = %v, want it to name the {issuer, tenant} shape", err)
	}
}

// opsOperatorFile writes one operators file and returns its path.
func opsOperatorFile(t *testing.T, doc string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "operators.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write operators file: %v", err)
	}
	return path
}

// TestOpsRefusedInProductionWithoutPinnedCert proves the production rule on a
// TLS listener like the S-1 one (VerifyClientCertIfGiven with a client CA): a
// production gateway whose operator is pinned answers a peer with no client
// certificate unauthenticated — the loopback development rule is closed — a
// certificate the TLS layer verifies but the registry does not pin is refused
// the same way, and only the pinned certificate writes a switch.
func TestOpsRefusedInProductionWithoutPinnedCert(t *testing.T) {
	t.Parallel()
	pinned := approvalClientCert(t, "ops-prod-pinned")
	other := approvalClientCert(t, "ops-prod-other")
	_, js := testenv.NATS(t)
	cfg := opsGatewayCfg([]apigw.Operator{{
		Name:             "oncall",
		ClientCertSHA256: approvalCertPin(pinned),
		PlatformAdmin:    true,
	}}, true)
	srv := httptest.NewUnstartedServer(apigw.New(cfg, js, &fakeSender{}))
	// Like the S-1 listener: a presented certificate is verified against the
	// client CA (each test certificate is its own), but none is required at
	// the TLS layer — the operator check decides.
	pool := x509.NewCertPool()
	for _, cert := range []tls.Certificate{pinned, other} {
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			t.Fatalf("parse the test certificate: %v", err)
		}
		pool.AddCert(leaf)
	}
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs:  pool,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ctx := controlTestContext(t)

	for name, client := range map[string]opsv1connect.SwitchServiceClient{
		"no certificate":                        opsClientWith(t, srv, nil),
		"certificate the registry does not pin": opsClientWith(t, srv, &other),
	} {
		if _, err := client.Stop(ctx, opsStopTool("python", "", name)); connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Errorf("%s: code = %v, want Unauthenticated (err: %v)", name, connect.CodeOf(err), err)
		}
	}
	if keys := opsSwitchKeys(ctx, t, js); len(keys) != 0 {
		t.Fatalf("the refused production stops wrote %v", keys)
	}
	if _, err := opsClientWith(t, srv, &pinned).Stop(ctx, opsStopTool("python", "", "pinned operator")); err != nil {
		t.Fatalf("Stop with the pinned certificate: %v", err)
	}
	if keys := opsSwitchKeys(ctx, t, js); len(keys) != 1 {
		t.Fatalf("the controls bucket holds %v, want only the pinned operator's stop", keys)
	}
}
