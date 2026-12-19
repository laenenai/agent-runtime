package apigw_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	threadsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1/v1connect"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/modelcatalog"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

type listModelsFixture struct {
	certA     tls.Certificate
	certB     tls.Certificate
	clientFor func(*tls.Certificate) threadsv1connect.ThreadServiceClient
}

// newListModelsFixture mounts the App Thread service over TLS with an issuer
// that pins certA's certificate.
func newListModelsFixture(t *testing.T, js jetstream.JetStream) *listModelsFixture {
	t.Helper()
	certA, pinA := listModelsClientCert(t, "app-a")
	certB, _ := listModelsClientCert(t, "app-b")
	doc := fmt.Sprintf(`deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    name: app-example
    jwks_url: https://app.example/jwks.json
    client_cert_sha256: %s
`, pinA)
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuer file: %v", err)
	}
	reg, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("load issuers: %v", err)
	}
	srv := httptest.NewUnstartedServer(apigw.New(apigw.Config{
		Models:       []string{"local-model", "public-model", "offline-model"},
		DefaultModel: "local-model",
		ModelClasses: map[string]string{
			"local-model":   "local",
			"public-model":  "public",
			"offline-model": "public",
		},
		App:          reg,
		DeploymentID: "agent-runtime:test",
	}, js, refusingSender{}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	clientFor := func(cert *tls.Certificate) threadsv1connect.ThreadServiceClient {
		transport := srv.Client().Transport.(*http.Transport).Clone()
		tlsConfig := transport.TLSClientConfig.Clone()
		if cert != nil {
			tlsConfig.Certificates = []tls.Certificate{*cert}
		}
		transport.TLSClientConfig = tlsConfig
		return threadsv1connect.NewThreadServiceClient(
			&http.Client{Transport: transport, Timeout: 30 * time.Second}, srv.URL)
	}
	return &listModelsFixture{certA: certA, certB: certB, clientFor: clientFor}
}

// listModelsClientCert returns a self-signed client certificate and its sha256
// pin.
func listModelsClientCert(t *testing.T, name string) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create client certificate: %v", err)
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, hex.EncodeToString(sum[:])
}

// putModelCatalog writes doc under the catalog's single key.
func putModelCatalog(t *testing.T, js jetstream.JetStream, doc modelcatalog.Document) {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("encode catalog: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	kv, err := js.KeyValue(ctx, natsx.KVModelCatalog)
	if err != nil {
		t.Fatalf("open catalog kv: %v", err)
	}
	if _, err := kv.Put(ctx, modelcatalog.Key, data); err != nil {
		t.Fatalf("put catalog: %v", err)
	}
}

// deleteModelCatalog removes the catalog document from KV.
func deleteModelCatalog(t *testing.T, js jetstream.JetStream) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	kv, err := js.KeyValue(ctx, natsx.KVModelCatalog)
	if err != nil {
		t.Fatalf("open catalog kv: %v", err)
	}
	if err := kv.Delete(ctx, modelcatalog.Key); err != nil {
		t.Fatalf("delete catalog: %v", err)
	}
}

// putRawIssuerRecord writes a raw issuer record straight into the issuer bucket.
func putRawIssuerRecord(ctx context.Context, t *testing.T, js jetstream.JetStream, rec map[string]any) {
	t.Helper()
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal issuer record: %v", err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVIssuers)
	if err != nil {
		t.Fatalf("open issuer kv: %v", err)
	}
	if _, err := kv.Put(ctx, tenancy.IssuerKeyFor(rec["iss"].(string)).String(), data); err != nil {
		t.Fatalf("put issuer record: %v", err)
	}
}

// TestAppListModels proves a fresh catalog is returned with each model's class,
// context window and availability from the document, needing only the client
// certificate.
func TestAppListModels(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	f := newListModelsFixture(t, js)
	putModelCatalog(t, js, modelcatalog.Document{
		V:            modelcatalog.Version,
		UpdatedAt:    time.Now().UTC().Add(-time.Minute),
		DefaultModel: "local-model",
		Models: []modelcatalog.Model{
			{Name: "local-model", Class: "local", ContextWindow: 32768, Available: true},
			{Name: "public-model", Class: "public", ContextWindow: 128000, Available: true},
			{Name: "offline-model", Class: "public", ContextWindow: 0, Available: false},
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	res, err := f.clientFor(&f.certA).ListModels(ctx, connect.NewRequest(&threadsv1.ListModelsRequest{}))
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	got := res.Msg
	if got.GetDefaultModel() != "local-model" || got.GetCatalogStale() {
		t.Fatalf("response = %v, want fresh default local-model", got)
	}
	want := []*threadsv1.ModelInfo{
		{Name: "local-model", Class: threadsv1.ModelClass_MODEL_CLASS_LOCAL, ContextWindow: 32768, Available: true},
		{Name: "public-model", Class: threadsv1.ModelClass_MODEL_CLASS_PUBLIC, ContextWindow: 128000, Available: true},
		{Name: "offline-model", Class: threadsv1.ModelClass_MODEL_CLASS_PUBLIC, ContextWindow: 0, Available: false},
	}
	if len(got.GetModels()) != len(want) {
		t.Fatalf("models = %v, want %v", got.GetModels(), want)
	}
	for i, m := range want {
		if got.GetModels()[i].GetName() != m.GetName() ||
			got.GetModels()[i].GetClass() != m.GetClass() ||
			got.GetModels()[i].GetContextWindow() != m.GetContextWindow() ||
			got.GetModels()[i].GetAvailable() != m.GetAvailable() {
			t.Errorf("models[%d] = %v, want %v", i, got.GetModels()[i], m)
		}
	}
}

// assertStaleModels checks a fail-closed answer: the expected names and classes
// in order, with every model unavailable, context window cleared and stale set.
func assertStaleModels(t *testing.T, got *threadsv1.ListModelsResponse, defaultModel string, want []*threadsv1.ModelInfo) {
	t.Helper()
	if !got.GetCatalogStale() {
		t.Error("catalog_stale = false, want true")
	}
	if got.GetDefaultModel() != defaultModel {
		t.Errorf("default_model = %q, want %q", got.GetDefaultModel(), defaultModel)
	}
	if len(got.GetModels()) != len(want) {
		t.Fatalf("models = %v, want %v", got.GetModels(), want)
	}
	for i, m := range want {
		gotModel := got.GetModels()[i]
		if gotModel.GetName() != m.GetName() ||
			gotModel.GetClass() != m.GetClass() ||
			gotModel.GetContextWindow() != 0 ||
			gotModel.GetAvailable() {
			t.Errorf("models[%d] = %v, want %v", i, gotModel, m)
		}
		if gotModel.GetClass() == threadsv1.ModelClass_MODEL_CLASS_UNSPECIFIED {
			t.Errorf("models[%d] class = UNSPECIFIED, must never appear in a response", i)
		}
	}
}

// assertStaleFallback checks the fail-closed answer built from apigw's own
// configuration: every configured model in order, all unavailable.
func assertStaleFallback(t *testing.T, got *threadsv1.ListModelsResponse) {
	t.Helper()
	assertStaleModels(t, got, "local-model", []*threadsv1.ModelInfo{
		{Name: "local-model", Class: threadsv1.ModelClass_MODEL_CLASS_LOCAL},
		{Name: "public-model", Class: threadsv1.ModelClass_MODEL_CLASS_PUBLIC},
		{Name: "offline-model", Class: threadsv1.ModelClass_MODEL_CLASS_PUBLIC},
	})
}

// TestAppListModelsStale proves a stale catalog is never reported available and
// its own names, classes and default are kept with every model unavailable.
func TestAppListModelsStale(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	f := newListModelsFixture(t, js)
	putModelCatalog(t, js, modelcatalog.Document{
		V:            modelcatalog.Version,
		UpdatedAt:    time.Now().UTC().Add(time.Hour),
		DefaultModel: "other-default",
		Models: []modelcatalog.Model{
			{Name: "local-model", Class: "local", ContextWindow: 32768, Available: true},
			{Name: "public-model", Class: "public", ContextWindow: 128000, Available: true},
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	res, err := f.clientFor(&f.certA).ListModels(ctx, connect.NewRequest(&threadsv1.ListModelsRequest{}))
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	assertStaleModels(t, res.Msg, "other-default", []*threadsv1.ModelInfo{
		{Name: "local-model", Class: threadsv1.ModelClass_MODEL_CLASS_LOCAL},
		{Name: "public-model", Class: threadsv1.ModelClass_MODEL_CLASS_PUBLIC},
	})
}

// TestAppListModelsMissingCatalog proves a missing catalog document fails
// closed the same way a stale one does.
func TestAppListModelsMissingCatalog(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	f := newListModelsFixture(t, js)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	res, err := f.clientFor(&f.certA).ListModels(ctx, connect.NewRequest(&threadsv1.ListModelsRequest{}))
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	assertStaleFallback(t, res.Msg)
}

// TestAppListModelsFallbackUsesLastCatalog proves that after a catalog has been
// read, a later missing document falls back to that last catalog's names,
// classes and default rather than to apigw's own configuration.
func TestAppListModelsFallbackUsesLastCatalog(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	f := newListModelsFixture(t, js)
	putModelCatalog(t, js, modelcatalog.Document{
		V:            modelcatalog.Version,
		UpdatedAt:    time.Now().UTC(),
		DefaultModel: "rollout-default",
		Models: []modelcatalog.Model{
			{Name: "rollout-model", Class: "public", ContextWindow: 64000, Available: true},
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	first, err := f.clientFor(&f.certA).ListModels(ctx, connect.NewRequest(&threadsv1.ListModelsRequest{}))
	if err != nil {
		t.Fatalf("ListModels fresh: %v", err)
	}
	if first.Msg.GetCatalogStale() || first.Msg.GetDefaultModel() != "rollout-default" {
		t.Fatalf("fresh response = %v, want rollout-default fresh", first.Msg)
	}
	if len(first.Msg.GetModels()) != 1 ||
		first.Msg.GetModels()[0].GetName() != "rollout-model" ||
		first.Msg.GetModels()[0].GetClass() != threadsv1.ModelClass_MODEL_CLASS_PUBLIC {
		t.Fatalf("fresh models = %v, want rollout-model public", first.Msg.GetModels())
	}

	deleteModelCatalog(t, js)
	second, err := f.clientFor(&f.certA).ListModels(ctx, connect.NewRequest(&threadsv1.ListModelsRequest{}))
	if err != nil {
		t.Fatalf("ListModels after delete: %v", err)
	}
	assertStaleModels(t, second.Msg, "rollout-default", []*threadsv1.ModelInfo{
		{Name: "rollout-model", Class: threadsv1.ModelClass_MODEL_CLASS_PUBLIC},
	})
}

// TestAppListModelsNeverReturnsUnspecified proves an unclassified catalog model
// is omitted rather than emitted as MODEL_CLASS_UNSPECIFIED.
func TestAppListModelsNeverReturnsUnspecified(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	f := newListModelsFixture(t, js)
	putModelCatalog(t, js, modelcatalog.Document{
		V:            modelcatalog.Version,
		UpdatedAt:    time.Now().UTC(),
		DefaultModel: "local-model",
		Models: []modelcatalog.Model{
			{Name: "local-model", Class: "local", ContextWindow: 32768, Available: true},
			{Name: "unclassified-model", Class: "", ContextWindow: 128000, Available: true},
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	res, err := f.clientFor(&f.certA).ListModels(ctx, connect.NewRequest(&threadsv1.ListModelsRequest{}))
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	if len(res.Msg.GetModels()) != 1 || res.Msg.GetModels()[0].GetName() != "local-model" {
		t.Fatalf("models = %v, want only local-model", res.Msg.GetModels())
	}
	for i, m := range res.Msg.GetModels() {
		if m.GetClass() == threadsv1.ModelClass_MODEL_CLASS_UNSPECIFIED {
			t.Errorf("models[%d] class = UNSPECIFIED, must never appear in a response", i)
		}
	}
}

// TestAppListModelsNeedsClientCert proves the pinned client certificate is the
// only authentication ListModels needs: the pinned certificate succeeds with no
// signed object, while another certificate or none is refused.
func TestAppListModelsNeedsClientCert(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	f := newListModelsFixture(t, js)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := f.clientFor(&f.certA).ListModels(ctx, connect.NewRequest(&threadsv1.ListModelsRequest{})); err != nil {
		t.Fatalf("ListModels with the pinned certificate and no signed object: %v", err)
	}
	for name, cert := range map[string]*tls.Certificate{
		"other certificate": &f.certB,
		"no certificate":    nil,
	} {
		if _, err := f.clientFor(cert).ListModels(ctx, connect.NewRequest(&threadsv1.ListModelsRequest{})); connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Errorf("%s: code = %v, want Unauthenticated (err: %v)", name, connect.CodeOf(err), err)
		}
	}
}

// TestAppListModelsDevLoopbackAllowsUnpinnedIssuer proves the development case:
// on a loopback peer without a client certificate, ListModels is allowed when
// the registry has an issuer with no certificate pin.
func TestAppListModelsDevLoopbackAllowsUnpinnedIssuer(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	doc := `deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    name: app-example
    jwks_url: https://app.example/jwks.json
    dev: true
`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuer file: %v", err)
	}
	reg, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("load issuers: %v", err)
	}
	srv := httptest.NewServer(apigw.New(apigw.Config{
		Models:       []string{"local-model", "public-model"},
		DefaultModel: "local-model",
		ModelClasses: map[string]string{"local-model": "local", "public-model": "public"},
		App:          reg,
		DeploymentID: "agent-runtime:test",
	}, js, refusingSender{}))
	t.Cleanup(srv.Close)
	c := threadsv1connect.NewThreadServiceClient(srv.Client(), srv.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := c.ListModels(ctx, connect.NewRequest(&threadsv1.ListModelsRequest{}))
	if err != nil {
		t.Fatalf("ListModels on loopback without a client certificate: %v", err)
	}
	if got := res.Msg.GetDefaultModel(); got != "local-model" {
		t.Errorf("default_model = %q, want local-model", got)
	}
	if len(res.Msg.GetModels()) != 2 {
		t.Errorf("models = %v, want the two configured models", res.Msg.GetModels())
	}
}

// TestAppListModelsUnavailableWhenKVUnreachable proves an unreachable catalog
// store answers unavailable rather than silently serving a stale fallback.
func TestAppListModelsUnavailableWhenKVUnreachable(t *testing.T) {
	t.Parallel()
	f := newListModelsFixture(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := f.clientFor(&f.certA).ListModels(ctx, connect.NewRequest(&threadsv1.ListModelsRequest{})); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("code = %v, want Unavailable (err: %v)", connect.CodeOf(err), err)
	}
}

// TestAppListModelsDuplicatePinsInKVUnauthenticated proves a certificate that
// matches two duplicate pins already in KV is refused as unauthenticated rather
// than picking one issuer.
func TestAppListModelsDuplicatePinsInKVUnauthenticated(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	certA, pinA := listModelsClientCert(t, "app-a")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	reg, err := appauth.LoadIssuersFromKV(ctx, js, false)
	if err != nil {
		t.Fatalf("LoadIssuersFromKV: %v", err)
	}
	for _, iss := range []string{"https://a.example", "https://b.example"} {
		putRawIssuerRecord(ctx, t, js, map[string]any{
			"deployment_id":      "agent-runtime:test",
			"generation":         uint64(1),
			"iss":                iss,
			"name":               strings.TrimPrefix(strings.TrimPrefix(iss, "https://"), "http://"),
			"jwks_url":           iss + "/jwks.json",
			"client_cert_sha256": pinA,
		})
	}
	srv := httptest.NewUnstartedServer(apigw.New(apigw.Config{
		Models:       []string{"local-model"},
		DefaultModel: "local-model",
		ModelClasses: map[string]string{"local-model": "local"},
		App:          reg,
		DeploymentID: "agent-runtime:test",
	}, js, refusingSender{}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	transport := srv.Client().Transport.(*http.Transport).Clone()
	tlsConfig := transport.TLSClientConfig.Clone()
	tlsConfig.Certificates = []tls.Certificate{certA}
	transport.TLSClientConfig = tlsConfig
	c := threadsv1connect.NewThreadServiceClient(
		&http.Client{Transport: transport, Timeout: 30 * time.Second}, srv.URL)
	if _, err := c.ListModels(ctx, connect.NewRequest(&threadsv1.ListModelsRequest{})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
	}
}
