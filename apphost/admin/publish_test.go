package admin_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/apphost/admin"
	"github.com/laenenai/agent-runtime/apphost/apphosttest"
	"github.com/laenenai/agent-runtime/apphost/blob"
	"github.com/laenenai/agent-runtime/apphost/blob/memblob"
	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/registry"
	"github.com/laenenai/agent-runtime/apphost/store"
	"github.com/laenenai/agent-runtime/apphost/store/memstore"
	"github.com/laenenai/agent-runtime/sdk/go/core/skillhash"
)

const (
	publishEndpoint  = "/admin/v1/publish"
	approveEndpoint  = "/admin/v1/approve"
	rejectEndpoint   = "/admin/v1/reject"
	retireEndpoint   = "/admin/v1/retire"
	stopEndpoint     = "/admin/v1/stop"
	resumeEndpoint   = "/admin/v1/resume"
	versionsEndpoint = "/admin/v1/versions"

	minimalHash = domain.SkillHash("sha256:76fa5a5aa2d747e6b47dab38c428eaabc9e4848b647d9e67930f02cb90c2b273")
	tenantA     = domain.Tenant("tenant-a")
	orgName     = domain.QualifiedName("org/invoice-reader")
)

type publishFixture struct {
	certificate tls.Certificate
	pin         string
	cfg         admin.Config
	store       *memstore.Store
	blobs       *memblob.Store
	key         ed25519.PrivateKey
	keyID       domain.PublisherKeyID
}

func newPublishFixture(t *testing.T) *publishFixture {
	t.Helper()
	privateKey := testPublisherPrivateKey(t)
	certificate, pin := apphosttest.NewClientCert(t)
	cfg, registryStore := newTestConfig(pin)
	cfg.Admins[0].Grants = map[string][]config.Role{
		"hdm": {config.RolePublish, config.RoleApprove, config.RoleStop, config.RoleKeys},
	}
	objects := memblob.New()
	cfg.Blobs = objects
	keyID, err := registryStore.EnrollPublisherKey(context.Background(), domain.Issuer(cfg.Apps[0].Issuer), privateKey.Public().(ed25519.PublicKey), "bootstrap", time.Now())
	if err != nil {
		t.Fatalf("enroll fixture publisher key: %v", err)
	}
	return &publishFixture{
		certificate: certificate, pin: pin, cfg: cfg, store: registryStore, blobs: objects,
		key: privateKey, keyID: keyID,
	}
}

func testPublisherPrivateKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	seed, err := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("invalid publisher test seed: %v", err)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func (f *publishFixture) issuer() domain.Issuer {
	return domain.Issuer(f.cfg.Apps[0].Issuer)
}

func (f *publishFixture) handler(t *testing.T) http.Handler {
	t.Helper()
	return newTestHandler(t, f.cfg)
}

type publishMeta struct {
	App            string   `json:"app"`
	Tenant         string   `json:"tenant,omitempty"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	Tags           []string `json:"tags"`
	PublisherKeyID string   `json:"publisher_key_id"`
	Signature      string   `json:"signature"`
}

func (f *publishFixture) sign(tenant domain.Tenant, name domain.QualifiedName, hash domain.SkillHash) string {
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.key, registry.PublishMessage(f.issuer(), tenant, name, hash)))
}

func (f *publishFixture) validMeta() publishMeta {
	return publishMeta{
		App: "hdm", Tenant: string(tenantA), Name: string(orgName), Description: "minimal fixture",
		Tags: []string{"minimal"}, PublisherKeyID: string(f.keyID), Signature: f.sign(tenantA, orgName, minimalHash),
	}
}

func (f *publishFixture) signedMetaForBundle(t *testing.T, name domain.QualifiedName, tenant domain.Tenant, data []byte) (publishMeta, domain.SkillHash) {
	t.Helper()
	result, err := skillhash.FromBundle(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("hash test bundle: %v", err)
	}
	hash := domain.SkillHash(result.Hash)
	meta := f.validMeta()
	meta.Name, meta.Tenant = string(name), string(tenant)
	meta.Signature = f.sign(tenant, name, hash)
	return meta, hash
}

func minimalBundle(t *testing.T) []byte {
	t.Helper()
	return apphosttest.Bundle(t, filepath.Join("..", "..", "docs", "contracts", "app-runtime-v1", "fixtures", "01-minimal"))
}

func multipartRequest(t *testing.T, meta publishMeta, data []byte) (string, string) {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	metaHeader := textproto.MIMEHeader{}
	metaHeader.Set("Content-Disposition", `form-data; name="meta"`)
	metaHeader.Set("Content-Type", "application/json")
	metaPart, err := writer.CreatePart(metaHeader)
	if err != nil {
		t.Fatalf("create meta part: %v", err)
	}
	encodedMeta, err := json.Marshal(meta)
	if err != nil {
		t.Fatalf("marshal publish meta: %v", err)
	}
	if _, err := metaPart.Write(encodedMeta); err != nil {
		t.Fatalf("write meta part: %v", err)
	}
	bundleHeader := textproto.MIMEHeader{}
	bundleHeader.Set("Content-Disposition", `form-data; name="bundle"`)
	bundleHeader.Set("Content-Type", "application/gzip")
	bundlePart, err := writer.CreatePart(bundleHeader)
	if err != nil {
		t.Fatalf("create bundle part: %v", err)
	}
	if _, err := bundlePart.Write(data); err != nil {
		t.Fatalf("write bundle part: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close multipart body: %v", err)
	}
	return body.String(), writer.FormDataContentType()
}

func postPublish(t *testing.T, handler http.Handler, certificate tls.Certificate, meta publishMeta, data []byte) testResponse {
	t.Helper()
	body, contentType := multipartRequest(t, meta, data)
	return performAdminRequest(t, handler, certificate, http.MethodPost, publishEndpoint, body, contentType)
}

func postJSON(t *testing.T, handler http.Handler, certificate tls.Certificate, path string, value any) testResponse {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	return adminRequest(t, handler, certificate, http.MethodPost, path, string(body))
}

func TestPublishAcceptsSignedBundle(t *testing.T) {
	f := newPublishFixture(t)
	f.cfg.Apps[0].Issuer = "https://hdm.apphost.example.eu"
	if _, err := f.store.EnrollPublisherKey(context.Background(), f.issuer(), f.key.Public().(ed25519.PublicKey), "bootstrap-vector", time.Now()); err != nil {
		t.Fatalf("enroll vector issuer key: %v", err)
	}
	meta := f.validMeta()
	meta.Signature = "Xp2Wo4lY3JcPXVlGQsVyKpvuPMlzniIB4Trg2Et_eKleb8Dq24l_D98TlvQ7JQf6BKassdIc6Yj0smvApKELBg"
	handler := f.handler(t)
	first := postPublish(t, handler, f.certificate, meta, minimalBundle(t))
	assertResponse(t, first, http.StatusOK, `{"hash":"`+string(minimalHash)+`","state":"pending","created":true}`)
	second := postPublish(t, handler, f.certificate, meta, minimalBundle(t))
	assertResponse(t, second, http.StatusOK, `{"hash":"`+string(minimalHash)+`","state":"pending","created":false}`)
}

func TestPublishRefuses(t *testing.T) {
	for _, kind := range []string{
		"unsigned", "bad base64", "padded signature", "embedded newline", "noncanonical trailing bits", "unknown key", "other issuer key", "revoked key",
		"signature over another name", "signature over another issuer", "signature over another hash",
		"signature over another tenant", "tenant signature used for platform", "platform signature used for tenant",
	} {
		t.Run(kind, func(t *testing.T) {
			f := newPublishFixture(t)
			meta := f.validMeta()
			switch kind {
			case "unsigned":
				meta.Signature = ""
			case "bad base64":
				meta.Signature = "not/base64!"
			case "padded signature":
				meta.Signature += "="
			case "embedded newline":
				meta.Signature = meta.Signature[:20] + "\n" + meta.Signature[20:]
			case "noncanonical trailing bits":
				meta.Signature = noncanonicalSignature(t, meta.Signature)
			case "unknown key":
				meta.PublisherKeyID = "pk_" + strings.Repeat("0", 32)
			case "other issuer key":
				other := domain.Issuer("https://b.example")
				if _, err := f.store.EnrollPublisherKey(context.Background(), other, f.key.Public().(ed25519.PublicKey), "bootstrap-other", time.Now()); err != nil {
					t.Fatal(err)
				}
				if err := f.store.RevokePublisherKey(context.Background(), f.issuer(), f.keyID, "bootstrap-revoke", time.Now()); err != nil {
					t.Fatal(err)
				}
			case "revoked key":
				if err := f.store.RevokePublisherKey(context.Background(), f.issuer(), f.keyID, "bootstrap-revoke", time.Now()); err != nil {
					t.Fatal(err)
				}
			case "signature over another name":
				meta.Signature = f.sign(tenantA, "org/invoice-readers", minimalHash)
			case "signature over another issuer":
				meta.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.key,
					registry.PublishMessage("https://b.example", tenantA, orgName, minimalHash)))
			case "signature over another hash":
				meta.Signature = f.sign(tenantA, orgName, domain.SkillHash("sha256:"+strings.Repeat("0", 64)))
			case "signature over another tenant":
				meta.Signature = f.sign("tenant-b", orgName, minimalHash)
			case "tenant signature used for platform":
				meta.Name, meta.Tenant = "platform/invoice-reader", ""
				meta.Signature = f.sign(tenantA, "platform/invoice-reader", minimalHash)
			case "platform signature used for tenant":
				meta.Signature = f.sign("", orgName, minimalHash)
			}
			response := postPublish(t, f.handler(t), f.certificate, meta, minimalBundle(t))
			assertResponse(t, response, http.StatusForbidden, `{"code":"signature_refused"}`)
			for _, issuer := range []domain.Issuer{"https://a.example", "https://b.example"} {
				if _, err := f.blobs.Get(context.Background(), blob.KeyFor(issuer, minimalHash)); !errors.Is(err, blob.ErrNotFound) {
					t.Errorf("refusal left a blob at %s: %v", issuer, err)
				}
				for _, tenant := range []domain.Tenant{"", tenantA, "tenant-b"} {
					versions, err := f.store.ListVersions(context.Background(), issuer, tenant, "")
					if err != nil || len(versions) != 0 {
						t.Errorf("refusal left versions at %s/%s: %d, %v", issuer, tenant, len(versions), err)
					}
				}
			}
		})
	}
}

func noncanonicalSignature(t *testing.T, signature string) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	if signature == "" {
		t.Fatal("cannot mutate an empty signature")
	}
	index := strings.IndexByte(alphabet, signature[len(signature)-1])
	if index < 0 || index&15 != 0 {
		t.Fatalf("test signature's final character is not canonical: index %d", index)
	}
	mutated := []byte(signature)
	mutated[len(mutated)-1] = alphabet[index^1]
	decodedOriginal, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil {
		t.Fatal(err)
	}
	decodedMutation, err := base64.RawURLEncoding.DecodeString(string(mutated))
	if err != nil || !bytes.Equal(decodedOriginal, decodedMutation) {
		t.Fatal("noncanonical fixture does not decode to identical signature bytes")
	}
	return string(mutated)
}

func TestPublishRefusedBundleReason(t *testing.T) {
	f := newPublishFixture(t)
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "contracts", "app-runtime-v1", "fixtures", "refused", "symlink.tar.gz"))
	if err != nil {
		t.Fatal(err)
	}
	response := postPublish(t, f.handler(t), f.certificate, f.validMeta(), raw)
	assertResponse(t, response, http.StatusBadRequest, `{"code":"bundle_refused","reason":"bad_entry_type"}`)
}

type testLabel struct {
	Level        string   `json:"level"`
	Compartments []string `json:"compartments"`
}

type testPolicy struct {
	MaxClassification  testLabel `json:"max_classification"`
	Tools              []string  `json:"tools"`
	RequiresLocalModel bool      `json:"requires_local_model"`
}

type testLocator struct {
	App    string `json:"app"`
	Tenant string `json:"tenant,omitempty"`
	Name   string `json:"name"`
	Hash   string `json:"hash"`
}

type testApproveRequest struct {
	testLocator
	Policy testPolicy `json:"policy"`
}

func publicPolicy() testPolicy {
	return testPolicy{MaxClassification: testLabel{Level: "public", Compartments: []string{}}, Tools: []string{}, RequiresLocalModel: false}
}

func approveVersion(t *testing.T, f *publishFixture, hash domain.SkillHash, policy testPolicy) testResponse {
	t.Helper()
	return postJSON(t, f.handler(t), f.certificate, approveEndpoint, testApproveRequest{
		testLocator: testLocator{App: "hdm", Tenant: string(tenantA), Name: string(orgName), Hash: string(hash)}, Policy: policy,
	})
}

func TestPublishIgnoresFrontMatterPolicy(t *testing.T) {
	f := newPublishFixture(t)
	approver := addSecondApprover(t, f)
	directory := t.TempDir()
	original, err := os.ReadFile(filepath.Join("..", "..", "docs", "contracts", "app-runtime-v1", "fixtures", "01-minimal", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	frontMatter := "---\nallowed-tools: [builtin/shell]\nmax_classification: restricted\nrequires_local_model: true\n---\n"
	// #nosec G703 -- directory is the test's own t.TempDir and the filename is constant.
	if err := os.WriteFile(filepath.Join(directory, "SKILL.md"), append([]byte(frontMatter), original...), 0o600); err != nil {
		t.Fatal(err)
	}
	data := apphosttest.Bundle(t, directory)
	meta, hash := f.signedMetaForBundle(t, orgName, tenantA, data)
	published := postPublish(t, f.handler(t), f.certificate, meta, data)
	if published.status != http.StatusOK {
		t.Fatalf("publish = %d %q", published.status, published.body)
	}
	version, err := f.store.GetVersion(context.Background(), f.issuer(), tenantA, orgName, hash)
	if err != nil {
		t.Fatal(err)
	}
	if version.Policy != nil {
		t.Fatalf("policy came from front matter or publish: %+v", version.Policy)
	}
	approved := approveVersionAs(t, f, approver, hash)
	if approved.status != http.StatusOK {
		t.Fatalf("approve = %d %q", approved.status, approved.body)
	}
	version, err = f.store.GetVersion(context.Background(), f.issuer(), tenantA, orgName, hash)
	if err != nil {
		t.Fatal(err)
	}
	if version.Policy == nil || version.Policy.MaxClassification.Level != domain.LevelPublic ||
		len(version.Policy.MaxClassification.Compartments) != 0 || len(version.Policy.Tools) != 0 || version.Policy.RequiresLocalModel {
		t.Errorf("stored policy = %+v, want the public, empty-tool request exactly", version.Policy)
	}
}

func seedPendingVersion(t *testing.T, f *publishFixture, name domain.QualifiedName, hash domain.SkillHash) domain.Version {
	t.Helper()
	version, created, err := f.store.CreateVersion(context.Background(), store.NewVersion{
		Issuer: f.issuer(), Tenant: tenantA, Name: name, Hash: hash, Description: "seeded",
		BlobKey: "bundles/v1/seed", SizeBytes: 1, PublisherKeyID: f.keyID, Signature: make([]byte, ed25519.SignatureSize),
		PublishedBy: "seed", PublishedAt: time.Now(),
	})
	if err != nil || !created {
		t.Fatalf("seed pending version: created %v, %v", created, err)
	}
	return version
}

func TestAuditRowsWritten(t *testing.T) {
	f := newPublishFixture(t)
	approver := addSecondApprover(t, f)
	handler := f.handler(t)
	for index, name := range []domain.QualifiedName{"org/audit-one", "org/audit-two"} {
		meta, hash := f.signedMetaForBundle(t, name, tenantA, minimalBundle(t))
		published := postPublish(t, handler, f.certificate, meta, minimalBundle(t))
		if published.status != http.StatusOK {
			t.Fatalf("publish %d = %d %q", index, published.status, published.body)
		}
		locator := testLocator{App: "hdm", Tenant: string(tenantA), Name: string(name), Hash: string(hash)}
		if index == 0 {
			if response := postJSON(t, handler, approver, approveEndpoint, testApproveRequest{testLocator: locator, Policy: publicPolicy()}); response.status != http.StatusOK {
				t.Fatalf("approve = %d %q", response.status, response.body)
			}
			if response := postJSON(t, handler, f.certificate, retireEndpoint, locator); response.status != http.StatusOK {
				t.Fatalf("retire = %d %q", response.status, response.body)
			}
		} else if response := postJSON(t, handler, f.certificate, rejectEndpoint, locator); response.status != http.StatusOK {
			t.Fatalf("reject = %d %q", response.status, response.body)
		}
	}
	stopBody := map[string]any{"app": "hdm", "tenant": string(tenantA), "name": "org/audit-one", "reason": "audit stop", "duration_seconds": 0}
	if response := postJSON(t, handler, f.certificate, stopEndpoint, stopBody); response.status != http.StatusOK {
		t.Fatalf("stop = %d %q", response.status, response.body)
	}
	resumeBody := map[string]any{"app": "hdm", "tenant": string(tenantA), "name": "org/audit-one"}
	if response := postJSON(t, handler, f.certificate, resumeEndpoint, resumeBody); response.status != http.StatusOK {
		t.Fatalf("resume = %d %q", response.status, response.body)
	}
	if response := postJSON(t, handler, f.certificate, enrollPath, map[string]string{"app": "hdm", "public_key": publisherPublicKey}); response.status != http.StatusOK {
		t.Fatalf("enroll = %d %q", response.status, response.body)
	}
	if response := postJSON(t, handler, f.certificate, revokePath, map[string]string{"app": "hdm", "key_id": string(f.keyID)}); response.status != http.StatusOK {
		t.Fatalf("revoke = %d %q", response.status, response.body)
	}

	entries, err := f.store.AdminAudit(context.Background(), f.issuer())
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, entry := range entries {
		if entry.Admin != "alice" && entry.Admin != "approver" {
			continue
		}
		actions = append(actions, entry.Action)
		if entry.Action == "approve" && (entry.Admin != "approver" || entry.SelfApprove) {
			t.Errorf("second-admin approval audit = %+v, want approver and self=false", entry)
		}
		if keyAction := strings.HasPrefix(entry.Action, "key_"); keyAction && entry.Tenant != "" {
			t.Errorf("%s audit tenant = %q, want empty", entry.Action, entry.Tenant)
		} else if !keyAction && entry.Tenant != tenantA {
			t.Errorf("%s audit tenant = %q, want %q", entry.Action, entry.Tenant, tenantA)
		}
	}
	want := []string{"publish", "approve", "retire", "publish", "reject", "stop", "resume", "key_enroll", "key_revoke"}
	if fmt.Sprint(actions) != fmt.Sprint(want) {
		t.Fatalf("HTTP mutation actions = %v, want %v", actions, want)
	}
	signature, err := base64.RawURLEncoding.DecodeString(f.sign(tenantA, "org/audit-one", minimalHash))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		raw, err := json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, signature) || strings.Contains(string(raw), base64.RawURLEncoding.EncodeToString(signature)) {
			t.Errorf("audit row contains signature bytes: %s", raw)
		}
	}
}

func TestPublishNeverLogsNameOrKey(t *testing.T) {
	for _, format := range []string{"json", "text"} {
		t.Run(format, func(t *testing.T) {
			f := newPublishFixture(t)
			var logs bytes.Buffer
			options := &slog.HandlerOptions{Level: slog.LevelDebug}
			if format == "json" {
				f.cfg.Logger = slog.New(slog.NewJSONHandler(&logs, options))
			} else {
				f.cfg.Logger = slog.New(slog.NewTextHandler(&logs, options))
			}
			meta := f.validMeta()
			meta.Name = "org/canary-zq7x"
			meta.Description = "description-canary-zq7x"
			meta.Signature = f.sign(tenantA, "org/canary-zq7x", minimalHash)
			response := postPublish(t, f.handler(t), f.certificate, meta, minimalBundle(t))
			if response.status != http.StatusOK {
				t.Fatalf("publish = %d %q", response.status, response.body)
			}
			if logs.Len() == 0 {
				t.Fatal("publish emitted no log to check")
			}
			for _, canary := range []string{"org/canary-zq7x", string(f.keyID), meta.Signature, meta.Description, string(f.issuer()), f.pin} {
				if strings.Contains(logs.String(), canary) {
					t.Errorf("%s log contains content canary %q: %s", format, canary, logs.String())
				}
			}
		})
	}
}
