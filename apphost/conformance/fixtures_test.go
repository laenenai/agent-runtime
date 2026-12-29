package conformance_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/laenenai/agent-runtime/apphost/apphosttest"
	"github.com/laenenai/agent-runtime/apphost/blob"
	"github.com/laenenai/agent-runtime/apphost/blob/memblob"
	"github.com/laenenai/agent-runtime/apphost/blob/s3blob"
	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/registry"
	"github.com/laenenai/agent-runtime/apphost/server"
	"github.com/laenenai/agent-runtime/apphost/store"
	"github.com/laenenai/agent-runtime/apphost/store/memstore"
	"github.com/laenenai/agent-runtime/apphost/store/postgres"
	"github.com/laenenai/agent-runtime/apphost/store/postgres/pgtest"
	skillsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/skills/v1"
	skillsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/skills/v1/v1connect"
	threadsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/threads/v1"
)

const (
	sharedTenant = "tenant-shared"
	sharedSub    = "subject-shared"
	sharedSpace  = "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	sharedThread = "thread-shared"
	sharedMJTI   = "mjti-shared"
	minimalHash  = "sha256:76fa5a5aa2d747e6b47dab38c428eaabc9e4848b647d9e67930f02cb90c2b273"
)

var labRoles = []config.Role{config.RolePublish, config.RoleApprove, config.RoleStop, config.RoleKeys}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type responseLog struct {
	mu     sync.Mutex
	bodies []string
}

func (l *responseLog) add(body []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.bodies = append(l.bodies, string(body))
}

func (l *responseLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.bodies, "\n")
}

type recordingTransport struct {
	base http.RoundTripper
	log  *responseLog
}

func (t recordingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := t.base.RoundTrip(request)
	if err != nil || response.StatusCode < 400 {
		return response, err
	}
	body, readErr := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if readErr != nil {
		return nil, fmt.Errorf("read refused response: %w", readErr)
	}
	t.log.add(body)
	response.Body = io.NopCloser(bytes.NewReader(body))
	return response, nil
}

type hostTransport struct {
	base http.RoundTripper
	host string
}

func (t hostTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	clone := request.Clone(request.Context())
	clone.Host = t.host
	return t.base.RoundTrip(clone)
}

type lab struct {
	t       *testing.T
	dir     string
	runtime *apphosttest.Runtime
	apps    map[string]config.App
	appPEM  map[string][]byte

	adminPEM      []byte
	adminCertFile string
	adminKeyFile  string
	adminCerts    map[string]tls.Certificate
	adminPins     map[string]string
	publisher     ed25519.PrivateKey
	publisherIDs  map[string]domain.PublisherKeyID
	responses     *responseLog
	appsFile      string
	adminsFile    string
	jwksURLSuffix string
}

type appConfigDocument struct {
	Apps []appConfigEntry `json:"apps"`
}

type appConfigEntry struct {
	Name           string               `json:"name"`
	Issuer         string               `json:"issuer"`
	TLSCertFile    string               `json:"tls_cert_file"`
	TLSKeyFile     string               `json:"tls_key_file"`
	SkillsAudience string               `json:"skills_audience"`
	Runtimes       []runtimeConfigEntry `json:"runtimes"`
}

type runtimeConfigEntry struct {
	DeploymentID string `json:"deployment_id"`
	JWKSURL      string `json:"jwks_url"`
}

type adminConfigDocument struct {
	Admins []adminConfigEntry `json:"admins"`
}

type adminConfigEntry struct {
	Name             string                   `json:"name"`
	ClientCertSHA256 string                   `json:"client_cert_sha256"`
	Grants           map[string][]config.Role `json:"grants"`
}

func newLab(t *testing.T, jwksURLSuffix string) *lab {
	t.Helper()
	l := &lab{
		t: t, dir: t.TempDir(), runtime: apphosttest.NewRuntime(t, "deployment-shared"),
		apps: map[string]config.App{}, appPEM: map[string][]byte{},
		adminCerts: map[string]tls.Certificate{}, adminPins: map[string]string{},
		publisherIDs: map[string]domain.PublisherKeyID{}, responses: &responseLog{},
		appsFile: filepath.Join(t.TempDir(), "apps.json"), adminsFile: filepath.Join(t.TempDir(), "admins.json"),
		jwksURLSuffix: jwksURLSuffix,
	}
	for _, spec := range []struct {
		name, host, audience string
	}{{"appa", "a.apphost.test", "skills-appa"}, {"appb", "b.apphost.test", "skills-appb"}} {
		certPEM, keyPEM, _ := apphosttest.NewCert(t, spec.host)
		certFile := writeFixtureFile(t, l.dir, spec.name+".crt", certPEM)
		keyFile := writeFixtureFile(t, l.dir, spec.name+".key", keyPEM)
		l.apps[spec.name] = config.App{
			Name: spec.name, Issuer: "https://" + spec.host, Host: spec.host,
			TLSCertFile: certFile, TLSKeyFile: keyFile, SkillsAudience: spec.audience,
			Runtimes: []config.Runtime{{DeploymentID: l.runtime.DeploymentID, JWKSURL: l.runtime.JWKSURL() + jwksURLSuffix}},
		}
		l.appPEM[spec.name] = certPEM
	}
	var adminKey []byte
	l.adminPEM, adminKey, _ = apphosttest.NewCert(t, "localhost")
	l.adminCertFile = writeFixtureFile(t, l.dir, "admin.crt", l.adminPEM)
	l.adminKeyFile = writeFixtureFile(t, l.dir, "admin.key", adminKey)
	for _, name := range []string{"operator", "a-only"} {
		certificate, pin := apphosttest.NewClientCert(t)
		l.adminCerts[name] = certificate
		l.adminPins[name] = pin
	}
	_, l.publisher, _ = ed25519.GenerateKey(rand.Reader)
	return l
}

func writeFixtureFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	// #nosec G703 -- path is a fixed filename below this test's t.TempDir.
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write test configuration: %v", err)
	}
	return path
}

func (l *lab) writeConfig(selected []string, includeBGrants bool) {
	l.t.Helper()
	appsDocument := appConfigDocument{Apps: make([]appConfigEntry, 0, len(selected))}
	known := make(map[string]bool, len(selected))
	for _, name := range selected {
		app := l.apps[name]
		known[name] = true
		entry := appConfigEntry{
			Name: app.Name, Issuer: app.Issuer, TLSCertFile: app.TLSCertFile, TLSKeyFile: app.TLSKeyFile,
			SkillsAudience: app.SkillsAudience,
		}
		for _, runtime := range app.Runtimes {
			entry.Runtimes = append(entry.Runtimes, runtimeConfigEntry(runtime))
		}
		appsDocument.Apps = append(appsDocument.Apps, entry)
	}
	writeJSONFixture(l.t, l.appsFile, appsDocument)

	operatorGrants := make(map[string][]config.Role, len(selected))
	for _, name := range selected {
		if name == "appb" && !includeBGrants {
			continue
		}
		operatorGrants[name] = append([]config.Role(nil), labRoles...)
	}
	if len(operatorGrants) == 0 {
		operatorGrants["appa"] = append([]config.Role(nil), labRoles...)
	}
	adminsDocument := adminConfigDocument{Admins: []adminConfigEntry{
		{Name: "operator", ClientCertSHA256: l.adminPins["operator"], Grants: operatorGrants},
	}}
	if known["appa"] {
		adminsDocument.Admins = append(adminsDocument.Admins, adminConfigEntry{
			Name: "a-only", ClientCertSHA256: l.adminPins["a-only"],
			Grants: map[string][]config.Role{"appa": append([]config.Role(nil), labRoles...)},
		})
	}
	writeJSONFixture(l.t, l.adminsFile, adminsDocument)
}

func (l *lab) keepRemovedBGrant() {
	l.t.Helper()
	data, err := os.ReadFile(l.adminsFile) // #nosec G304 -- the test's own admin fixture.
	if err != nil {
		l.t.Fatalf("read stale admin fixture: %v", err)
	}
	var document adminConfigDocument
	if err := json.Unmarshal(data, &document); err != nil {
		l.t.Fatalf("decode stale admin fixture: %v", err)
	}
	if len(document.Admins) == 0 {
		l.t.Fatal("stale admin fixture has no operator")
	}
	document.Admins[0].Grants["appb"] = append([]config.Role(nil), labRoles...)
	writeJSONFixture(l.t, l.adminsFile, document)
}

func writeJSONFixture(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal test configuration: %v", err)
	}
	// #nosec G703 -- path is the test's own apps/admins fixture path.
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write test configuration: %v", err)
	}
}

func (l *lab) validSettings() *config.Settings {
	return &config.Settings{
		AppsFile: l.appsFile, AdminsFile: l.adminsFile,
		Listen: "127.0.0.1:0", AdminListen: "127.0.0.1:0", HealthListen: "127.0.0.1:0",
		AdminTLSCertFile: l.adminCertFile, AdminTLSKeyFile: l.adminKeyFile,
		BlobBackend: "fs", BlobDir: filepath.Join(l.dir, "objects"),
		MaxConcurrentBundles: 4, RateLimitMaxKeys: 100_000, AllowSelfApprove: true, LogLevel: "debug",
	}
}

type startOptions struct {
	store            store.Store
	blobs            blob.Store
	logger           *slog.Logger
	rateLimitMaxKeys int
	maxBundles       int
	databaseURL      config.DSN
	s3               *s3blob.Config
}

type running struct {
	t       *testing.T
	lab     *lab
	addrs   server.Addrs
	cancel  context.CancelFunc
	done    chan error
	stopMu  sync.Mutex
	stopped bool
	stopErr error
}

func (l *lab) start(selected []string, includeBGrants bool, options startOptions) *running {
	l.t.Helper()
	l.writeConfig(selected, includeBGrants)
	if options.store == nil && options.databaseURL.Reveal() == "" {
		options.store = memstore.New()
	}
	if options.blobs == nil && options.s3 == nil {
		options.blobs = memblob.New()
	}
	if options.logger == nil {
		options.logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	if options.rateLimitMaxKeys == 0 {
		options.rateLimitMaxKeys = 100_000
	}
	if options.maxBundles == 0 {
		options.maxBundles = 4
	}
	settings := &config.Settings{
		AppsFile: l.appsFile, AdminsFile: l.adminsFile, DatabaseURL: options.databaseURL,
		Listen: "127.0.0.1:0", AdminListen: "127.0.0.1:0", HealthListen: "127.0.0.1:0",
		AdminTLSCertFile: l.adminCertFile, AdminTLSKeyFile: l.adminKeyFile,
		BlobBackend: "fs", BlobDir: filepath.Join(l.dir, "objects"),
		MaxConcurrentBundles: options.maxBundles, RateLimitMaxKeys: options.rateLimitMaxKeys,
		AllowSelfApprove: true, LogLevel: "debug",
	}
	if options.s3 != nil {
		settings.BlobBackend = "s3"
		settings.S3Endpoint = options.s3.Endpoint
		settings.S3Bucket = options.s3.Bucket
		settings.S3Region = options.s3.Region
		credentials := struct {
			AccessKeyID     string `json:"access_key_id"`
			SecretAccessKey string `json:"secret_access_key"`
		}{options.s3.Credentials.AccessKeyID(), options.s3.Credentials.SecretAccessKey()}
		settings.S3CredentialsFile = filepath.Join(l.dir, "s3-credentials.json")
		settings.S3Insecure = !options.s3.Secure
		writeJSONFixture(l.t, settings.S3CredentialsFile, credentials)
	}

	ctx, cancel := context.WithCancel(context.Background())
	r := &running{t: l.t, lab: l, cancel: cancel, done: make(chan error, 1)}
	ready := make(chan server.Addrs, 1)
	go func() {
		r.done <- server.RunWith(ctx, settings, options.logger, server.Overrides{
			Store: options.store, Blobs: options.blobs, JWKSClient: l.runtime.HTTPClient(), Now: time.Now,
		}, ready)
	}()
	select {
	case addrs := <-ready:
		r.addrs = addrs
	case err := <-r.done:
		cancel()
		l.t.Fatalf("RunWith start: %v", err)
	case <-time.After(30 * time.Second):
		cancel()
		l.t.Fatal("RunWith start did not become ready within 30s")
	}
	l.t.Cleanup(func() { _ = r.stop(15 * time.Second) })
	return r
}

func (r *running) stop(timeout time.Duration) error {
	r.stopMu.Lock()
	defer r.stopMu.Unlock()
	if r.stopped {
		return r.stopErr
	}
	r.stopped = true
	r.cancel()
	select {
	case r.stopErr = <-r.done:
	case <-time.After(timeout):
		r.stopErr = fmt.Errorf("RunWith did not stop within %s", timeout)
	}
	return r.stopErr
}

func certPool(t *testing.T, pemData []byte) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemData) {
		t.Fatal("append test certificate")
	}
	return pool
}

func (r *running) appClient(app string) *http.Client {
	r.t.Helper()
	transport := &http.Transport{TLSClientConfig: &tls.Config{ //nolint:gosec -- test clients require exactly TLS 1.3.
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		RootCAs: certPool(r.t, r.lab.appPEM[app]), ServerName: r.lab.apps[app].Host,
		NextProtos: []string{"http/1.1"},
	}}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: recordingTransport{
			base: hostTransport{base: transport, host: r.lab.apps[app].Host}, log: r.lab.responses,
		},
	}
}

func (r *running) adminClient(admin string) *http.Client {
	r.t.Helper()
	transport := &http.Transport{TLSClientConfig: &tls.Config{ //nolint:gosec -- test clients require exactly TLS 1.3 and a pinned client cert.
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		RootCAs: certPool(r.t, r.lab.adminPEM), ServerName: "localhost",
		Certificates: []tls.Certificate{r.lab.adminCerts[admin]}, NextProtos: []string{"http/1.1"},
	}}
	return &http.Client{Timeout: 30 * time.Second, Transport: recordingTransport{base: transport, log: r.lab.responses}}
}

func (r *running) rpc(app string) skillsconnect.SkillDeliveryClient {
	r.t.Helper()
	return skillsconnect.NewSkillDeliveryClient(r.appClient(app), "https://"+r.addrs.App)
}

func validRunState() *threadsv1.RunState {
	return &threadsv1.RunState{Label: &threadsv1.SensitivityLabel{Level: "public"}, Model: threadsv1.ModelClass_MODEL_CLASS_PUBLIC}
}

func (l *lab) token(app, scope, mjti string, mutate func(map[string]any)) string {
	l.t.Helper()
	return l.runtime.Mint(l.t, l.apps[app], scope, func(claims map[string]any) {
		claims["tenant"] = sharedTenant
		claims["sub"] = sharedSub
		claims["space"] = sharedSpace
		claims["thread"] = sharedThread
		claims["mjti"] = mjti
		if mutate != nil {
			mutate(claims)
		}
	})
}

func authorized(request any, token string) {
	switch value := request.(type) {
	case *connect.Request[skillsv1.GetSuggestedSkillsRequest]:
		value.Header().Set("Authorization", "Bearer "+token)
	case *connect.Request[skillsv1.GetStatusRequest]:
		value.Header().Set("Authorization", "Bearer "+token)
	case *connect.Request[skillsv1.SearchSkillsRequest]:
		value.Header().Set("Authorization", "Bearer "+token)
	}
}

func (r *running) suggestions(app, token string) (*skillsv1.GetSuggestedSkillsResponse, error) {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(r.t.Context(), 20*time.Second)
	defer cancel()
	request := connect.NewRequest(&skillsv1.GetSuggestedSkillsRequest{RunState: validRunState()})
	authorized(request, token)
	response, err := r.rpc(app).GetSuggestedSkills(ctx, request)
	if err != nil {
		return nil, err
	}
	return response.Msg, nil
}

func (r *running) status(app, token, name, hash string) (*skillsv1.GetStatusResponse, error) {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(r.t.Context(), 20*time.Second)
	defer cancel()
	request := connect.NewRequest(&skillsv1.GetStatusRequest{RunState: validRunState(), Skills: []*skillsv1.SkillRef{{Name: name, Hash: hash}}})
	authorized(request, token)
	response, err := r.rpc(app).GetStatus(ctx, request)
	if err != nil {
		return nil, err
	}
	return response.Msg, nil
}

func (r *running) search(app, token, query, pageToken string) (*skillsv1.SearchSkillsResponse, error) {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(r.t.Context(), 20*time.Second)
	defer cancel()
	request := connect.NewRequest(&skillsv1.SearchSkillsRequest{RunState: validRunState(), Query: query, PageToken: pageToken})
	authorized(request, token)
	response, err := r.rpc(app).SearchSkills(ctx, request)
	if err != nil {
		return nil, err
	}
	return response.Msg, nil
}

type wireResponse struct {
	status int
	header http.Header
	body   []byte
	tls    *tls.ConnectionState
}

func doRequest(t *testing.T, client *http.Client, request *http.Request) wireResponse {
	t.Helper()
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("HTTP request: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read HTTP response: %v", err)
	}
	return wireResponse{status: response.StatusCode, header: response.Header.Clone(), body: body, tls: response.TLS}
}

func requireWireStatus(t *testing.T, response wireResponse, want int) {
	t.Helper()
	if response.status != want {
		t.Fatalf("HTTP status = %d, want %d; body = %q", response.status, want, response.body)
	}
}

func (r *running) bundle(app, token, name, hash string) wireResponse {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(r.t.Context(), 25*time.Second)
	defer cancel()
	path := "/skills/v1/bundles/" + url.PathEscape(name) + "/" + url.PathEscape(hash)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+r.addrs.App+path, nil)
	if err != nil {
		r.t.Fatalf("build bundle request: %v", err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	return doRequest(r.t, r.appClient(app), request)
}

func (r *running) rawApp(app, method, path, token string) wireResponse {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(r.t.Context(), 20*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, method, "https://"+r.addrs.App+path, nil)
	if err != nil {
		r.t.Fatalf("build app request: %v", err)
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	return doRequest(r.t, r.appClient(app), request)
}

func (r *running) health(path string) wireResponse {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(r.t.Context(), 20*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+r.addrs.Health+path, nil)
	if err != nil {
		r.t.Fatalf("build health request: %v", err)
	}
	client := &http.Client{Timeout: 25 * time.Second, Transport: recordingTransport{base: http.DefaultTransport, log: r.lab.responses}}
	return doRequest(r.t, client, request)
}

func (r *running) admin(admin, path string, value any) wireResponse {
	r.t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		r.t.Fatalf("marshal admin request: %v", err)
	}
	return r.adminBody(admin, path, "application/json", body)
}

func (r *running) adminBody(admin, path, contentType string, body []byte) wireResponse {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(r.t.Context(), 25*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+r.addrs.Admin+path, bytes.NewReader(body))
	if err != nil {
		r.t.Fatalf("build admin request: %v", err)
	}
	request.Header.Set("Content-Type", contentType)
	return doRequest(r.t, r.adminClient(admin), request)
}

func (r *running) enrollPublisher(app string) domain.PublisherKeyID {
	r.t.Helper()
	public := r.lab.publisher.Public().(ed25519.PublicKey)
	response := r.admin("operator", "/admin/v1/publisher-keys/enroll", map[string]any{
		"app": app, "public_key": base64.RawURLEncoding.EncodeToString(public),
	})
	requireWireStatus(r.t, response, http.StatusOK)
	var body struct {
		KeyID domain.PublisherKeyID `json:"key_id"`
	}
	if err := json.Unmarshal(response.body, &body); err != nil {
		r.t.Fatalf("decode enrolled key: %v", err)
	}
	r.lab.publisherIDs[app] = body.KeyID
	return body.KeyID
}

type publishMetadata struct {
	App            string   `json:"app"`
	Tenant         string   `json:"tenant,omitempty"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	Tags           []string `json:"tags"`
	PublisherKeyID string   `json:"publisher_key_id"`
	Signature      string   `json:"signature"`
}

func multipartPublish(t *testing.T, metadata publishMetadata, bundle []byte) ([]byte, string) {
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
	encoded, err := json.Marshal(metadata)
	if err != nil {
		t.Fatalf("marshal publish metadata: %v", err)
	}
	if _, err := metaPart.Write(encoded); err != nil {
		t.Fatalf("write metadata: %v", err)
	}
	bundleHeader := textproto.MIMEHeader{}
	bundleHeader.Set("Content-Disposition", `form-data; name="bundle"`)
	bundleHeader.Set("Content-Type", "application/gzip")
	bundlePart, err := writer.CreatePart(bundleHeader)
	if err != nil {
		t.Fatalf("create bundle part: %v", err)
	}
	if _, err := bundlePart.Write(bundle); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}
	return body.Bytes(), writer.FormDataContentType()
}

func (r *running) publish(admin, app, name, description, hash string, bundle []byte) wireResponse {
	r.t.Helper()
	keyID, ok := r.lab.publisherIDs[app]
	if !ok {
		keyID = r.enrollPublisher(app)
	}
	signature := base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if hash != "" {
		signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(r.lab.publisher, registry.PublishMessage(
			domain.Issuer(r.lab.apps[app].Issuer), sharedTenant, domain.QualifiedName(name), domain.SkillHash(hash))))
	}
	metadata := publishMetadata{
		App: app, Tenant: sharedTenant, Name: name, Description: description, Tags: []string{"conformance"},
		PublisherKeyID: string(keyID), Signature: signature,
	}
	body, contentType := multipartPublish(r.t, metadata, bundle)
	return r.adminBody(admin, "/admin/v1/publish", contentType, body)
}

func (r *running) approve(admin, app, name, hash string, tools []string, localOnly bool) wireResponse {
	r.t.Helper()
	return r.admin(admin, "/admin/v1/approve", map[string]any{
		"app": app, "tenant": sharedTenant, "name": name, "hash": hash,
		"policy": map[string]any{
			"max_classification": map[string]any{"level": "restricted", "compartments": []string{}},
			"tools":              tools, "requires_local_model": localOnly,
		},
	})
}

func (r *running) stopSkill(admin, app, name, hash string) wireResponse {
	r.t.Helper()
	return r.admin(admin, "/admin/v1/stop", map[string]any{
		"app": app, "tenant": sharedTenant, "name": name, "hash": hash,
		"reason": "conformance stop", "duration_seconds": 0,
	})
}

type publishedSkill struct {
	name, hash string
	bundle     []byte
}

func minimalBundle(t *testing.T) []byte {
	t.Helper()
	return apphosttest.Bundle(t, filepath.Join(contractFixtures(t), "01-minimal"))
}

func contractFixtures(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("..", "..", "docs", "contracts", "app-runtime-v1", "fixtures"))
	if err != nil {
		t.Fatalf("resolve contract fixtures: %v", err)
	}
	return path
}

func (r *running) seedSkill(app, name, description string, tools []string, localOnly bool) publishedSkill {
	r.t.Helper()
	bundle := minimalBundle(r.t)
	response := r.publish("operator", app, name, description, minimalHash, bundle)
	requireWireStatus(r.t, response, http.StatusOK)
	var published struct {
		Hash string `json:"hash"`
	}
	if err := json.Unmarshal(response.body, &published); err != nil {
		r.t.Fatalf("decode publish response: %v", err)
	}
	requireWireStatus(r.t, r.approve("operator", app, name, published.Hash, tools, localOnly), http.StatusOK)
	return publishedSkill{name: name, hash: published.Hash, bundle: bundle}
}

func runE2EFlow(t *testing.T, r *running) {
	t.Helper()
	requireWireStatus(t, r.health("/readyz"), http.StatusOK)
	skill := r.seedSkill("appa", "org/e2e", "end to end skill", []string{"builtin/approved"}, false)
	token := r.lab.token("appa", "skills.status", sharedMJTI, nil)
	suggestions, err := r.suggestions("appa", token)
	if err != nil || len(suggestions.Skills) != 1 || suggestions.Skills[0].Skill.Name != skill.name {
		t.Fatalf("suggestions = %v, %v", suggestions, err)
	}
	status, err := r.status("appa", token, skill.name, skill.hash)
	if err != nil || len(status.Skills) != 1 || status.Skills[0].State != skillsv1.SkillState_STATE_ACTIVE {
		t.Fatalf("status = %v, %v", status, err)
	}
	searchToken := r.lab.token("appa", "skills.search", sharedMJTI, nil)
	matches, err := r.search("appa", searchToken, "end", "")
	if err != nil || len(matches.Hits) != 1 || matches.Hits[0].Skill.Name != skill.name {
		t.Fatalf("search = %v, %v", matches, err)
	}
	fetchToken := r.lab.token("appa", "skills.fetch", sharedMJTI, nil)
	bundle := r.bundle("appa", fetchToken, skill.name, skill.hash)
	requireWireStatus(t, bundle, http.StatusOK)
	if bundle.tls == nil || bundle.tls.Version != tls.VersionTLS13 {
		t.Fatalf("bundle TLS = %v, want TLS 1.3", bundle.tls)
	}
	if !bytes.Equal(bundle.body, skill.bundle) {
		t.Fatal("bundle body differs from the published bytes")
	}
	requireWireStatus(t, r.stopSkill("operator", "appa", skill.name, skill.hash), http.StatusOK)
	status, err = r.status("appa", token, skill.name, skill.hash)
	if err != nil || len(status.Skills) != 1 || status.Skills[0].State != skillsv1.SkillState_STATE_STOPPED {
		t.Fatalf("stopped status = %v, %v", status, err)
	}
	requireWireStatus(t, r.bundle("appa", fetchToken, skill.name, skill.hash), http.StatusForbidden)
}

func forEachStore(t *testing.T, test func(*testing.T, store.Store)) {
	t.Helper()
	t.Run("memstore", func(t *testing.T) { test(t, memstore.New()) })
	t.Run("postgres", func(t *testing.T) {
		test(t, openPostgres(t))
	})
}

func openPostgres(t *testing.T) *postgres.Store {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	registryStore, err := postgres.Open(ctx, postgres.Config{DSN: pgtest.New(t)})
	if err != nil {
		t.Fatalf("open Postgres: %v", err)
	}
	t.Cleanup(registryStore.Close)
	return registryStore
}

func makeOversizedGzip(t *testing.T) []byte {
	t.Helper()
	random := make([]byte, blob.MaxBundleBytes+1024)
	if _, err := rand.Read(random); err != nil {
		t.Fatalf("generate incompressible fixture: %v", err)
	}
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(random); err != nil {
		t.Fatalf("compress oversized fixture: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close oversized fixture: %v", err)
	}
	if compressed.Len() <= blob.MaxBundleBytes {
		t.Fatalf("compressed fixture = %d bytes, want over %d", compressed.Len(), blob.MaxBundleBytes)
	}
	return compressed.Bytes()
}

const (
	seaweedImage = "chrislusf/seaweedfs:4.57"
	devAccessKey = "dev-access"
	devSecretKey = "dev-secret"
	devRegion    = "us-east-1"
)

func newSeaweedConfig(t *testing.T) s3blob.Config {
	t.Helper()
	if testing.Short() {
		t.Skip("Postgres and SeaweedFS end-to-end test requires containers")
	}
	testcontainers.SkipIfProviderIsNotHealthy(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	identity := fmt.Sprintf(`{"identities":[{"name":"dev","credentials":[{"accessKey":%q,"secretKey":%q}],"actions":["Admin","Read","Write","List","Tagging"]}]}`, devAccessKey, devSecretKey)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image: seaweedImage, ExposedPorts: []string{"8333/tcp"},
			Cmd:        []string{"server", "-s3", "-s3.config=/etc/seaweedfs/s3.json", "-dir=/data"},
			Files:      []testcontainers.ContainerFile{{Reader: strings.NewReader(identity), ContainerFilePath: "/etc/seaweedfs/s3.json", FileMode: 0o444}},
			WaitingFor: wait.ForListeningPort("8333/tcp").WithStartupTimeout(2 * time.Minute),
		}, Started: true,
	})
	if err != nil {
		t.Fatalf("start SeaweedFS: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer stopCancel()
		if err := container.Terminate(stopCtx); err != nil {
			t.Errorf("stop SeaweedFS: %v", err)
		}
	})
	host, err := container.Host(ctx)
	if err != nil {
		t.Fatalf("SeaweedFS host: %v", err)
	}
	port, err := container.MappedPort(ctx, "8333/tcp")
	if err != nil {
		t.Fatalf("SeaweedFS port: %v", err)
	}
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatalf("bucket entropy: %v", err)
	}
	bucket := "apphost-r1-" + hex.EncodeToString(suffix[:])
	client, err := minio.New(host+":"+port.Port(), &minio.Options{
		Creds: credentials.NewStaticV4(devAccessKey, devSecretKey, ""), Secure: false, Region: devRegion,
	})
	if err != nil {
		t.Fatalf("SeaweedFS client: %v", err)
	}
	if err := client.MakeBucket(ctx, bucket, minio.MakeBucketOptions{Region: devRegion}); err != nil {
		t.Fatalf("create SeaweedFS bucket: %v", err)
	}
	return s3blob.Config{
		Endpoint: host + ":" + port.Port(), Bucket: bucket, Region: devRegion,
		Credentials: config.NewS3Credentials(devAccessKey, devSecretKey), Secure: false,
	}
}

func TestPublishFixtures(t *testing.T) {
	lab := newLab(t, "")
	running := lab.start([]string{"appa"}, true, startOptions{})
	running.enrollPublisher("appa")
	data, err := os.ReadFile(filepath.Join(contractFixtures(t), "expected.json")) // #nosec G304 -- fixed contract fixture index.
	if err != nil {
		t.Fatalf("read expected fixture index: %v", err)
	}
	var document struct {
		Fixtures []struct {
			Path      string `json:"path"`
			Generated bool   `json:"generated"`
			Expect    struct {
				Hash    string `json:"hash"`
				Refused string `json:"refused"`
			} `json:"expect"`
		} `json:"fixtures"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatalf("decode expected fixture index: %v", err)
	}
	if len(document.Fixtures) != 50 {
		t.Fatalf("fixture count = %d, want 50", len(document.Fixtures))
	}
	for index, fixture := range document.Fixtures {
		id := fmt.Sprintf("SH-%d", index+1)
		t.Run(id, func(t *testing.T) {
			var bundle []byte
			switch {
			case fixture.Generated:
				bundle = makeOversizedGzip(t)
			case strings.HasSuffix(fixture.Path, "/"):
				bundle = apphosttest.Bundle(t, filepath.Join(contractFixtures(t), filepath.FromSlash(strings.TrimSuffix(fixture.Path, "/"))))
			default:
				bundle, err = os.ReadFile(filepath.Join(contractFixtures(t), filepath.FromSlash(fixture.Path))) // #nosec G304 -- fixture path comes from the committed contract index.
				if err != nil {
					t.Fatalf("read fixture: %v", err)
				}
			}
			name := fmt.Sprintf("org/sh-%02d", index+1)
			response := running.publish("operator", "appa", name, "skill hash fixture", fixture.Expect.Hash, bundle)
			if fixture.Expect.Refused != "" {
				requireWireStatus(t, response, http.StatusBadRequest)
				var refusal struct {
					Code   string `json:"code"`
					Reason string `json:"reason"`
				}
				if err := json.Unmarshal(response.body, &refusal); err != nil {
					t.Fatalf("decode fixture refusal: %v", err)
				}
				if refusal.Code != "bundle_refused" || refusal.Reason != fixture.Expect.Refused {
					t.Fatalf("refusal = %q, want bundle_refused/%s", response.body, fixture.Expect.Refused)
				}
				return
			}
			requireWireStatus(t, response, http.StatusOK)
			var accepted struct {
				Hash    string `json:"hash"`
				State   string `json:"state"`
				Created bool   `json:"created"`
			}
			if err := json.Unmarshal(response.body, &accepted); err != nil {
				t.Fatalf("decode accepted fixture: %v", err)
			}
			if accepted.Hash != fixture.Expect.Hash || accepted.State != "pending" || !accepted.Created {
				t.Fatalf("accepted response = %q, want hash %s, pending, created", response.body, fixture.Expect.Hash)
			}
		})
	}
}
