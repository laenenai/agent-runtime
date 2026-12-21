// Command devissuer is the development app that issues run tokens, and the
// reference implementation for the user's real app (design §17a, option B).
//
// It signs the app objects (POST /settings, /message, /watch, /approval and
// /control). The run-token path (POST /token and the Ed25519 run-token key) is
// legacy: `artctl chat` still uses it for /get only, which has no app path.
//
// It listens on the loopback interface only, publishes its Ed25519 public key
// at /.well-known/jwks.json and mints one short-lived token per POST /token.
// The token's claims, lifetime and jti are exactly what the API gateway
// verifies; `artctl chat` is its client and `scripts/dev.sh` starts it.
//
// The private key lives in a file the operator can persist across restarts
// (build/dev/secrets/devissuer.key by default), is created 0600 and is never
// logged, printed or returned over HTTP. The server refuses to start on any
// interface but loopback: it hands out tokens without authenticating anyone, so
// reaching it must mean being on this machine.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/laenenai/agent-runtime/internal/agex"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/s3post"
	"github.com/laenenai/agent-runtime/internal/skillhash"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

const (
	// tokenTTL is the app's lifetime for one run token. The runtime refuses
	// anything longer than authn.MaxLifetime, so the reference implementation
	// stays at the limit and no further.
	tokenTTL = authn.MaxLifetime
	// grantTTL is the lifetime of one output grant. It spans the longest
	// sandbox lifetime, because the app cannot know when the agent decides to
	// export; S3 still enforces the exact expiry.
	grantTTL = 8 * time.Hour
	// maxGrantBytes is the largest export one development grant accepts.
	maxGrantBytes int64 = 100 << 20
	// maxRequestBytes bounds a token request before it is decoded.
	maxRequestBytes = 64 << 10
	// maxSkillFieldBytes bounds the opaque hash and URL of one skill.
	maxSkillFieldBytes = 4096
	// requestTimeout bounds how long one request may take to arrive.
	requestTimeout = 10 * time.Second
	// maxInputBytes bounds one file POST /input accepts; it matches the
	// runtime's default INPUT_MAX_BYTES.
	maxInputBytes int64 = 100 << 20
	// inputTTL is the lifetime of the presigned GET link POST /input returns.
	inputTTL = 15 * time.Minute
	// inputTimeout bounds one POST /input: the upload from the CLI and the
	// copy into the dev bucket together.
	inputTimeout = 5 * time.Minute
	// maxInputNameBytes bounds an input's file name, as the runtime does.
	maxInputNameBytes = 255
	// messageTTL is the contract's longest message-token lifetime (§2.7).
	messageTTL = 900 * time.Second
	// devSettingsVersion is the version POST /settings signs unless the caller
	// asks for another. A new thread starts at 1.
	devSettingsVersion = 1
	// devCeiling is the highest label a dev run may reach. Public inputs fit
	// under it.
	devCeilingLevel = "internal"
	// maxSettingsVersion is the contract's largest settings_version: 2^53 - 1.
	maxSettingsVersion = uint64(1)<<53 - 1
)

// deploymentRE is the contract's deployment-id shape (§2.2).
var deploymentRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// inputsDigestRE is the sha256 digest POST /message accepts for a message's
// canonical input manifest or messages digest.
var inputsDigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func main() {
	if err := serve(); err != nil {
		slog.Error("devissuer: exit", "error", err)
		os.Exit(1)
	}
}

// serve owns the signal context, so the deferred stop runs before main can
// exit.
func serve() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, configFromFlags(os.Args[1:]))
}

// config is what the server needs to start.
type config struct {
	// Addr is the listen address. It must be loopback.
	Addr string
	// Issuer is the iss every token carries, and the URL the app answers on.
	Issuer string
	// KeyFile is the PEM-encoded Ed25519 private key. It is created when it
	// does not exist and reused otherwise, so a restart does not invalidate
	// tokens the gateway has already cached keys for.
	KeyFile string
	// ES256KeyFile is the PEM-encoded P-256 private key that signs the objects
	// App signs: thread settings and message tokens. It is created 0600 when
	// absent and reused across restarts, so a thread App already created stays
	// verifiable.
	ES256KeyFile string
	// DeploymentID is the aud of every App-shaped object and the iss of every
	// runtime call token. The dev stack uses agent-runtime:dev.
	DeploymentID string
	// SkillsFrom is a comma-separated list of directories of skill folders.
	// When set, the issuer
	// advertises every skill in it with its canonical hash and a file:// URL,
	// so a development run exercises the signed-URL source without an app.
	SkillsFrom string
	// S3URL, S3Bucket, S3AccessKey and S3SecretKey describe the development
	// app's storage. POST /grant signs a POST policy for it; the values are
	// disposable placeholders from deploy/dev/compose.yaml.
	S3URL       string
	S3Bucket    string
	S3AccessKey string
	S3SecretKey string
}

// configFromFlags reads the command line.
func configFromFlags(args []string) config {
	fs := flag.NewFlagSet("devissuer", flag.ContinueOnError)
	cfg := config{}
	fs.StringVar(&cfg.Addr, "addr", "127.0.0.1:18095", "loopback address to listen on")
	fs.StringVar(&cfg.Issuer, "issuer", "http://127.0.0.1:18095", "public URL, used as the token's iss")
	fs.StringVar(&cfg.KeyFile, "key-file", filepath.Join("build", "dev", "secrets", "devissuer.key"),
		"Ed25519 private key file (created 0600 when absent)")
	fs.StringVar(&cfg.ES256KeyFile, "es256-key-file", filepath.Join("build", "dev", "secrets", "devissuer-es256.key"),
		"P-256 private key file for App-shaped objects (created 0600 when absent)")
	fs.StringVar(&cfg.DeploymentID, "deployment-id", "agent-runtime:dev",
		"deployment id every App-shaped object names as aud")
	fs.StringVar(&cfg.SkillsFrom, "skills-from", "",
		"comma-separated directories of skill folders to advertise (name, canonical hash and file:// URL)")
	fs.StringVar(&cfg.S3URL, "s3-url", "http://127.0.0.1:18333",
		"S3 endpoint POST /grant signs uploads for (development SeaweedFS)")
	fs.StringVar(&cfg.S3Bucket, "s3-bucket", "app-artifacts", "bucket POST /grant uploads into")
	fs.StringVar(&cfg.S3AccessKey, "s3-access-key", "dev-access", "development S3 access key")
	fs.StringVar(&cfg.S3SecretKey, "s3-secret-key", "dev-secret", "development S3 secret key")
	if err := fs.Parse(args); err != nil {
		// The flag set has already described the problem on stderr.
		os.Exit(2)
	}
	return cfg
}

// run serves until ctx is cancelled.
func run(ctx context.Context, cfg config) error {
	shutdownTelemetry, err := telemetry.Setup(ctx, telemetry.Config{
		Service:      "devissuer",
		Version:      os.Getenv("SERVICE_VERSION"),
		DeploymentID: cfg.DeploymentID,
	})
	if err != nil {
		return fmt.Errorf("devissuer: telemetry: %w", err)
	}
	defer func() { _ = shutdownTelemetry(context.WithoutCancel(ctx)) }()
	telemetry.InstallLogger("devissuer")

	dev, err := newDevIssuer(cfg)
	if err != nil {
		return err
	}
	defer dev.close()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Addr)
	if err != nil {
		return fmt.Errorf("devissuer: listen %s: %w", cfg.Addr, err)
	}
	if tcp, ok := ln.Addr().(*net.TCPAddr); !ok || !tcp.IP.IsLoopback() {
		_ = ln.Close()
		return fmt.Errorf("devissuer: refusing to listen on %s: the issuer binds the loopback interface only", cfg.Addr)
	}

	srv := &http.Server{
		Handler:           dev.handler(),
		ReadHeaderTimeout: requestTimeout,
		ReadTimeout:       requestTimeout,
		WriteTimeout:      requestTimeout,
		IdleTimeout:       time.Minute,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	slog.Info("devissuer: listening", "addr", ln.Addr().String(), "issuer", cfg.Issuer)

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("devissuer: serve: %w", err)
	case <-ctx.Done():
		// The signal context is already cancelled; shutdown gets its own
		// bounded window rather than the cancelled one.
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			_ = srv.Close()
			return fmt.Errorf("devissuer: shutdown: %w", err)
		}
		return nil
	}
}

// devIssuer holds the signing key and mints tokens.
type devIssuer struct {
	key    ed25519.PrivateKey
	kid    string
	issuer string
	// appKey signs the two objects App signs; appKid names it in the JWKS.
	appKey       *ecdsa.PrivateKey
	appKid       string
	deploymentID string
	// skills are the bundles --skills-from advertised. A token that names no
	// skills gets all of them; a token that names some gets its empty hash and
	// URL fields filled from this list.
	skills []authn.SkillRef
	// storage signs each run's POST policy. Its secret key is the dev
	// placeholder from compose, never logged.
	storage s3post.Config
	cleanup func()
}

// close removes the temporary bundle directory --skills-from created.
func (d *devIssuer) close() {
	if d.cleanup != nil {
		d.cleanup()
	}
}

// tokenRequest is the body of POST /token. It carries no credential: it is the
// dev stand-in for an authenticated user the app has already identified.
type tokenRequest struct {
	User   string           `json:"user"`
	Tenant string           `json:"tenant"`
	Space  string           `json:"space"`
	Thread string           `json:"thread"`
	Roles  []string         `json:"roles"`
	Skills []authn.SkillRef `json:"skills"`
}

// tokenResponse is what a caller receives. It never carries key material.
type tokenResponse struct {
	Token string `json:"token"`
	// JTI is the signed object's jti, for the objects App must refer to later:
	// a message token's jti is the run's mjti, which approvals and cancels name.
	JTI       string    `json:"jti,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
	ExpiresIn int       `json:"expires_in"`
}

// newDevIssuer loads or creates the signing key and validates the issuer URL.
func newDevIssuer(cfg config) (*devIssuer, error) {
	if cfg.S3URL == "" {
		cfg.S3URL = "http://127.0.0.1:18333"
	}
	if cfg.S3Bucket == "" {
		cfg.S3Bucket = "app-artifacts"
	}
	if cfg.S3AccessKey == "" {
		cfg.S3AccessKey = "dev-access"
	}
	if cfg.S3SecretKey == "" {
		cfg.S3SecretKey = "dev-secret"
	}
	u, err := url.Parse(cfg.Issuer)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("devissuer: issuer must be an http or https URL")
	}
	if !deploymentRE.MatchString(cfg.DeploymentID) {
		return nil, errors.New("devissuer: deployment id is invalid")
	}
	key, err := loadOrCreateKey(cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	kid, err := keyID(key.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	appKey, err := loadOrCreateES256Key(cfg.ES256KeyFile)
	if err != nil {
		return nil, err
	}
	appKid, err := keyID(&appKey.PublicKey)
	if err != nil {
		return nil, err
	}
	advertised, cleanup, err := loadAdvertisedSkills(cfg.SkillsFrom)
	if err != nil {
		return nil, err
	}
	return &devIssuer{
		key:          key,
		kid:          kid,
		issuer:       cfg.Issuer,
		appKey:       appKey,
		appKid:       appKid,
		deploymentID: cfg.DeploymentID,
		skills:       advertised,
		storage: s3post.Config{
			Endpoint:  cfg.S3URL,
			Bucket:    cfg.S3Bucket,
			AccessKey: cfg.S3AccessKey,
			SecretKey: cfg.S3SecretKey,
		},
		cleanup: cleanup,
	}, nil
}

// handler is the HTTP surface: the JWKS the gateway fetches, the token
// endpoints the CLI calls (legacy run token, settings, message, watch,
// approval and control), the output grant that points a run at the
// development app's storage, and the input upload that returns a presigned
// link to a file in that storage.
func (d *devIssuer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/jwks.json", d.serveJWKS)
	mux.HandleFunc("POST /token", d.serveToken)
	mux.HandleFunc("POST /settings", d.serveSettings)
	mux.HandleFunc("POST /message", d.serveMessage)
	mux.HandleFunc("POST /grant", d.serveGrant)
	mux.HandleFunc("POST /input", d.serveInput)
	mux.HandleFunc("POST /watch", d.serveWatch)
	mux.HandleFunc("POST /approval", d.serveApproval)
	mux.HandleFunc("POST /control", d.serveControl)
	return mux
}

// grantRequest asks for one run's storage grant.
type grantRequest struct {
	Thread string `json:"thread"`
}

// grantResponse is the presigned POST policy plus the age identity that opens
// what the runtime writes. The identity is a development convenience and is
// only ever served to loopback; it is never logged.
type grantResponse struct {
	URL       string            `json:"url"`
	Fields    map[string]string `json:"fields"`
	MaxBytes  int64             `json:"max_bytes"`
	Expires   time.Time         `json:"expires"`
	Recipient string            `json:"recipient"`
	Identity  string            `json:"identity"`
	Run       string            `json:"run"`
}

// serveGrant signs a POST policy under dev/<thread>/<run>/${filename}. The run
// segment is the app's run identifier, not the runtime's: the CLI needs a grant
// before SendMessage has returned one.
func (d *devIssuer) serveGrant(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	var req grantRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		badRequest(w, "request body must be JSON with thread")
		return
	}
	if !natsx.ValidID(req.Thread) {
		badRequest(w, "thread must be a valid identifier")
		return
	}
	runBytes := make([]byte, 8)
	if _, err := rand.Read(runBytes); err != nil {
		http.Error(w, "cannot sign a grant", http.StatusInternalServerError)
		return
	}
	run := hex.EncodeToString(runBytes)
	keyTemplate := "dev/" + req.Thread + "/" + run + "/${filename}"
	policy, err := s3post.Sign(d.storage, keyTemplate, maxGrantBytes, grantTTL, time.Now())
	if err != nil {
		http.Error(w, "cannot sign a grant", http.StatusInternalServerError)
		return
	}
	identity, err := agex.Generate()
	if err != nil {
		http.Error(w, "cannot generate an age key", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(grantResponse{
		URL:       policy.URL,
		Fields:    policy.Fields,
		MaxBytes:  maxGrantBytes,
		Expires:   policy.Expires,
		Recipient: agex.Recipient(identity),
		Identity:  identity.String(),
		Run:       run,
	}); err != nil {
		return
	}
}

// inputResponse is POST /input's answer. URL is a presigned GET link: a bearer
// credential the caller passes to SendMessage and never prints.
type inputResponse struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

// serveInput is the development app's side of an input file: it stores the
// request body in the dev bucket under inputs/<random>/<name> and answers with
// a presigned GET link valid for inputTTL and the body's SHA-256. The link is
// never logged.
func (d *devIssuer) serveInput(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if !validInputName(name) {
		badRequest(w, "name must be one plain file name")
		return
	}
	// The server's 10 s timeouts suit a token request, not a 100 MiB upload.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(inputTimeout))
	_ = rc.SetWriteDeadline(time.Now().Add(inputTimeout))
	ctx, cancel := context.WithTimeout(r.Context(), inputTimeout)
	defer cancel()

	r.Body = http.MaxBytesReader(w, r.Body, maxInputBytes)
	spool, err := os.CreateTemp("", "devissuer-input-")
	if err != nil {
		http.Error(w, "cannot store the input", http.StatusInternalServerError)
		return
	}
	defer func() {
		_ = spool.Close()
		_ = os.Remove(spool.Name())
	}()
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(spool, hash), r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "input is larger than 100 MiB", http.StatusRequestEntityTooLarge)
			return
		}
		badRequest(w, "cannot read the input")
		return
	}

	dirBytes := make([]byte, 8)
	if _, err := rand.Read(dirBytes); err != nil {
		http.Error(w, "cannot store the input", http.StatusInternalServerError)
		return
	}
	prefix := "inputs/" + hex.EncodeToString(dirBytes) + "/"
	key := prefix + name
	if err := d.putObject(ctx, prefix, key, name, spool, size); err != nil {
		http.Error(w, "cannot store the input in the dev bucket", http.StatusBadGateway)
		return
	}
	link, err := s3post.PresignGet(d.storage, key, inputTTL, time.Now())
	if err != nil {
		http.Error(w, "cannot presign the input", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(inputResponse{
		Name:   name,
		URL:    link,
		SHA256: hex.EncodeToString(hash.Sum(nil)),
	}); err != nil {
		return
	}
}

// putObject uploads size bytes of payload to key through a short-lived POST
// policy for prefix. The form streams: field headers, the payload and the
// closing boundary, with a computed Content-Length.
func (d *devIssuer) putObject(ctx context.Context, prefix, key, name string, payload *os.File, size int64) error {
	policy, err := s3post.Sign(d.storage, prefix+"${filename}", maxInputBytes, inputTimeout, time.Now())
	if err != nil {
		return fmt.Errorf("devissuer: sign the upload: %w", err)
	}
	var head bytes.Buffer
	form := multipart.NewWriter(&head)
	for field, value := range policy.Fields {
		if field == "key" {
			value = key
		}
		if err := form.WriteField(field, value); err != nil {
			return fmt.Errorf("devissuer: encode the form: %w", err)
		}
	}
	if _, err := form.CreateFormFile("file", name); err != nil {
		return fmt.Errorf("devissuer: encode the file part: %w", err)
	}
	tail := []byte("\r\n--" + form.Boundary() + "--\r\n")
	body := io.MultiReader(
		bytes.NewReader(head.Bytes()),
		io.NewSectionReader(payload, 0, size),
		bytes.NewReader(tail),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, policy.URL, body)
	if err != nil {
		return errors.New("devissuer: build the upload")
	}
	req.ContentLength = int64(head.Len()) + size + int64(len(tail))
	req.Header.Set("Content-Type", form.FormDataContentType())
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	res, err := client.Do(req)
	if err != nil {
		// Not wrapped: *url.Error carries the URL.
		return errors.New("devissuer: the dev bucket is unreachable")
	}
	defer func() { _ = res.Body.Close() }()
	_, _ = io.CopyN(io.Discard, res.Body, 4<<10)
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("devissuer: the dev bucket answered %d", res.StatusCode)
	}
	return nil
}

// validInputName accepts one plain path segment, the rule the runtime applies
// to an input's name.
func validInputName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > maxInputNameBytes {
		return false
	}
	if strings.ContainsAny(name, `/\`) {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] == 0x7f {
			return false
		}
	}
	return true
}

// serveJWKS publishes both public keys: the Ed25519 key that signs run tokens
// and the ES256 key that signs the objects App signs. The runtime tells them
// apart by kid and typ.
func (d *devIssuer) serveJWKS(w http.ResponseWriter, _ *http.Request) {
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{
			Key:       d.key.Public(),
			KeyID:     d.kid,
			Algorithm: string(jose.EdDSA),
			Use:       "sig",
		},
		{
			Key:       &d.appKey.PublicKey,
			KeyID:     d.appKid,
			Algorithm: string(jose.ES256),
			Use:       "sig",
		},
	}}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(set); err != nil {
		// The response is already underway; there is nothing to recover.
		return
	}
}

// serveToken mints one run token.
func (d *devIssuer) serveToken(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	var req tokenRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		badRequest(w, "request body must be JSON with user, tenant, space and thread")
		return
	}
	if err := req.validate(); err != nil {
		badRequest(w, err.Error())
		return
	}
	skills, err := d.advertisedFor(req.Skills)
	if err != nil {
		badRequest(w, err.Error())
		return
	}

	now := time.Now()
	expires := now.Add(tokenTTL)
	jti, err := newJTI()
	if err != nil {
		http.Error(w, "cannot mint a token", http.StatusInternalServerError)
		return
	}
	payload, err := json.Marshal(mintedClaims{
		Iss:    d.issuer,
		Sub:    req.User,
		Aud:    authn.Audience,
		Exp:    expires.Unix(),
		Nbf:    now.Unix(),
		Iat:    now.Unix(),
		JTI:    jti,
		Tenant: req.Tenant,
		Space:  req.Space,
		Thread: req.Thread,
		Roles:  req.Roles,
		Skills: skills,
	})
	if err != nil {
		http.Error(w, "cannot mint a token", http.StatusInternalServerError)
		return
	}
	raw, err := d.sign(payload)
	if err != nil {
		http.Error(w, "cannot mint a token", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(tokenResponse{
		Token:     raw,
		ExpiresAt: expires.UTC(),
		ExpiresIn: int(tokenTTL.Seconds()),
	}); err != nil {
		return
	}
}

// settingsRequest asks for one thread's first settings document. The dev
// issuer fills in the version, ceiling, limits and model policy; production
// App owns those values.
type settingsRequest struct {
	Thread          string            `json:"thread"`
	Tenant          string            `json:"tenant"`
	Space           string            `json:"space"`
	Owner           string            `json:"owner"`
	SettingsVersion uint64            `json:"settings_version"`
	Ctx             map[string]string `json:"ctx,omitempty"`
}

// settingsResponse carries the compact JWS CreateThread verifies and the
// version the caller must name in its message tokens.
type settingsResponse struct {
	Settings        string `json:"settings"`
	SettingsVersion uint64 `json:"settings_version"`
}

// devSettings is the wire form of the settings document, by contract name.
type devSettings struct {
	Iss                 string            `json:"iss"`
	Aud                 string            `json:"aud"`
	IAT                 int64             `json:"iat"`
	Thread              string            `json:"thread"`
	Tenant              string            `json:"tenant"`
	Space               string            `json:"space"`
	Owner               string            `json:"owner"`
	SettingsVersion     uint64            `json:"settings_version"`
	Ceiling             devLabel          `json:"ceiling"`
	Limits              devLimits         `json:"limits"`
	ApprovalWaitSeconds uint32            `json:"approval_wait_seconds"`
	ApprovalHoldSeconds uint32            `json:"approval_hold_seconds"`
	Ctx                 map[string]string `json:"ctx,omitempty"`
	ModelPolicy         devModelPolicy    `json:"model_policy"`
}

type devLabel struct {
	Level        string   `json:"level"`
	Compartments []string `json:"compartments"`
}

type devLimits struct {
	ModelCalls         uint32 `json:"model_calls"`
	Seconds            uint32 `json:"seconds"`
	MaxApprovalsPerRun uint32 `json:"max_approvals_per_run"`
	MaxRunSeconds      uint32 `json:"max_run_seconds"`
}

type devModelPolicy struct {
	AllowedClasses []string `json:"allowed_classes"`
	AllowedModels  []string `json:"allowed_models"`
}

// serveSettings signs one thread's first settings document. It is the dev
// issuer standing in for App; the runtime's CreateThread verifies it exactly as
// it verifies App's.
func (d *devIssuer) serveSettings(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	var req settingsRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		badRequest(w, "request body must be JSON with thread, tenant, space and owner")
		return
	}
	if !appauth.ValidThreadID(req.Thread) {
		badRequest(w, "thread must be a valid thread id")
		return
	}
	for _, id := range []struct{ name, value string }{
		{"tenant", req.Tenant}, {"space", req.Space}, {"owner", req.Owner},
	} {
		if !natsx.ValidID(id.value) {
			badRequest(w, id.name+" must be a valid identifier")
			return
		}
	}
	version := req.SettingsVersion
	if version == 0 {
		version = devSettingsVersion
	}
	if version > maxSettingsVersion {
		badRequest(w, "settings_version is out of range")
		return
	}

	payload, err := json.Marshal(devSettings{
		Iss:             d.issuer,
		Aud:             d.deploymentID,
		IAT:             time.Now().Unix(),
		Thread:          req.Thread,
		Tenant:          req.Tenant,
		Space:           req.Space,
		Owner:           req.Owner,
		SettingsVersion: version,
		Ceiling:         devLabel{Level: devCeilingLevel, Compartments: []string{}},
		Limits: devLimits{
			ModelCalls:         200,
			Seconds:            1800,
			MaxApprovalsPerRun: 10,
			MaxRunSeconds:      14400,
		},
		ApprovalWaitSeconds: 600,
		// The dev issuer entry has no signals or landing capability, so it cannot
		// hold an approval (design §12.1); a positive hold would be refused.
		ApprovalHoldSeconds: 0,
		Ctx:                 req.Ctx,
		ModelPolicy: devModelPolicy{
			AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
			AllowedModels:  []string{},
		},
	})
	if err != nil {
		http.Error(w, "cannot sign a settings document", http.StatusInternalServerError)
		return
	}
	raw, err := d.signApp("app-thread-settings+jwt", payload)
	if err != nil {
		http.Error(w, "cannot sign a settings document", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(settingsResponse{
		Settings:        raw,
		SettingsVersion: version,
	}); err != nil {
		return
	}
}

// messageRequest asks for one message token. Inputs is the canonical manifest
// digest the runtime recomputes from the message's files; it is absent when the
// message carries none. Messages is required: the digest of the messages the
// runtime's SendMessage will carry.
type messageRequest struct {
	User            string `json:"user"`
	Tenant          string `json:"tenant"`
	Space           string `json:"space"`
	Thread          string `json:"thread"`
	SettingsVersion uint64 `json:"settings_version"`
	Inputs          string `json:"inputs"`
	Messages        string `json:"messages"`
	Outputs         string `json:"outputs"`
}

// devMessage is the wire form of a message token.
type devMessage struct {
	Iss             string `json:"iss"`
	Aud             string `json:"aud"`
	Sub             string `json:"sub"`
	Tenant          string `json:"tenant"`
	Thread          string `json:"thread"`
	SettingsVersion uint64 `json:"settings_version"`
	Inputs          string `json:"inputs,omitempty"`
	Messages        string `json:"messages"`
	Outputs         string `json:"outputs,omitempty"`
	JTI             string `json:"jti"`
	IAT             int64  `json:"iat"`
	EXP             int64  `json:"exp"`
}

// serveMessage signs one message token for SendMessage. jti is fresh for every
// request, so the runtime's replay store accepts each token once.
func (d *devIssuer) serveMessage(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	var req messageRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		badRequest(w, "request body must be JSON with user, tenant, space, thread and settings_version")
		return
	}
	if !appauth.ValidThreadID(req.Thread) {
		badRequest(w, "thread must be a valid thread id")
		return
	}
	for _, id := range []struct{ name, value string }{
		{"user", req.User}, {"tenant", req.Tenant}, {"space", req.Space},
	} {
		if !natsx.ValidID(id.value) {
			badRequest(w, id.name+" must be a valid identifier")
			return
		}
	}
	if req.SettingsVersion == 0 || req.SettingsVersion > maxSettingsVersion {
		badRequest(w, "settings_version must be between 1 and 2^53-1")
		return
	}
	if req.Inputs != "" && !inputsDigestRE.MatchString(req.Inputs) {
		badRequest(w, "inputs must be a sha256 digest")
		return
	}
	if req.Messages == "" {
		badRequest(w, "messages is required")
		return
	}
	if !inputsDigestRE.MatchString(req.Messages) {
		badRequest(w, "messages must be a sha256 digest")
		return
	}
	if req.Outputs != "" && !inputsDigestRE.MatchString(req.Outputs) {
		badRequest(w, "outputs must be a sha256 digest")
		return
	}
	jti, err := newJTI()
	if err != nil {
		http.Error(w, "cannot mint a message token", http.StatusInternalServerError)
		return
	}
	now := time.Now()
	expires := now.Add(messageTTL)
	payload, err := json.Marshal(devMessage{
		Iss:             d.issuer,
		Aud:             d.deploymentID,
		Sub:             req.User,
		Tenant:          req.Tenant,
		Thread:          req.Thread,
		SettingsVersion: req.SettingsVersion,
		Inputs:          req.Inputs,
		Messages:        req.Messages,
		Outputs:         req.Outputs,
		JTI:             jti,
		IAT:             now.Unix(),
		EXP:             expires.Unix(),
	})
	if err != nil {
		http.Error(w, "cannot mint a message token", http.StatusInternalServerError)
		return
	}
	raw, err := d.signApp("app-message+jwt", payload)
	if err != nil {
		http.Error(w, "cannot mint a message token", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(tokenResponse{
		Token:     raw,
		JTI:       jti,
		ExpiresAt: expires.UTC(),
		ExpiresIn: int(messageTTL.Seconds()),
	}); err != nil {
		return
	}
}

// signApp produces a compact ES256 JWS with the contract's typ header. A
// settings document and a message token differ only by typ, so the runtime's
// verifier can never accept one as the other.
func (d *devIssuer) signApp(typ string, payload []byte) (string, error) {
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: d.appKey},
		(&jose.SignerOptions{}).
			WithType(jose.ContentType(typ)).
			WithHeader("kid", d.appKid),
	)
	if err != nil {
		return "", fmt.Errorf("devissuer: app signer: %w", err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("devissuer: sign app object: %w", err)
	}
	raw, err := signed.CompactSerialize()
	if err != nil {
		return "", fmt.Errorf("devissuer: serialize app object: %w", err)
	}
	return raw, nil
}

// advertisedFor returns the skills a token should carry. With --skills-from,
// an empty request gets every advertised skill; a request that names skills
// gets its empty hash and URL fields filled from the matching bundle.
func (d *devIssuer) advertisedFor(requested []authn.SkillRef) ([]authn.SkillRef, error) {
	if len(d.skills) == 0 {
		return requested, nil
	}
	if len(requested) == 0 {
		return append([]authn.SkillRef(nil), d.skills...), nil
	}
	known := make(map[string]authn.SkillRef, len(d.skills))
	for _, ref := range d.skills {
		known[ref.Name] = ref
	}
	out := append([]authn.SkillRef(nil), requested...)
	for i := range out {
		if out[i].Hash != "" && out[i].URL != "" {
			continue
		}
		advertised, ok := known[out[i].Name]
		if !ok {
			return nil, fmt.Errorf("devissuer: skill %q is not in --skills-from", out[i].Name)
		}
		if out[i].Hash == "" {
			out[i].Hash = advertised.Hash
		}
		if out[i].URL == "" {
			out[i].URL = advertised.URL
		}
	}
	return out, nil
}

// loadAdvertisedSkills packages every skill folder below the comma-separated
// directories in dirList and returns the reference a run token should carry.
// A skill name in two of the directories is an error naming both paths. The
// URL is a file:// URL, which the runtime only accepts when SKILL_URL_HOSTS
// contains "file"; development sets it. The temporary bundle directory is the
// returned cleanup function's to remove.
func loadAdvertisedSkills(dirList string) (refs []authn.SkillRef, cleanup func(), err error) {
	dirs := skills.ParseDirList(dirList)
	if len(dirs) == 0 {
		return nil, nil, nil
	}
	located, err := skills.FindSkillDirs(dirs)
	if err != nil {
		return nil, nil, fmt.Errorf("devissuer: read --skills-from: %w", err)
	}
	tmp, err := os.MkdirTemp("", "devissuer-skills-")
	if err != nil {
		return nil, nil, fmt.Errorf("devissuer: create bundle directory: %w", err)
	}
	cleanup = func() { _ = os.RemoveAll(tmp) }

	for _, found := range located {
		name, skillDir := found.Name, found.Path
		document, err := os.ReadFile(filepath.Join(skillDir, "SKILL.md")) // #nosec G304 -- the developer named the directory.
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("devissuer: read %s/SKILL.md: %w", name, err)
		}
		if _, err := skills.Parse(name, document); err != nil {
			cleanup()
			return nil, nil, err
		}

		fsys := os.DirFS(skillDir)
		hashed, err := skillhash.FromDir(fsys)
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		bundle := filepath.Join(tmp, name+".tar.gz")
		file, err := os.OpenFile(bundle, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // the path is the operator's --skills-from directory and a validated skill name.
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("devissuer: create bundle: %w", err)
		}
		writeErr := skills.WriteBundle(file, fsys)
		closeErr := file.Close()
		if writeErr != nil {
			cleanup()
			return nil, nil, writeErr
		}
		if closeErr != nil {
			cleanup()
			return nil, nil, fmt.Errorf("devissuer: close bundle: %w", closeErr)
		}
		refs = append(refs, authn.SkillRef{
			Name: name,
			Hash: hashed.Hash,
			URL:  (&url.URL{Scheme: "file", Path: bundle}).String(),
		})
	}
	return refs, cleanup, nil
}

// sign produces the compact JWS. EdDSA is the only algorithm the dev issuer
// uses; the gateway accepts it along with the app's ES256 and RS256.
func (d *devIssuer) sign(payload []byte) (string, error) {
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.EdDSA, Key: d.key},
		(&jose.SignerOptions{}).WithHeader("kid", d.kid),
	)
	if err != nil {
		return "", fmt.Errorf("devissuer: signer: %w", err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("devissuer: sign: %w", err)
	}
	raw, err := signed.CompactSerialize()
	if err != nil {
		return "", fmt.Errorf("devissuer: serialize: %w", err)
	}
	return raw, nil
}

// mintedClaims is the wire form of a run token.
type mintedClaims struct {
	Iss    string           `json:"iss"`
	Sub    string           `json:"sub"`
	Aud    string           `json:"aud"`
	Exp    int64            `json:"exp"`
	Nbf    int64            `json:"nbf"`
	Iat    int64            `json:"iat"`
	JTI    string           `json:"jti"`
	Tenant string           `json:"tenant"`
	Space  string           `json:"space"`
	Thread string           `json:"thread"`
	Label  string           `json:"label,omitempty"`
	Roles  []string         `json:"roles,omitempty"`
	Skills []authn.SkillRef `json:"skills,omitempty"`
}

// validate refuses a request whose identifiers the runtime could not carry. It
// names the field and never echoes the value: the value came from outside.
func (r tokenRequest) validate() error {
	for _, f := range []struct{ name, value string }{
		{"user", r.User},
		{"tenant", r.Tenant},
		{"space", r.Space},
		{"thread", r.Thread},
	} {
		if !natsx.ValidID(f.value) {
			return fmt.Errorf("%s: %w", f.name, natsx.ErrInvalidID)
		}
	}
	for _, role := range r.Roles {
		if !natsx.ValidID(role) {
			return fmt.Errorf("role: %w", natsx.ErrInvalidID)
		}
	}
	for _, skill := range r.Skills {
		if !natsx.ValidID(skill.Name) {
			return fmt.Errorf("skill name: %w", natsx.ErrInvalidID)
		}
		if len(skill.Hash) > maxSkillFieldBytes || len(skill.URL) > maxSkillFieldBytes {
			return errors.New("skill hash or url is longer than 4096 bytes")
		}
	}
	return nil
}

// badRequest answers a refused request with a short, content-free reason.
func badRequest(w http.ResponseWriter, reason string) {
	http.Error(w, reason, http.StatusBadRequest)
}

// loadOrCreateKey reads an Ed25519 private key from path, creating one when the
// file does not exist. The file is 0600 and its directory 0700.
func loadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		return generateKey()
	}
	data, err := os.ReadFile(path) // #nosec G304 -- the path is the operator's --key-file.
	switch {
	case err == nil:
		return parseKey(data)
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("devissuer: read key file: %w", err)
	}

	key, err := generateKey()
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("devissuer: encode key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("devissuer: create the key directory: %w", err)
	}
	// O_EXCL rather than a truncating write: a key that already exists is
	// never replaced, even if another process created it since the ReadFile.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- see loadOrCreateKey.
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			// Lost the creation race; use the winner's key.
			existing, readErr := os.ReadFile(path) // #nosec G304 -- see loadOrCreateKey.
			if readErr != nil {
				return nil, fmt.Errorf("devissuer: read the key file: %w", readErr)
			}
			return parseKey(existing)
		}
		return nil, fmt.Errorf("devissuer: create the key file: %w", err)
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if _, err := f.Write(block); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("devissuer: write the key file: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("devissuer: close the key file: %w", err)
	}
	return key, nil
}

// parseKey decodes a PEM PKCS#8 Ed25519 private key.
func parseKey(data []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("devissuer: key file is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("devissuer: parse key: %w", err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("devissuer: key file is not an Ed25519 private key")
	}
	return key, nil
}

// generateKey returns a fresh Ed25519 private key.
func generateKey() (ed25519.PrivateKey, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("devissuer: generate key: %w", err)
	}
	return key, nil
}

// loadOrCreateES256Key reads a P-256 private key from path, creating one when
// the file does not exist. The file is 0600 and its directory 0700.
func loadOrCreateES256Key(path string) (*ecdsa.PrivateKey, error) {
	if path == "" {
		return generateES256Key()
	}
	data, err := os.ReadFile(path) // #nosec G304 -- the path is the operator's --es256-key-file.
	switch {
	case err == nil:
		return parseES256Key(data)
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("devissuer: read ES256 key file: %w", err)
	}

	key, err := generateES256Key()
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("devissuer: encode ES256 key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("devissuer: create the ES256 key directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- see loadOrCreateES256Key.
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			existing, readErr := os.ReadFile(path) // #nosec G304 -- see loadOrCreateES256Key.
			if readErr != nil {
				return nil, fmt.Errorf("devissuer: read the ES256 key file: %w", readErr)
			}
			return parseES256Key(existing)
		}
		return nil, fmt.Errorf("devissuer: create the ES256 key file: %w", err)
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if _, err := f.Write(block); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("devissuer: write the ES256 key file: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("devissuer: close the ES256 key file: %w", err)
	}
	return key, nil
}

// parseES256Key decodes a PEM PKCS#8 P-256 private key.
func parseES256Key(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("devissuer: ES256 key file is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("devissuer: parse ES256 key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("devissuer: key file is not a P-256 private key")
	}
	return key, nil
}

// generateES256Key returns a fresh P-256 private key, the curve ES256 names.
func generateES256Key() (*ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("devissuer: generate ES256 key: %w", err)
	}
	return key, nil
}

// keyID is the RFC 7638 thumbprint of the public key, base64url encoded. It is
// public: it names the key a token was signed with, not the key.
func keyID(pub any) (string, error) {
	sum, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("devissuer: thumbprint: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(sum), nil
}

// newJTI returns a fresh token identifier.
func newJTI() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("devissuer: jti: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}
