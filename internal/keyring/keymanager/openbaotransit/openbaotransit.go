// Package openbaotransit is the OpenBao transit adapter: the recommended
// production key manager, in which the root key never exists in this
// process's address space at all. The application sends a DEK to be wrapped
// and receives it back wrapped; when an audit device is configured, the
// request lands in OpenBao's audit log. Rotation is a server-side operation,
// and destroying a key is enforced by something outside the application
// holding it (CAS design §8.3). OpenBao 2.2.x is the tested server; the
// ciphertext prefix reader also accepts Vault's spelling, but Vault has not
// been tested as a server matrix.
//
// Transit is a plain JSON HTTP API, so this package speaks it with the
// standard library's net/http and no SDK. That is a deliberate choice and
// not an omission: an SDK for a service whose whole surface here is six
// endpoints would add a dependency tree — and a second opinion about
// retries, timeouts and error shapes — to a module whose job is to be
// boring.
//
// # Endpoint mapping
//
//	WrapDEK      -> POST <mount>/encrypt/<key>
//	GenerateDEK  -> POST <mount>/datakey/plaintext/<key>
//	UnwrapDEK    -> POST <mount>/decrypt/<key>
//	RewrapDEK    -> POST <mount>/rewrap/<key>
//	RotateKEK    -> POST <mount>/keys/<key>/rotate
//	DestroyKEK   -> POST <mount>/keys/<key>/config, then DELETE <mount>/keys/<key>
//
// GenerateDEK is one of the two endpoints this adapter exists to have:
// datakey/plaintext generates the DEK inside OpenBao, from OpenBao's
// entropy, and returns the plaintext and the ciphertext in one response.
// RewrapDEK is the other: transit's rewrap never returns plaintext, so a
// lazy rotation sweep can be given a token with rewrap and no decrypt
// capability and the DEKs it migrates never enter the process running it.
// Those two properties are why the port carries both methods rather than
// leaving callers to compose them out of the others.
//
// # Keys are derived, and the key id is the derivation context
//
// Every KEK this adapter creates is an aes256-gcm96 key with derivation
// enabled, and every request carries the DEK record's key id as transit's
// "context". Transit derives the request's actual encryption key from the
// key version and that context, so a wrapped DEK is cryptographically bound
// to the key id it was created for: a record lifted out of one row and
// stored in another fails to decrypt instead of yielding a usable key for
// content it does not belong to. It is the same binding the local adapter
// gets from additional authenticated data, obtained from the one mechanism
// transit offers for it.
//
// # Key names, and why the mount belongs to this adapter
//
// A KEK id does not become a transit key name unchanged. The adapter owns
// two disjoint name spaces inside its mount:
//
//	KeyNamePrefix       + <KEK id>  the key that wraps DEKs
//	TombstoneNamePrefix + <KEK id>  the destruction record, see DestroyKEK
//
// Prefixing both is what keeps them disjoint: a caller whose KEK id happens
// to be "destroyed-kek-x" gets the key "kek-destroyed-kek-x" and so cannot
// forge a tombstone for the KEK "x". The consequence is that the mount is
// this adapter's own, not one shared with keys an operator manages by hand.
//
// # Token policy
//
// The token needs, within the mount: update on encrypt/*,
// datakey/plaintext/*, decrypt/*, rewrap/*, keys/*/rotate and keys/*/config;
// read and create on keys/*; and delete on keys/* for DestroyKEK. A rotation
// sweep is the one caller that needs less: update on rewrap/* and read on
// keys/* is enough for RewrapDEK, with no decrypt capability anywhere.
//
// # Errors
//
// Transit reports almost everything as a 400 with a message, so this adapter
// reads messages rather than statuses — and callers see neither: a missing
// key is domain.ErrKEKNotFound, a destroyed one is domain.ErrKEKDestroyed,
// and every ciphertext that does not authenticate (wrong key, wrong
// derivation context, tampered or truncated bytes, a version the key's policy
// no longer permits) is the one deliberately uninformative
// domain.ErrUnwrapFailed. No error returned by this package contains the
// token or key material.
package openbaotransit

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/laenenai/agent-runtime/internal/keyring/internal/domain"
	"github.com/laenenai/agent-runtime/internal/keyring/keymanager"
)

// DefaultMountPath is the path transit is mounted at when Config.MountPath is
// empty, and is OpenBao's own default.
const DefaultMountPath = "transit"

// KeyNamePrefix and TombstoneNamePrefix are prepended to a KEK id to form the
// two transit key names this adapter uses for it. See the package doc comment
// for why both are prefixed rather than only one.
const (
	KeyNamePrefix       = "kek-"
	TombstoneNamePrefix = "destroyed-kek-"
)

// DefaultTimeout bounds a single transit request when Config.HTTPClient is not
// supplied. A key manager that hangs forever on a half-open connection takes
// every request that needs a key with it, so there is a timeout by default
// rather than only when a caller remembers a context deadline.
const DefaultTimeout = 30 * time.Second

// transitKeyType is the key type every KEK is created as. It supports both
// encryption and derivation, which this adapter requires: see the package doc
// comment on the key id being the derivation context.
const transitKeyType = "aes256-gcm96"

// maxResponseBytes bounds how much of a response this adapter reads. Every
// response it expects is a few hundred bytes; the limit is what stops a
// misconfigured address pointing at something that streams.
const (
	maxResponseBytes     = 1 << 20
	maxErrorMessageBytes = 512
)

// ciphertextPrefixes are the leading field a transit ciphertext may carry
// ("vault:v1:…"). OpenBao still emits Vault's; both are accepted so that a
// record written against one server is readable against the other, which is
// the same wire compatibility that lets one adapter serve both.
var ciphertextPrefixes = []string{"vault", "bao"}

// Config configures the OpenBao transit adapter.
type Config struct {
	// Address is the base URL of the OpenBao (or Vault) server, for example
	// "https://openbao.internal:8200".
	Address string

	// Token authenticates this process to OpenBao. It is a secret: it must
	// never be logged, and it never appears in an error returned by this
	// package. Config redacts it in its own String and LogValue, so logging
	// the configuration — the obvious way for it to escape — does not leak
	// it.
	Token string

	// MountPath is the path the transit engine is mounted at, without
	// leading or trailing slashes. Empty means DefaultMountPath. A nested
	// mount ("platform/transit") is allowed.
	MountPath string

	// AllowInsecureHTTP permits a plain http:// address for a non-loopback
	// host. It is false by default because the token and plaintext DEKs
	// travel in request headers/bodies. Loopback HTTP is always allowed for
	// local development and tests. Do not enable this across an untrusted
	// network.
	AllowInsecureHTTP bool

	// HTTPClient, when set, is used for every request, so a deployment can
	// supply its own TLS configuration, proxy, connection pooling or
	// timeout. Nil means a client with DefaultTimeout. The adapter clones
	// the client and replaces CheckRedirect so a redirect cannot forward
	// the X-Vault-Token header or a plaintext DEK to another origin.
	HTTPClient *http.Client

	// Retry controls bounded retries for transport errors, 429 and 5xx
	// responses. The zero value uses DefaultRetryPolicy; set MaxAttempts
	// to 1 to disable automatic retries. RotateKEK is never retried
	// automatically because a lost response may have created a version.
	Retry RetryPolicy

	// Logger, when set, receives lifecycle events. It never receives the
	// token, key material or request bodies.
	Logger *slog.Logger
}

// RetryPolicy bounds automatic retries. MaxAttempts counts the first
// attempt; 1 means no retries.
type RetryPolicy struct {
	MaxAttempts    int
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
}

// DefaultRetryPolicy is used when Config.Retry is the zero value.
var DefaultRetryPolicy = RetryPolicy{
	MaxAttempts:    3,
	InitialBackoff: 100 * time.Millisecond,
	MaxBackoff:     2 * time.Second,
}

func (p RetryPolicy) normalized() RetryPolicy {
	if p.MaxAttempts < 1 {
		p.MaxAttempts = DefaultRetryPolicy.MaxAttempts
	}
	if p.InitialBackoff <= 0 {
		p.InitialBackoff = DefaultRetryPolicy.InitialBackoff
	}
	if p.MaxBackoff < p.InitialBackoff {
		p.MaxBackoff = p.InitialBackoff
	}
	return p
}

// String renders the configuration with the token redacted.
func (c Config) String() string {
	return fmt.Sprintf("openbaotransit.Config{Address: %q, Token: %s, MountPath: %q, AllowInsecureHTTP: %t}",
		c.Address, domain.Redacted, c.MountPath, c.AllowInsecureHTTP)
}

// Format implements fmt.Formatter. String and LogValue were not enough on
// their own: fmt consults Stringer for %v, %s, %q, %x and %X and for no
// other verb, so %#v, %d and %c reflected this struct and printed Token in
// full. fmt.Formatter is the only interface consulted for every verb. See
// CONVENTIONS.md's "Rendering a secret".
func (c Config) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// MarshalJSON renders the same redacted summary as a JSON string. Token is an
// exported field, so encoding/json reached it directly and emitted the
// OpenBao token verbatim — and slog's JSONHandler, which marshals a
// non-LogValuer attribute with encoding/json, did the same.
func (c Config) MarshalJSON() ([]byte, error) { return json.Marshal(c.String()) }

// MarshalXML renders a redacted configuration. encoding/xml consults neither
// String nor MarshalJSON, so without this method it would reach Token through
// its exported field.
func (c Config) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	redacted := struct {
		Address           string `xml:"Address"`
		Token             string `xml:"Token"`
		MountPath         string `xml:"MountPath"`
		AllowInsecureHTTP bool   `xml:"AllowInsecureHTTP"`
	}{
		Address:           c.Address,
		Token:             domain.Redacted,
		MountPath:         c.MountPath,
		AllowInsecureHTTP: c.AllowInsecureHTTP,
	}
	return e.EncodeElement(redacted, start)
}

// GobEncode makes gob encode only the redacted summary. gob does not consult
// String or MarshalJSON and would otherwise encode the exported Token.
func (c Config) GobEncode() ([]byte, error) { return []byte(c.String()), nil }

// LogValue renders the configuration as a slog group with the token redacted,
// so slog.Any("config", cfg) is safe.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("address", c.Address),
		slog.String("token", domain.Redacted),
		slog.String("mount_path", c.MountPath),
		slog.Bool("allow_insecure_http", c.AllowInsecureHTTP),
	)
}

// KeyManager is the OpenBao transit adapter's implementation of
// keymanager.KeyManager. Open returns one; it is safe for concurrent use.
type KeyManager struct {
	// base is the server's base URL with no trailing slash.
	base string
	// mount is the mount path, each segment escaped for use in a URL.
	mount string
	// token is the X-Vault-Token header value.
	token string
	// client performs every request.
	client *http.Client
	// retry bounds transient retries.
	retry RetryPolicy
	// locks serializes operations per KEK. Reads and wraps hold the read
	// lock; rotation and destruction hold the write lock, so a destroy
	// cannot interleave with an in-flight wrap inside this adapter instance.
	locks *sync.Map // domain.KEKID -> *sync.RWMutex
	// logger receives lifecycle events; nil means silent.
	logger *slog.Logger
	// closed is shared by copies of the manager so Close cannot be undone
	// by a value copy.
	closed    *atomic.Bool
	closeOnce *sync.Once
	// tokenMu protects token against Close while a request is being built.
	tokenMu *sync.RWMutex
}

func (k *KeyManager) lockFor(id domain.KEKID) *sync.RWMutex {
	lock, _ := k.locks.LoadOrStore(id, &sync.RWMutex{})
	return lock.(*sync.RWMutex)
}

// Open validates cfg and returns a key manager over it.
//
// It does not contact the server. A reachability check here would report a
// configuration error and an outage as the same symptom, and a check that
// passed at startup would imply a guarantee that does not survive the first
// network partition; every method reports an unreachable server as the error
// it is.
//
// It returns domain.ErrInvalidConfig for a configuration that cannot produce
// a working manager: no address, an address that is not an absolute http or
// https URL, no token, or a mount path that is not usable as one. The error
// never contains the token.
func Open(ctx context.Context, cfg Config) (*KeyManager, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("keyring/openbaotransit: open: %w", err)
	}
	address := strings.TrimSpace(cfg.Address)
	if address == "" {
		return nil, fmt.Errorf("%w: Address is required, for example \"https://openbao.internal:8200\"", domain.ErrInvalidConfig)
	}
	parsed, err := url.Parse(address)
	if err != nil {
		return nil, fmt.Errorf("%w: Address %q is not a URL: %w", domain.ErrInvalidConfig, cfg.Address, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("%w: Address %q must be an absolute http or https URL", domain.ErrInvalidConfig, cfg.Address)
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("%w: Address %q has no host", domain.ErrInvalidConfig, cfg.Address)
	}
	if parsed.User != nil {
		return nil, fmt.Errorf("%w: Address must not carry userinfo; use Token", domain.ErrInvalidConfig)
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return nil, fmt.Errorf("%w: Address %q must not carry a path", domain.ErrInvalidConfig, cfg.Address)
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("%w: Address %q must not carry a query or fragment", domain.ErrInvalidConfig, cfg.Address)
	}
	if parsed.Scheme == "http" && !cfg.AllowInsecureHTTP && !isLoopbackHost(parsed.Hostname()) {
		return nil, fmt.Errorf("%w: Address %q is plain http to a non-loopback host; set AllowInsecureHTTP only for a trusted network", domain.ErrInvalidConfig, cfg.Address)
	}
	if cfg.Token == "" {
		return nil, fmt.Errorf("%w: Token is required", domain.ErrInvalidConfig)
	}
	mount, err := mountPath(cfg.MountPath)
	if err != nil {
		return nil, err
	}

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: DefaultTimeout}
	}
	// Clone the caller's client so the redirect policy is enforced without
	// mutating a value the caller may use elsewhere. A redirect on a key
	// manager request is never something this adapter should follow: Go
	// forwards custom headers such as X-Vault-Token across hosts, and
	// 307/308 requests replay the body (which can contain a plaintext DEK).
	clone := *client
	clone.CheckRedirect = refuseRedirect
	client = &clone

	return &KeyManager{
		base:      strings.TrimSuffix(parsed.String(), "/"),
		mount:     mount,
		token:     cfg.Token,
		client:    client,
		retry:     cfg.Retry.normalized(),
		locks:     &sync.Map{},
		logger:    cfg.Logger,
		closed:    &atomic.Bool{},
		closeOnce: &sync.Once{},
		tokenMu:   &sync.RWMutex{},
	}, nil
}

// CurrentKEKVersion implements keymanager.KEKVersionLister.
func (k *KeyManager) CurrentKEKVersion(ctx context.Context, kekID domain.KEKID) (domain.KEKVersion, error) {
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("keyring/openbaotransit: current KEK version: %w", err)
	}
	if err := k.checkOpen(); err != nil {
		return 0, err
	}
	if err := kekID.Validate(); err != nil {
		return 0, err
	}
	res, err := k.readKey(ctx, keyName(kekID))
	if err != nil {
		return 0, fmt.Errorf("keyring/openbaotransit: current KEK version for %s: %w", kekID, err)
	}
	version := domain.KEKVersion(res.Data.LatestVersion)
	if err := version.Validate(); err != nil {
		return 0, err
	}
	return version, nil
}

// ListKEKVersions implements keymanager.KEKVersionLister.
func (k *KeyManager) ListKEKVersions(ctx context.Context, kekID domain.KEKID) ([]domain.KEKVersion, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("keyring/openbaotransit: list KEK versions: %w", err)
	}
	if err := k.checkOpen(); err != nil {
		return nil, err
	}
	if err := kekID.Validate(); err != nil {
		return nil, err
	}
	res, err := k.readKey(ctx, keyName(kekID))
	if err != nil {
		return nil, fmt.Errorf("keyring/openbaotransit: list KEK versions for %s: %w", kekID, err)
	}
	versions := make([]domain.KEKVersion, 0, len(res.Data.Keys))
	for raw := range res.Data.Keys {
		n, err := strconv.ParseUint(raw, 10, 32)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("keyring/openbaotransit: %s reported an invalid key version %q", kekID, raw)
		}
		versions = append(versions, domain.KEKVersion(n))
	}
	if len(versions) == 0 {
		version := domain.KEKVersion(res.Data.LatestVersion)
		if err := version.Validate(); err != nil {
			return nil, err
		}
		versions = append(versions, version)
	}
	slices.Sort(versions)
	return versions, nil
}

// Close releases the token and idle HTTP connections. It is idempotent.
// Operations that start after Close return domain.ErrClosed; Close must not
// race an in-flight operation.
func (k *KeyManager) Close() error {
	k.closeOnce.Do(func() {
		k.closed.Store(true)
		k.tokenMu.Lock()
		k.token = ""
		k.tokenMu.Unlock()
		k.client.CloseIdleConnections()
		if k.logger != nil {
			k.logger.Info("keyring: OpenBao transit key manager closed")
		}
	})
	return nil
}

func (k *KeyManager) checkOpen() error {
	if k.closed != nil && k.closed.Load() {
		return domain.ErrClosed
	}
	return nil
}

// refuseRedirect is installed on every client. http.ErrUseLastResponse makes
// Client.Do return the redirect response without following it, which then
// flows through the ordinary non-2xx error path.
func refuseRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// isLoopbackHost reports whether host is a literal loopback address or the
// conventional localhost name. Hostnames that merely resolve to a loopback
// address are not accepted, because Open does not perform DNS resolution.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// WrapDEK implements keymanager.KeyManager, over transit's encrypt endpoint.
//
// It costs two round trips, and the first one is the destruction record.
// Transit's encrypt endpoint creates a key that does not exist, and a KEK
// this module destroyed is a key that does not exist, so a wrap that did not
// check first would resurrect a shredded KEK as a fresh version 1 — leaving a
// caller unable to tell a pre-shredding record from a post-shredding one.
// Checking first is therefore the fail-closed order, and the answer is
// deliberately not cached: a negative result is exactly the one that must not
// go stale.
func (k *KeyManager) WrapDEK(ctx context.Context, kekID domain.KEKID, keyID domain.KeyID, dek domain.DEK) (domain.WrappedDEK, error) {
	if err := ctx.Err(); err != nil {
		return domain.WrappedDEK{}, fmt.Errorf("keyring/openbaotransit: wrap DEK: %w", err)
	}
	if err := kekID.Validate(); err != nil {
		return domain.WrappedDEK{}, err
	}
	if err := keyID.Validate(); err != nil {
		return domain.WrappedDEK{}, err
	}
	if err := dek.Validate(); err != nil {
		return domain.WrappedDEK{}, err
	}

	lock := k.lockFor(kekID)
	lock.RLock()
	defer lock.RUnlock()

	if err := k.refuseIfDestroyed(ctx, kekID); err != nil {
		return domain.WrappedDEK{}, err
	}

	res, err := k.cryptoCall(ctx, kekID, "encrypt", "wrap a DEK under",
		&transitRequest{Plaintext: dek.Bytes(), Context: []byte(keyID)})
	if err != nil {
		return domain.WrappedDEK{}, err
	}
	wrapped, err := record(kekID, keyID, res)
	if err != nil {
		return domain.WrappedDEK{}, err
	}
	// DestroyKEK may have completed between the check above and the encrypt.
	// Re-read the tombstone before returning: if destruction won, the key was
	// recreated by transit's upsert and the record must not escape.
	if err := k.refuseIfDestroyed(ctx, kekID); err != nil {
		if errors.Is(err, domain.ErrKEKDestroyed) {
			k.removeResurrectedKey(ctx, kekID)
		}
		return domain.WrappedDEK{}, err
	}
	return wrapped, nil
}

// GenerateDEK implements keymanager.KeyManager, over transit's
// datakey/plaintext endpoint: OpenBao mints the DEK and returns it together
// with its wrapped form, so the key material is generated by the key store
// from the key store's entropy rather than by this process.
func (k *KeyManager) GenerateDEK(ctx context.Context, kekID domain.KEKID, keyID domain.KeyID) (domain.DEK, domain.WrappedDEK, error) {
	if err := ctx.Err(); err != nil {
		return domain.DEK{}, domain.WrappedDEK{}, fmt.Errorf("keyring/openbaotransit: generate DEK: %w", err)
	}
	if err := kekID.Validate(); err != nil {
		return domain.DEK{}, domain.WrappedDEK{}, err
	}
	if err := keyID.Validate(); err != nil {
		return domain.DEK{}, domain.WrappedDEK{}, err
	}

	lock := k.lockFor(kekID)
	lock.RLock()
	defer lock.RUnlock()

	if err := k.refuseIfDestroyed(ctx, kekID); err != nil {
		return domain.DEK{}, domain.WrappedDEK{}, err
	}

	res, err := k.cryptoCall(ctx, kekID, "datakey/plaintext", "generate a DEK under",
		&transitRequest{Context: []byte(keyID), Bits: domain.DEKSize * 8})
	if err != nil {
		return domain.DEK{}, domain.WrappedDEK{}, err
	}
	// The response's copy of the key material is this function's
	// responsibility from here: it is zeroized whatever happens below, so the
	// only copy that outlives the call is the DEK the caller owns.
	defer clear(res.Data.Plaintext)

	wrapped, err := record(kekID, keyID, res)
	if err != nil {
		return domain.DEK{}, domain.WrappedDEK{}, err
	}
	// See WrapDEK: destroy may have won after the pre-check, and the datakey
	// endpoint can recreate the key just as encrypt can.
	if err := k.refuseIfDestroyed(ctx, kekID); err != nil {
		if errors.Is(err, domain.ErrKEKDestroyed) {
			k.removeResurrectedKey(ctx, kekID)
		}
		return domain.DEK{}, domain.WrappedDEK{}, err
	}
	dek, err := domain.DEKFrom(res.Data.Plaintext)
	if err != nil {
		return domain.DEK{}, domain.WrappedDEK{}, fmt.Errorf("keyring/openbaotransit: generate a DEK under %s: %w", kekID, err)
	}
	return dek, wrapped, nil
}

// UnwrapDEK implements keymanager.KeyManager, over transit's decrypt endpoint.
func (k *KeyManager) UnwrapDEK(ctx context.Context, wrapped domain.WrappedDEK) (domain.DEK, error) {
	if err := ctx.Err(); err != nil {
		return domain.DEK{}, fmt.Errorf("keyring/openbaotransit: unwrap DEK: %w", err)
	}
	ciphertext, err := readableCiphertext(wrapped)
	if err != nil {
		return domain.DEK{}, err
	}

	lock := k.lockFor(wrapped.KEKID)
	lock.RLock()
	defer lock.RUnlock()

	res, err := k.call(ctx, http.MethodPost, "decrypt/"+keyName(wrapped.KEKID),
		&transitRequest{Ciphertext: ciphertext, Context: []byte(wrapped.KeyID)})
	if err != nil {
		return domain.DEK{}, k.classifyRecord(ctx, wrapped, "unwrap", err)
	}
	defer clear(res.Data.Plaintext)

	// A destroy may have started or completed while the decrypt was in
	// flight. The tombstone is authoritative: the DEK must not escape after
	// destruction has become observable.
	if err := k.refuseIfDestroyed(ctx, wrapped.KEKID); err != nil {
		return domain.DEK{}, err
	}

	dek, err := domain.DEKFrom(res.Data.Plaintext)
	if err != nil {
		// The record authenticated but does not carry a DEK, so it was not
		// written by this module. That is not a trust failure and therefore
		// not ErrUnwrapFailed.
		return domain.DEK{}, fmt.Errorf("keyring/openbaotransit: unwrap DEK under %s %s: %w", wrapped.KEKID, wrapped.KEKVersion, err)
	}
	return dek, nil
}

// RewrapDEKWithoutPlaintext implements keymanager.RewrapWithoutPlaintext.
// It is the same server-side rewrap as RewrapDEK; the separate method is what
// lets a caller require the stronger property without inspecting the adapter
// type.
func (k *KeyManager) RewrapDEKWithoutPlaintext(ctx context.Context, wrapped domain.WrappedDEK) (domain.WrappedDEK, error) {
	return k.RewrapDEK(ctx, wrapped)
}

// RewrapDEK implements keymanager.KeyManager, over transit's rewrap endpoint.
//
// This is the method the adapter is shaped around. Transit rewraps server
// side and its response carries no plaintext field at all, so the DEK does
// not enter this process: a rotation sweep holding a token with rewrap and no
// decrypt capability migrates records it cannot read. There is deliberately
// no unwrap-then-wrap fallback, because a fallback would give that property
// away the first time the endpoint was unavailable, silently and in the one
// situation nobody is watching.
func (k *KeyManager) RewrapDEK(ctx context.Context, wrapped domain.WrappedDEK) (domain.WrappedDEK, error) {
	if err := ctx.Err(); err != nil {
		return domain.WrappedDEK{}, fmt.Errorf("keyring/openbaotransit: rewrap DEK: %w", err)
	}
	ciphertext, err := readableCiphertext(wrapped)
	if err != nil {
		return domain.WrappedDEK{}, err
	}

	lock := k.lockFor(wrapped.KEKID)
	lock.RLock()
	defer lock.RUnlock()

	res, err := k.call(ctx, http.MethodPost, "rewrap/"+keyName(wrapped.KEKID),
		&transitRequest{Ciphertext: ciphertext, Context: []byte(wrapped.KeyID)})
	if err != nil {
		return domain.WrappedDEK{}, k.classifyRecord(ctx, wrapped, "rewrap", err)
	}
	rewrapped, err := record(wrapped.KEKID, wrapped.KeyID, res)
	if err != nil {
		return domain.WrappedDEK{}, err
	}
	if err := k.refuseIfDestroyed(ctx, wrapped.KEKID); err != nil {
		return domain.WrappedDEK{}, err
	}
	return rewrapped, nil
}

// RotateKEK implements keymanager.KeyManager, over transit's rotate endpoint.
//
// Rotation is not creation, and transit agrees: its rotate endpoint does not
// create a missing key, so a typo in a KEK id is reported rather than minted.
func (k *KeyManager) RotateKEK(ctx context.Context, kekID domain.KEKID) (domain.KEKVersion, error) {
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("keyring/openbaotransit: rotate KEK: %w", err)
	}
	if err := kekID.Validate(); err != nil {
		return 0, err
	}

	lock := k.lockFor(kekID)
	lock.Lock()
	defer lock.Unlock()

	res, err := k.callNoRetry(ctx, http.MethodPost, "keys/"+keyName(kekID)+"/rotate", &transitRequest{})
	if err != nil {
		return 0, k.classify(ctx, kekID, "rotate", err)
	}
	version := domain.KEKVersion(res.Data.LatestVersion)
	if err := version.Validate(); err != nil {
		return 0, fmt.Errorf("keyring/openbaotransit: rotate %s: the server reported latest version %d: %w",
			kekID, res.Data.LatestVersion, err)
	}
	if err := k.refuseIfDestroyed(ctx, kekID); err != nil {
		return 0, err
	}
	return version, nil
}

// DestroyKEK implements keymanager.KeyManager: crypto-shredding, in the only
// form transit can actually promise.
//
// # Which lever, and why it takes both
//
// Transit offers two ways to stop a key's ciphertexts being readable, and
// only one of them erases anything.
//
// min_decryption_version refuses. Raising it makes every ciphertext below it
// fail to decrypt from that instant, it is the fastest lever there is, and it
// needs only the update capability on keys/<name>/config. But it is a policy
// and not an erasure — lowering it again restores those versions from the
// archive — and transit will not let it exceed latest_version, so it can
// never cover the newest version. A KEK "destroyed" by that lever alone would
// still have readable material on the server, which is not what
// ErrKEKDestroyed promises.
//
// Deleting the key erases. DELETE keys/<name> removes every version's
// material, which makes the DEKs wrapped under it unwrappable in the live
// system. Backups, snapshots and object-store versions are outside this
// guarantee; see SECURITY.md. Transit requires deletion_allowed on the key first, which is
// why this method sets it rather than requiring an operator to have done so
// in advance for keys they may never destroy.
//
// So it uses both, in this order: raise min_decryption_version to the latest
// version — every pre-existing record is refused immediately, and that much
// holds even if the delete below is denied by policy — and then delete the
// key, which is the erasure. OpenBao 2.2.1's soft-delete endpoints are
// deliberately not used: a restorable deletion cannot carry a sentinel whose
// documented meaning is permanence.
//
// # The destruction record
//
// Deleting a transit key makes it indistinguishable from one that never
// existed, and the port requires those two to stay distinguishable: an
// erasure certificate must not be able to claim a key was destroyed when
// nothing happened, and a wrap under a destroyed KEK must fail instead of
// minting a fresh version 1. Transit has nowhere to record that fact except
// another key, so this adapter writes a tombstone key (TombstoneNamePrefix
// plus the KEK id) and reads it wherever the difference matters.
//
// The tombstone is written before the material is destroyed, which is the
// fail-closed order: a crash between the two leaves a KEK that reports
// ErrKEKDestroyed while its material still exists, and a retry finishes the
// job. The other order would leave a destroyed KEK looking like one that
// never existed, and the next wrap would resurrect it.
func (k *KeyManager) DestroyKEK(ctx context.Context, kekID domain.KEKID) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("keyring/openbaotransit: destroy KEK: %w", err)
	}
	if err := kekID.Validate(); err != nil {
		return err
	}

	lock := k.lockFor(kekID)
	lock.Lock()
	defer lock.Unlock()

	key, err := k.readKey(ctx, keyName(kekID))
	if err != nil {
		if !errors.Is(err, domain.ErrKEKNotFound) {
			return fmt.Errorf("keyring/openbaotransit: destroy %s: %w", kekID, err)
		}
		// There is no material left to destroy. Either this is a retry of a
		// destruction that already completed, which must converge, or the KEK
		// never existed, which must not be reported as an erasure.
		destroyed, tombErr := k.isDestroyed(ctx, kekID)
		if tombErr != nil {
			return fmt.Errorf("keyring/openbaotransit: destroy %s: %w", kekID, tombErr)
		}
		if destroyed {
			return nil
		}
		return fmt.Errorf("%w: %s", domain.ErrKEKNotFound, kekID)
	}

	if err := k.writeTombstone(ctx, kekID); err != nil {
		return fmt.Errorf("keyring/openbaotransit: destroy %s: %w", kekID, err)
	}

	allowed := true
	latest := key.Data.LatestVersion
	config := &transitRequest{MinDecryptionVersion: &latest, DeletionAllowed: &allowed}
	if _, err := k.call(ctx, http.MethodPost, "keys/"+keyName(kekID)+"/config", config); err != nil {
		return fmt.Errorf("keyring/openbaotransit: destroy %s: disallow the key's earlier versions: %w", kekID, err)
	}
	if _, err := k.call(ctx, http.MethodDelete, "keys/"+keyName(kekID), nil); err != nil {
		var apiErr *apiError
		if errors.As(err, &apiErr) && apiErr.says("not found") {
			// Another process completed the same destruction in between.
			return nil
		}
		return fmt.Errorf("keyring/openbaotransit: destroy %s: delete the key: %w", kekID, err)
	}
	return nil
}

// cryptoCall performs one key-using call — encrypt or datakey/plaintext —
// creating the KEK and retrying once if it does not exist yet.
//
// Transit's encrypt and datakey endpoints create a missing key themselves,
// with derivation enabled because the request carries a context, so the
// common path is a single call. The explicit creation is for a mount
// configured with disable_upsert, where that does not happen; without it this
// adapter would work until an operator tightened the mount.
func (k *KeyManager) cryptoCall(ctx context.Context, kekID domain.KEKID, endpoint, operation string, req *transitRequest) (*transitResponse, error) {
	path := endpoint + "/" + keyName(kekID)

	res, err := k.call(ctx, http.MethodPost, path, req)
	if err == nil {
		return res, nil
	}
	created, createErr := k.createKEKIfMissing(ctx, kekID, err)
	if createErr != nil {
		return nil, createErr
	}
	if !created {
		return nil, k.classify(ctx, kekID, operation, err)
	}
	res, err = k.call(ctx, http.MethodPost, path, req)
	if err != nil {
		return nil, k.classify(ctx, kekID, operation, err)
	}
	return res, nil
}

// createKEKIfMissing creates the KEK when cause says it does not exist,
// reporting whether it did. Any other cause is left for the caller to
// classify.
func (k *KeyManager) createKEKIfMissing(ctx context.Context, kekID domain.KEKID, cause error) (bool, error) {
	var apiErr *apiError
	if !errors.As(cause, &apiErr) || !apiErr.says("key not found") {
		return false, nil
	}

	derived := true
	create := &transitRequest{Type: transitKeyType, Derived: &derived}
	if _, err := k.call(ctx, http.MethodPost, "keys/"+keyName(kekID), create); err != nil {
		return false, fmt.Errorf("keyring/openbaotransit: create the KEK %s: %w", kekID, err)
	}
	return true, nil
}

// classify maps a failed call naming a KEK onto this module's sentinels. The
// only message that needs the server consulted again is a missing key, which
// may mean destroyed; everything else is decided from the response in hand.
func (k *KeyManager) classify(ctx context.Context, kekID domain.KEKID, operation string, cause error) error {
	var apiErr *apiError
	if errors.As(cause, &apiErr) && apiErr.says("key not found") {
		destroyed, err := k.isDestroyed(ctx, kekID)
		if err != nil {
			return fmt.Errorf("keyring/openbaotransit: %s %s: %w", operation, kekID, err)
		}
		if destroyed {
			return fmt.Errorf("%w: %s", domain.ErrKEKDestroyed, kekID)
		}
		return fmt.Errorf("%w: %s", domain.ErrKEKNotFound, kekID)
	}
	return fmt.Errorf("keyring/openbaotransit: %s %s: %w", operation, kekID, cause)
}

// classifyRecord maps a failed decrypt or rewrap onto this module's
// sentinels. Every cryptographic refusal becomes the single ErrUnwrapFailed
// with no hint of which one it was: a key manager that distinguishes a wrong
// key from a wrong derivation context from a flipped byte is an oracle for
// whoever is holding a record they should not have (see
// domain.ErrUnwrapFailed).
func (k *KeyManager) classifyRecord(ctx context.Context, wrapped domain.WrappedDEK, operation string, cause error) error {
	var apiErr *apiError
	if !errors.As(cause, &apiErr) {
		return fmt.Errorf("keyring/openbaotransit: %s a DEK under %s %s: %w",
			operation, wrapped.KEKID, wrapped.KEKVersion, cause)
	}
	switch {
	case apiErr.says("key not found"):
		return k.classify(ctx, wrapped.KEKID, operation+" a DEK under", cause)
	case apiErr.saysAny(
		"message authentication failed",
		"invalid ciphertext",
		"disallowed by policy",
		"missing ciphertext",
		"could not decode",
		"key derivation",
	):
		return fmt.Errorf("%w: %s %s key %s", domain.ErrUnwrapFailed, wrapped.KEKID, wrapped.KEKVersion, wrapped.KeyID)
	default:
		return fmt.Errorf("keyring/openbaotransit: %s a DEK under %s %s: %w",
			operation, wrapped.KEKID, wrapped.KEKVersion, cause)
	}
}

// refuseIfDestroyed returns domain.ErrKEKDestroyed if the KEK has been
// destroyed. It is the check every write goes through before it writes, and
// the post-call check that closes the destroy/wrap race.
func (k *KeyManager) refuseIfDestroyed(ctx context.Context, kekID domain.KEKID) error {
	destroyed, err := k.isDestroyed(ctx, kekID)
	if err != nil {
		return fmt.Errorf("keyring/openbaotransit: check whether %s was destroyed: %w", kekID, err)
	}
	if destroyed {
		return fmt.Errorf("%w: %s", domain.ErrKEKDestroyed, kekID)
	}
	return nil
}

// removeResurrectedKey is the best-effort cleanup after a wrap/datakey call
// observes a tombstone. Transit may have recreated the key through its upsert
// path; deleting it again preserves the “no material under a destroyed name”
// property. A failure here is deliberately ignored: the caller already gets
// ErrKEKDestroyed, every subsequent operation re-checks the tombstone, and a
// retried DestroyKEK will finish the deletion.
func (k *KeyManager) removeResurrectedKey(ctx context.Context, kekID domain.KEKID) {
	key, err := k.readKey(ctx, keyName(kekID))
	if err != nil {
		return
	}
	allowed := true
	latest := key.Data.LatestVersion
	_, _ = k.call(ctx, http.MethodPost, "keys/"+keyName(kekID)+"/config",
		&transitRequest{MinDecryptionVersion: &latest, DeletionAllowed: &allowed})
	_, _ = k.call(ctx, http.MethodDelete, "keys/"+keyName(kekID), nil)
}

// isDestroyed reports whether this KEK's tombstone exists.
func (k *KeyManager) isDestroyed(ctx context.Context, kekID domain.KEKID) (bool, error) {
	_, err := k.readKey(ctx, tombstoneName(kekID))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, domain.ErrKEKNotFound):
		return false, nil
	default:
		return false, err
	}
}

// writeTombstone records this KEK's destruction, idempotently: creating a
// transit key that already exists is a no-op, so a retried erasure does not
// fail on its own earlier success.
func (k *KeyManager) writeTombstone(ctx context.Context, kekID domain.KEKID) error {
	if _, err := k.call(ctx, http.MethodPost, "keys/"+tombstoneName(kekID), &transitRequest{Type: transitKeyType}); err != nil {
		return fmt.Errorf("record the destruction of %s: %w", kekID, err)
	}
	return nil
}

// readKey reads one transit key's configuration, mapping "no such key" onto
// domain.ErrKEKNotFound. It is the one GET this adapter makes, and the
// authoritative answer to whether a key exists: a read is a 404, where the
// crypto endpoints answer the same fact with a 400 and a message.
func (k *KeyManager) readKey(ctx context.Context, name string) (*transitResponse, error) {
	res, err := k.call(ctx, http.MethodGet, "keys/"+name, nil)
	if err != nil {
		var apiErr *apiError
		if errors.As(err, &apiErr) && (apiErr.status == http.StatusNotFound || apiErr.says("key not found")) {
			return nil, domain.ErrKEKNotFound
		}
		return nil, err
	}
	return res, nil
}

// call performs one transit request and decodes its response, retrying
// transient failures under the configured policy.
func (k *KeyManager) call(ctx context.Context, method, path string, body *transitRequest) (*transitResponse, error) {
	return k.callWithRetry(ctx, method, path, body, true)
}

// callNoRetry performs one request with no automatic retry. RotateKEK uses
// it because a lost response may mean the server created a version; a caller
// can still retry after receiving ErrTransient.
func (k *KeyManager) callNoRetry(ctx context.Context, method, path string, body *transitRequest) (*transitResponse, error) {
	return k.callWithRetry(ctx, method, path, body, false)
}

func (k *KeyManager) callWithRetry(ctx context.Context, method, path string, body *transitRequest, retry bool) (*transitResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := k.checkOpen(); err != nil {
		return nil, err
	}

	var encoded []byte
	if body != nil {
		var err error
		encoded, err = json.Marshal(body)
		if err != nil {
			// Deliberately rendered without the body: a marshalling failure
			// on a request carrying a DEK must not print the request.
			return nil, fmt.Errorf("keyring/openbaotransit: encode a %s request: %w", method, err)
		}
		defer clear(encoded)
	}

	attempts := 1
	if retry {
		attempts = k.retry.MaxAttempts
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		res, err := k.callOnce(ctx, method, path, encoded)
		if err == nil {
			return res, nil
		}
		lastErr = err
		if !retry || !isRetryable(err) || attempt == attempts-1 || ctx.Err() != nil {
			break
		}
		if err := waitForRetry(ctx, k.retryDelay(attempt, err)); err != nil {
			return nil, err
		}
	}
	return nil, classifyCallError(lastErr)
}

func (k *KeyManager) retryDelay(attempt int, err error) time.Duration {
	delay := k.retry.InitialBackoff
	for range attempt {
		if delay >= k.retry.MaxBackoff/2 {
			delay = k.retry.MaxBackoff
			break
		}
		delay *= 2
	}
	if retryAfter := retryAfterOf(err); retryAfter > 0 {
		delay = retryAfter
	}
	if delay > k.retry.MaxBackoff {
		delay = k.retry.MaxBackoff
	}
	// Jitter prevents a fleet of clients from retrying in lockstep. Keep it
	// within the configured cap; tests use tiny backoffs.
	if delay > 0 {
		delay += time.Duration(rand.Int64N(int64(delay)/4 + 1)) //nolint:gosec // jitter is not security-sensitive
	}
	return delay
}

func waitForRetry(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func isRetryable(err error) bool {
	var transport *transportError
	if errors.As(err, &transport) {
		return true
	}
	var apiErr *apiError
	if errors.As(err, &apiErr) {
		return apiErr.status == http.StatusTooManyRequests || apiErr.status >= 500
	}
	return false
}

func retryAfterOf(err error) time.Duration {
	var retryAfter interface{ RetryAfter() time.Duration }
	if errors.As(err, &retryAfter) {
		return retryAfter.RetryAfter()
	}
	return 0
}

func classifyCallError(err error) error {
	var transport *transportError
	if errors.As(err, &transport) {
		return fmt.Errorf("%w: %w", domain.ErrTransient, err)
	}
	var apiErr *apiError
	if errors.As(err, &apiErr) {
		switch {
		case apiErr.status == http.StatusTooManyRequests:
			return fmt.Errorf("%w: %w", domain.ErrRateLimited, err)
		case apiErr.status == http.StatusUnauthorized || apiErr.status == http.StatusForbidden:
			return fmt.Errorf("%w: %w", domain.ErrPermissionDenied, err)
		case apiErr.status >= 500:
			return fmt.Errorf("%w: %w", domain.ErrTransient, err)
		}
	}
	return err
}

// callOnce performs one transit request and decodes its response.
//
// The request and response buffers are this package's own and are zeroized
// before returning, so the base64 of a DEK does not sit in a heap buffer
// after the call. Decoding into a []byte field — which encoding/json
// base64-decodes from the response bytes directly — rather than into a string
// is deliberate for the same reason: a Go string holding key material cannot
// be cleared.
func (k *KeyManager) callOnce(ctx context.Context, method, path string, encoded []byte) (*transitResponse, error) {
	var reader io.Reader
	if encoded != nil {
		reader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, k.base+"/v1/"+k.mount+"/"+path, reader)
	if err != nil {
		return nil, fmt.Errorf("keyring/openbaotransit: build a %s request: %w", method, err)
	}
	k.tokenMu.RLock()
	if k.closed != nil && k.closed.Load() {
		k.tokenMu.RUnlock()
		return nil, domain.ErrClosed
	}
	token := k.token
	k.tokenMu.RUnlock()
	req.Header.Set("X-Vault-Token", token)
	if encoded != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := k.client.Do(req)
	if err != nil {
		// A *url.Error wraps the context's error, so errors.Is sees a
		// cancellation or a deadline through this.
		return nil, &transportError{err: fmt.Errorf("keyring/openbaotransit: %s: %w", method, err)}
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, &transportError{err: fmt.Errorf("keyring/openbaotransit: read the response to %s: %w", method, err)}
	}
	defer clear(raw)
	if len(raw) > maxResponseBytes {
		return nil, fmt.Errorf("keyring/openbaotransit: response to %s exceeds %d bytes", method, maxResponseBytes)
	}

	ok := resp.StatusCode >= 200 && resp.StatusCode <= 299
	var decoded transitResponse
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &decoded); err != nil {
			if !ok {
				// A non-2xx whose body is not the usual JSON: a proxy, or a
				// server that is not OpenBao. The status is all there is.
				return nil, &apiError{status: resp.StatusCode, retryAfter: parseRetryAfter(resp.Header.Get("Retry-After"))}
			}
			return nil, fmt.Errorf("keyring/openbaotransit: decode the response to %s: %w", method, err)
		}
	}
	if !ok {
		return nil, &apiError{
			status:     resp.StatusCode,
			messages:   decoded.Errors,
			retryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
		}
	}
	return &decoded, nil
}

// transportError marks a failure before a usable HTTP response arrived, or
// while reading one, so it can be retried without treating a malformed 2xx
// body as a transient network fault.
type transportError struct{ err error }

func (e *transportError) Error() string { return e.err.Error() }
func (e *transportError) Unwrap() error { return e.err }

func parseRetryAfter(value string) time.Duration {
	if value == "" {
		return 0
	}
	if seconds, err := strconv.Atoi(value); err == nil && seconds >= 0 {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil {
		if delay := time.Until(at); delay > 0 {
			return delay
		}
	}
	return 0
}

// transitRequest is the union of the fields this adapter sends. Every field is
// omitted when unset, so one type serves six endpoints without any of them
// receiving a field it would reject.
//
// Plaintext and Context are []byte rather than string because encoding/json
// writes a []byte as standard base64, which is transit's encoding for both —
// so key material is never turned into a string on the way out either.
type transitRequest struct {
	Plaintext            []byte  `json:"plaintext,omitempty"`
	Ciphertext           string  `json:"ciphertext,omitempty"`
	Context              []byte  `json:"context,omitempty"`
	Bits                 int     `json:"bits,omitempty"`
	Type                 string  `json:"type,omitempty"`
	Derived              *bool   `json:"derived,omitempty"`
	MinDecryptionVersion *uint32 `json:"min_decryption_version,omitempty"`
	DeletionAllowed      *bool   `json:"deletion_allowed,omitempty"`
}

// transitResponse is the union of the fields this adapter reads. Plaintext is
// []byte so that encoding/json base64-decodes it into a buffer this package
// owns and can zeroize.
type transitResponse struct {
	Data struct {
		Ciphertext    string           `json:"ciphertext"`
		Plaintext     []byte           `json:"plaintext"`
		KeyVersion    uint32           `json:"key_version"`
		LatestVersion uint32           `json:"latest_version"`
		Keys          map[string]int64 `json:"keys"`
	} `json:"data"`
	Errors []string `json:"errors"`
}

// apiError is a non-2xx transit response: its status and the messages the
// server returned. It deliberately does not carry the request, so a request
// that contained a DEK cannot be rendered through it, and it never carries
// the token.
type apiError struct {
	status     int
	messages   []string
	retryAfter time.Duration
}

// RetryAfter reports the delay the server asked for in Retry-After, when it
// supplied one.
func (e *apiError) RetryAfter() time.Duration { return e.retryAfter }

// Error renders the status and the server's messages.
func (e *apiError) Error() string {
	if len(e.messages) == 0 {
		return "openbao transit returned HTTP " + strconv.Itoa(e.status)
	}
	messages := make([]string, len(e.messages))
	for i, message := range e.messages {
		if len(message) > maxErrorMessageBytes {
			message = message[:maxErrorMessageBytes] + "…"
		}
		messages[i] = message
	}
	return "openbao transit returned HTTP " + strconv.Itoa(e.status) + ": " + strings.Join(messages, "; ")
}

// says reports whether any of the server's messages contains substring.
// Transit answers almost everything with a 400, so its message is the only
// thing that distinguishes a missing key from a forged ciphertext; the
// reading happens here, once, rather than at every call site.
func (e *apiError) says(substring string) bool {
	for _, message := range e.messages {
		if strings.Contains(message, substring) {
			return true
		}
	}
	return false
}

// saysAny reports whether any of the server's messages contains any of the
// substrings.
func (e *apiError) saysAny(substrings ...string) bool {
	for _, substring := range substrings {
		if e.says(substring) {
			return true
		}
	}
	return false
}

// record turns a transit response into the record a caller persists.
//
// The version recorded is the one the ciphertext itself carries. The two must
// agree for the record to be readable later — readableCiphertext refuses a
// record whose claimed version differs — so taking the version from anywhere
// else would be writing a record that fails its own check.
func record(kekID domain.KEKID, keyID domain.KeyID, res *transitResponse) (domain.WrappedDEK, error) {
	if res.Data.Ciphertext == "" {
		return domain.WrappedDEK{}, fmt.Errorf("keyring/openbaotransit: %s returned no ciphertext", kekID)
	}
	version, ok := ciphertextVersion(res.Data.Ciphertext)
	if !ok {
		return domain.WrappedDEK{}, fmt.Errorf("keyring/openbaotransit: %s returned a ciphertext with no key version", kekID)
	}
	if res.Data.KeyVersion != 0 && domain.KEKVersion(res.Data.KeyVersion) != version {
		return domain.WrappedDEK{}, fmt.Errorf("keyring/openbaotransit: %s reported key version %d for a %s ciphertext",
			kekID, res.Data.KeyVersion, version)
	}
	wrapped := domain.WrappedDEK{
		KEKID:      kekID,
		KEKVersion: version,
		KeyID:      keyID,
		Format:     domain.WrappedDEKFormatOpenBaoTransit,
		Ciphertext: []byte(res.Data.Ciphertext),
	}
	if err := wrapped.Validate(); err != nil {
		return domain.WrappedDEK{}, fmt.Errorf("keyring/openbaotransit: %s produced an unusable record: %w", kekID, err)
	}
	return wrapped, nil
}

// readableCiphertext validates a record this adapter is being asked to read
// and returns its ciphertext as the string the API takes.
//
// The version the record claims is checked against the version the ciphertext
// carries, before any request is made. A transit ciphertext names its own key
// version, so without this check the server would decrypt under whichever
// version the bytes name while the record claimed another, and a caller
// relabelling records would never find out. The port requires that mismatch
// to fail; this is where it fails.
func readableCiphertext(wrapped domain.WrappedDEK) (string, error) {
	if err := wrapped.Validate(); err != nil {
		return "", err
	}
	if err := wrapped.ValidateFormat(domain.WrappedDEKFormatOpenBaoTransit); err != nil {
		return "", err
	}
	// Deliberately uninformative, exactly like a failed decrypt: which part
	// of a forged record was wrong is not a caller's business (see
	// domain.ErrUnwrapFailed).
	unwrapFailed := fmt.Errorf("%w: %s %s key %s",
		domain.ErrUnwrapFailed, wrapped.KEKID, wrapped.KEKVersion, wrapped.KeyID)

	if !isPrintableASCII(wrapped.Ciphertext) {
		// Not a transit ciphertext at all. Refused here rather than sent,
		// because JSON cannot carry these bytes faithfully and the server
		// would then be judging something other than what the record holds.
		return "", unwrapFailed
	}
	ciphertext := string(wrapped.Ciphertext)
	version, ok := ciphertextVersion(ciphertext)
	if !ok || version != wrapped.KEKVersion {
		return "", unwrapFailed
	}
	return ciphertext, nil
}

// keyName is the transit key name for a KEK id, escaped for use in a URL
// path. A KEK id is validated to be a single path component with no
// separators or control characters, but it may still contain a character that
// means something in a URL ("?" or "#"), so it is escaped rather than
// trusted.
func keyName(kekID domain.KEKID) string {
	return url.PathEscape(KeyNamePrefix + string(kekID))
}

// tombstoneName is the transit key name of a KEK's destruction record.
func tombstoneName(kekID domain.KEKID) string {
	return url.PathEscape(TombstoneNamePrefix + string(kekID))
}

// mountPath validates and escapes a mount path, defaulting to
// DefaultMountPath. A nested mount is allowed; an empty segment, a relative
// element and a control character are not.
func mountPath(configured string) (string, error) {
	trimmed := strings.Trim(strings.TrimSpace(configured), "/")
	if trimmed == "" {
		trimmed = DefaultMountPath
	}
	segments := strings.Split(trimmed, "/")
	escaped := make([]string, 0, len(segments))
	for _, segment := range segments {
		if segment == "" || segment == "." || segment == ".." {
			return "", fmt.Errorf("%w: MountPath %q is not a usable mount path", domain.ErrInvalidConfig, configured)
		}
		for _, r := range segment {
			if r < 0x20 || r == 0x7F {
				return "", fmt.Errorf("%w: MountPath %q contains a control character", domain.ErrInvalidConfig, configured)
			}
		}
		escaped = append(escaped, url.PathEscape(segment))
	}
	return strings.Join(escaped, "/"), nil
}

// ciphertextVersion reads the key version out of a transit ciphertext
// ("vault:v3:…"), which is the version that will be used to decrypt it
// whatever a record claims.
func ciphertextVersion(ciphertext string) (domain.KEKVersion, bool) {
	prefix, rest, ok := strings.Cut(ciphertext, ":")
	if !ok || !slices.Contains(ciphertextPrefixes, prefix) {
		return 0, false
	}
	field, payload, ok := strings.Cut(rest, ":")
	if !ok || payload == "" {
		return 0, false
	}
	digits, ok := strings.CutPrefix(field, "v")
	if !ok {
		return 0, false
	}
	version, err := strconv.ParseUint(digits, 10, 32)
	if err != nil {
		return 0, false
	}
	parsed := domain.KEKVersion(version)
	if parsed.Validate() != nil {
		return 0, false
	}
	return parsed, true
}

// isPrintableASCII reports whether b is entirely printable, non-space ASCII,
// which every transit ciphertext is. Anything else cannot survive a JSON
// round trip unchanged, so it is not sent.
func isPrintableASCII(b []byte) bool {
	for _, c := range b {
		if c < 0x21 || c > 0x7E {
			return false
		}
	}
	return true
}

// The adapter is held to the port at compile time.
var (
	_ keymanager.KeyManager             = (*KeyManager)(nil)
	_ keymanager.RewrapWithoutPlaintext = (*KeyManager)(nil)
)

// String renders the manager without its token. A *KeyManager is what Open
// returns, so it is in scope wherever Open's error handling is, and its token
// field is the credential that authenticates this process to OpenBao.
func (k KeyManager) String() string {
	return fmt.Sprintf("openbaotransit.KeyManager{base: %q, mount: %q, token: %s}",
		k.base, k.mount, domain.Redacted)
}

// Format implements fmt.Formatter so that every verb yields the redacted
// summary rather than only the five fmt routes through Stringer.
func (k KeyManager) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, k.String()) }

// MarshalJSON renders the redacted summary. encoding/json skips unexported
// fields, so a KeyManager already marshalled to "{}" — safety by accident,
// which ends the moment a field is exported.
func (k KeyManager) MarshalJSON() ([]byte, error) { return json.Marshal(k.String()) }

// LogValue renders the manager as a slog group with the token redacted.
func (k KeyManager) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("address", k.base),
		slog.String("mount_path", k.mount),
		slog.String("token", domain.Redacted),
	)
}
