package skills

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/sdk/go/core/skillhash"
)

// maxBundleBytes is the largest skill bundle a source accepts, both compressed
// and uncompressed. A skill is instructions and small resources; anything near
// this bound is not one.
const maxBundleBytes int64 = 20 << 20

// The source errors. None of them ever carries the skill's URL: a signed URL
// is a bearer credential, and an error is the value most likely to be logged
// or shown.
var (
	// ErrInvalidRef reports a skill reference whose name, hash or URL is not
	// one this package can use.
	ErrInvalidRef = errors.New("skills: invalid skill reference")
	// ErrInvalidHash reports a hash that is not "sha256:<64 lowercase hex>".
	ErrInvalidHash = errors.New("skills: invalid skill hash")
	// ErrHostNotAllowed reports a URL whose host is not in SKILL_URL_HOSTS.
	ErrHostNotAllowed = errors.New("skills: skill URL host is not allowed")
	// ErrRedirect reports a redirect. Following one would fetch a host the
	// allowlist did not approve.
	ErrRedirect = errors.New("skills: skill URL redirected")
	// ErrFetchFailed reports a download that did not complete with a 200.
	ErrFetchFailed = errors.New("skills: skill bundle download failed")
	// ErrBundleTooLarge reports a bundle above maxBundleBytes.
	ErrBundleTooLarge = errors.New("skills: skill bundle exceeds 20 MiB")
	// ErrNotGzip reports a body that is not a gzip stream.
	ErrNotGzip = errors.New("skills: skill bundle is not gzip-compressed")
	// ErrMalformedBundle reports a gzip stream that is not a valid tar.
	ErrMalformedBundle = errors.New("skills: skill bundle is not a valid tar")
	// ErrUnsafeBundle reports a tar entry that would escape the extraction
	// root: an absolute path, "..", or a link.
	ErrUnsafeBundle = errors.New("skills: skill bundle contains an unsafe path")
	// ErrHashMismatch reports a bundle whose canonical hash is not the one the
	// run token approved. Its text is deliberately the phrase the design
	// specifies.
	ErrHashMismatch = errors.New("skill bundle does not match its approved version")
)

// Source fetches the bundle for one skill the run token allows. The returned
// FS is rooted at the skill's own directory: it contains SKILL.md and the
// skill's resources, and nothing above it.
//
// tk is the tenant key from the verified run, never a request value. A source
// that keeps per-tenant state (the shared skill store) addresses it by tk; one
// that has none ignores it.
//
// Every implementation verifies the bundle's skill hash against ref.Hash
// before returning it. A source that cannot check the hash has no business
// returning a bundle: the token's hash is what makes a version approved.
type Source interface {
	Fetch(ctx context.Context, tk tenancy.Key, ref authn.SkillRef) (fs.FS, error)
}

// SourceConfig configures SignedURLSource.
type SourceConfig struct {
	// AllowedHosts is SKILL_URL_HOSTS: exact hostnames, compared without a
	// port. The literal "file" additionally permits file:// URLs, which only
	// development sets.
	AllowedHosts []string
	// Cache stores verified bundles by hash. It is required in production so
	// a later turn does not depend on an expired URL.
	Cache *Cache
	// Logger receives the hash-mismatch warning. Nil means slog.Default.
	Logger *slog.Logger
	// Client overrides the HTTP client. Nil means the source's own client,
	// which follows no redirects and disables transparent compression.
	Client *http.Client
	// Decrypt opens a bundle the app encrypted to the runtime's age
	// recipient. It is applied after download and before hash verification;
	// nil accepts plaintext only.
	Decrypt func([]byte) ([]byte, error)
}

// SignedURLSource fetches a skill from the presigned URL in the run token. It
// is the production source: the app already has the bundle, so the runtime
// needs no credential of its own.
type SignedURLSource struct {
	hosts   []string
	cache   *Cache
	logger  *slog.Logger
	client  *http.Client
	decrypt func([]byte) ([]byte, error)
}

// NewSignedURLSource returns the signed-URL source. An empty allowlist refuses
// every URL, which is the safe default for a misconfiguration.
func NewSignedURLSource(cfg SourceConfig) *SignedURLSource {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	client := cfg.Client
	if client == nil {
		client = noRedirectClient()
	}
	hosts := make([]string, 0, len(cfg.AllowedHosts))
	for _, host := range cfg.AllowedHosts {
		if host = strings.TrimSpace(host); host != "" {
			hosts = append(hosts, strings.ToLower(host))
		}
	}
	return &SignedURLSource{hosts: hosts, cache: cfg.Cache, logger: logger, client: client, decrypt: cfg.Decrypt}
}

// Fetch downloads ref.URL unless ref.Hash is already cached, verifies the
// bundle's canonical hash and installs it in the cache.
func (s *SignedURLSource) Fetch(ctx context.Context, tk tenancy.Key, ref authn.SkillRef) (fs.FS, error) {
	if err := validateNameHash(ref); err != nil {
		return nil, err
	}
	if ref.URL == "" {
		return nil, fmt.Errorf("%w: skill URL is empty", ErrInvalidRef)
	}
	if s.cache != nil {
		fsys, ok, err := cachedBundle(ctx, s.cache, tk, ref, s.logger)
		if err != nil || ok {
			return fsys, err
		}
	}

	data, err := s.read(ctx, ref.URL)
	if err != nil {
		return nil, err
	}
	return installBundle(tk, ref, data, s.cache, s.logger)
}

// read fetches the URL and returns at most maxBundleBytes. Every error it
// returns is one of this package's sentinels, because net/http's errors embed
// the request URL.
func (s *SignedURLSource) read(ctx context.Context, rawURL string) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed skill URL", ErrInvalidRef)
	}
	if !s.allows(u) {
		return nil, ErrHostNotAllowed
	}
	if u.Scheme == "file" {
		return readFileURL(u)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed skill URL", ErrInvalidRef)
	}
	res, err := s.client.Do(req)
	if err != nil {
		if errors.Is(err, errRedirectRefused) {
			return nil, ErrRedirect
		}
		// Deliberately not wrapping err: *url.Error includes the URL.
		return nil, ErrFetchFailed
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: status %d", ErrFetchFailed, res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxBundleBytes+1))
	if err != nil {
		return nil, ErrFetchFailed
	}
	if int64(len(data)) > maxBundleBytes {
		return nil, ErrBundleTooLarge
	}
	if s.decrypt != nil {
		data, err = s.decrypt(data)
		if err != nil {
			// The app's ciphertext is a bundle the runtime could not open;
			// its host and bytes stay out of the error.
			return nil, fmt.Errorf("%w: encrypted bundle cannot be decrypted", ErrFetchFailed)
		}
		if int64(len(data)) > maxBundleBytes {
			return nil, ErrBundleTooLarge
		}
	}
	return data, nil
}

// allows reports whether the URL's scheme and host are approved. A URL with
// userinfo is refused: it would carry a credential into an error or a proxy
// log even when the host is right.
func (s *SignedURLSource) allows(u *url.URL) bool {
	if u.User != nil {
		return false
	}
	if u.Scheme == "file" {
		for _, host := range s.hosts {
			if host == "file" {
				return true
			}
		}
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	withPort := strings.ToLower(u.Host)
	for _, allowed := range s.hosts {
		if allowed == host || allowed == withPort {
			return true
		}
	}
	return false
}

// errRedirectRefused is the CheckRedirect sentinel; net/http wraps it in a
// *url.Error, which is why read checks errors.Is before replacing the error.
var errRedirectRefused = errors.New("skills: redirect refused")

func noRedirectClient() *http.Client {
	return &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			// No proxy: the request must come from the process whose host
			// allowlist was checked.
			Proxy:                 nil,
			DisableCompression:    true,
			MaxIdleConns:          4,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
			ExpectContinueTimeout: time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errRedirectRefused
		},
	}
}

// readFileURL reads a development file:// bundle. The scheme is only reachable
// when SKILL_URL_HOSTS contains "file".
func readFileURL(u *url.URL) ([]byte, error) {
	if u.Host != "" && u.Host != "localhost" {
		return nil, fmt.Errorf("%w: file URL names a host", ErrInvalidRef)
	}
	info, err := os.Stat(u.Path) //nolint:gosec // file:// is enabled only by a developer setting SKILL_URL_HOSTS=file.
	if err != nil {
		return nil, ErrFetchFailed
	}
	if !info.Mode().IsRegular() || info.Size() > maxBundleBytes {
		return nil, ErrBundleTooLarge
	}
	data, err := os.ReadFile(u.Path) //nolint:gosec // see os.Stat above.
	if err != nil {
		return nil, ErrFetchFailed
	}
	return data, nil
}

// DirSource reads skills from local directories. It is the development and
// test source: it still computes and verifies the canonical hash, so a run
// exercised with it takes the same verification path.
type DirSource struct {
	roots []string
}

// NewDirSource returns a source rooted at one or more directories whose
// children are skill folders (SKILLS_DIR's comma-separated list).
func NewDirSource(roots ...string) *DirSource { return &DirSource{roots: roots} }

// Fetch reads <root>/<name> from the one root that holds it, verifies its
// canonical hash and returns it. A name present in two roots is refused, as
// LoadCatalogDirs refuses it.
func (s *DirSource) Fetch(_ context.Context, _ tenancy.Key, ref authn.SkillRef) (fs.FS, error) {
	if err := validateNameHash(ref); err != nil {
		return nil, err
	}
	dir := ""
	for _, root := range s.roots {
		candidate := filepath.Join(root, ref.Name)
		info, err := os.Stat(candidate)
		if err != nil || !info.IsDir() {
			continue
		}
		if dir != "" {
			return nil, fmt.Errorf("%w: skill %q is in two SKILLS_DIR directories: %s and %s", ErrFetchFailed, ref.Name, dir, candidate)
		}
		dir = candidate
	}
	if dir == "" {
		return nil, fmt.Errorf("%w: skill %q is not in SKILLS_DIR", ErrFetchFailed, ref.Name)
	}
	fsys := os.DirFS(dir)
	hashed, err := skillhash.FromDir(fsys)
	if err != nil {
		return nil, fmt.Errorf("skills: hash %q: %w", ref.Name, err)
	}
	if hashed.Hash != ref.Hash {
		slog.Warn(hashMismatchLog)
		return nil, ErrHashMismatch
	}
	return fsys, nil
}

// EndpointSource fetches skills from a central skill service, for the case
// where one appears later. The endpoint is operator configuration, not a value
// from a token, so its host is not subject to SKILL_URL_HOSTS.
type EndpointSource struct {
	endpoint string
	token    string
	cache    *Cache
	logger   *slog.Logger
	client   *http.Client
}

// NewEndpointSource returns a source that asks
// GET {endpoint}/skills/{name}/{hash} with the runtime's service token.
func NewEndpointSource(endpoint, token string, cache *Cache, logger *slog.Logger) *EndpointSource {
	if logger == nil {
		logger = slog.Default()
	}
	return &EndpointSource{
		endpoint: strings.TrimRight(endpoint, "/"),
		token:    token,
		cache:    cache,
		logger:   logger,
		client:   noRedirectClient(),
	}
}

// Fetch downloads, verifies and caches one skill bundle.
func (s *EndpointSource) Fetch(ctx context.Context, tk tenancy.Key, ref authn.SkillRef) (fs.FS, error) {
	if err := validateNameHash(ref); err != nil {
		return nil, err
	}
	if s.endpoint == "" {
		return nil, errors.New("skills: SKILLS_ENDPOINT is empty")
	}
	if s.cache != nil {
		fsys, ok, err := cachedBundle(ctx, s.cache, tk, ref, s.logger)
		if err != nil || ok {
			return fsys, err
		}
	}

	rawURL := s.endpoint + "/skills/" + url.PathEscape(ref.Name) + "/" + url.PathEscape(ref.Hash)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed endpoint", ErrInvalidRef)
	}
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	res, err := s.client.Do(req)
	if err != nil {
		if errors.Is(err, errRedirectRefused) {
			return nil, ErrRedirect
		}
		return nil, ErrFetchFailed
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: status %d", ErrFetchFailed, res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxBundleBytes+1))
	if err != nil {
		return nil, ErrFetchFailed
	}
	if int64(len(data)) > maxBundleBytes {
		return nil, ErrBundleTooLarge
	}
	return installBundle(tk, ref, data, s.cache, s.logger)
}

// validateNameHash checks the parts of a reference every source uses. The name
// reaches a PATH component and a cache key; the hash reaches a cache path.
func validateNameHash(ref authn.SkillRef) error {
	if !natsx.ValidID(ref.Name) {
		return fmt.Errorf("%w: skill name", ErrInvalidRef)
	}
	if _, ok := cacheEntry(ref.Hash); !ok {
		return fmt.Errorf("%w: want sha256:<64 lowercase hex>", ErrInvalidHash)
	}
	return nil
}

// installBundle extracts a downloaded bundle, verifies its canonical hash and
// moves it into the cache. On any failure the temporary directory is removed.
func installBundle(tk tenancy.Key, ref authn.SkillRef, data []byte, cache *Cache, logger *slog.Logger) (fs.FS, error) {
	var (
		dir string
		err error
	)
	if cache != nil {
		dir, err = cache.TempDir()
	} else {
		dir, err = os.MkdirTemp("", "agent-runtime-skill-")
	}
	if err != nil {
		return nil, fmt.Errorf("skills: temporary directory: %w", err)
	}
	installed := false
	defer func() {
		if !installed {
			_ = os.RemoveAll(dir)
		}
	}()

	if err := extractTarGz(data, dir); err != nil {
		return nil, err
	}
	hashed, err := skillhash.FromDir(os.DirFS(dir))
	if err != nil {
		return nil, fmt.Errorf("skills: hash downloaded bundle: %w", err)
	}
	if hashed.Hash != ref.Hash {
		if logger == nil {
			logger = slog.Default()
		}
		logger.Warn(hashMismatchLog)
		return nil, ErrHashMismatch
	}

	if cache == nil {
		// Without a cache nothing stays on disk: the verified files are served
		// from memory and the directory is removed by the deferred cleanup.
		return memoryFS(hashed), nil
	}
	if err := cache.Put(tk, ref.Hash, dir); err != nil {
		return nil, err
	}
	installed = true
	fsys, ok, err := cache.Get(tk, ref.Hash)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("skills: verified bundle is not in the cache")
	}
	return fsys, nil
}

// hashMismatchLog is logged when a fetched bundle is not the approved version.
// It names no skill, hash or URL; the record's correlation id ties it to its
// run.
const hashMismatchLog = "skills: bundle does not match its approved version"

// cachedBundle is a source's cache lookup for the run's tenant. A corrupt entry
// is evicted, counted and logged, and reported as a miss so the source fetches
// again; an entry that could not be evicted fails the load closed.
func cachedBundle(ctx context.Context, cache *Cache, tk tenancy.Key, ref authn.SkillRef, logger *slog.Logger) (fs.FS, bool, error) {
	if tk.IsZero() || !natsx.ValidID(tk.String()) {
		return nil, false, fmt.Errorf("%w: tenant key", ErrInvalidRef)
	}
	fsys, ok, err := cache.Get(tk, ref.Hash)
	if errors.Is(err, ErrCacheCorrupt) {
		reportIntegrity(ctx, logger, telemetry.SkillStoreLayerCache)
		return nil, false, nil
	}
	return fsys, ok, err
}

// extractTarGz writes a gzip-compressed tar below dest through os.Root. Names
// are validated before anything is created, and links are refused rather than
// recreated.
func extractTarGz(data []byte, dest string) error {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return ErrNotGzip
	}
	defer func() { _ = gz.Close() }()

	root, err := os.OpenRoot(dest)
	if err != nil {
		return fmt.Errorf("skills: open extraction root: %w", err)
	}
	defer func() { _ = root.Close() }()

	tr := tar.NewReader(io.LimitReader(gz, maxBundleBytes+1))
	var written int64
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return ErrMalformedBundle
		}
		name, ok := cleanBundlePath(header.Name)
		if !ok || strings.ContainsRune(header.Name, '\\') {
			return ErrUnsafeBundle
		}

		switch header.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(name, 0o755); err != nil {
				return fmt.Errorf("skills: create %s: %w", name, err)
			}
		case tar.TypeReg, tar.TypeRegA: //nolint:staticcheck // old tar writers use TypeRegA.
			if header.Size < 0 || header.Size > maxBundleBytes-written {
				return ErrBundleTooLarge
			}
			if parent := path.Dir(name); parent != "." {
				if err := root.MkdirAll(parent, 0o755); err != nil {
					return fmt.Errorf("skills: create %s: %w", parent, err)
				}
			}
			mode := os.FileMode(0o644)
			if header.Mode&0o111 != 0 {
				mode = 0o755
			}
			file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
			if err != nil {
				return fmt.Errorf("skills: create %s: %w", name, err)
			}
			n, copyErr := io.Copy(file, tr) //nolint:gosec // header.Size is checked against maxBundleBytes above.
			closeErr := file.Close()
			if copyErr != nil {
				return ErrMalformedBundle
			}
			if closeErr != nil {
				return fmt.Errorf("skills: close %s: %w", name, closeErr)
			}
			if n != header.Size {
				return ErrMalformedBundle
			}
			written += n
		default:
			// Symlinks, hardlinks, devices and FIFOs have no place in a skill
			// bundle, and in an archive they are how extraction escapes.
			return ErrUnsafeBundle
		}
	}
}
