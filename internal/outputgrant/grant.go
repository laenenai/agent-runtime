// Package outputgrant delivers a run's exports to the app's storage through
// the presigned POST policy the app supplied (spec §13a).
//
// The grant is a bearer credential. Nothing in this package logs it, includes
// it in an error, or returns it with an artifact: errors name a class and, at
// most, an HTTP status. Files are encrypted to the app's age recipient while
// they are prepared for the multipart upload, so the plaintext never reaches
// the app's bucket and its sha256 can still be checked after decryption.
package outputgrant

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/laenenai/agent-runtime/internal/netguard"
)

// The package's refusals. Their text is safe to return to a caller: none of
// them embeds the URL, the signed fields or the file.
var (
	// ErrRecipientRequired is the fail-closed answer to a grant that would
	// upload plaintext while output encryption is required.
	ErrRecipientRequired = errors.New("output grant needs a recipient key")
	// ErrExpired reports a grant whose policy has passed.
	ErrExpired = errors.New("output grant expired")
	// ErrHostNotAllowed reports a URL whose host OUTPUT_URL_HOSTS does not
	// name. An empty allowlist refuses every URL.
	ErrHostNotAllowed = errors.New("output grant host is not allowed")
	// ErrInvalid reports a malformed grant: no key template, a relative URL,
	// userinfo, a non-positive size bound, or a bad recipient key.
	ErrInvalid = errors.New("output grant is not valid")
	// ErrTooLarge reports an export larger than the grant's max_bytes, or one
	// whose encrypted form would not fit.
	ErrTooLarge = errors.New("export is larger than the output grant allows")
	// ErrUploadFailed reports a storage answer outside 2xx or a transport
	// failure. The HTTP status is added where one exists.
	ErrUploadFailed = errors.New("output upload failed")
)

// defaultTimeout bounds one upload: DNS, connect, the body and the response.
const defaultTimeout = 2 * time.Minute

// Grant mirrors the wire OutputGrant. It is a plain struct because it crosses
// Restate's JSON boundary as part of a run input.
type Grant struct {
	URL       string            `json:"url"`
	Fields    map[string]string `json:"fields"`
	MaxBytes  int64             `json:"max_bytes"`
	Expires   time.Time         `json:"expires"`
	Recipient string            `json:"recipient,omitempty"`
}

// Artifact is one delivered export. Key is the object key in the app's bucket
// after ${filename} was expanded; Sha256 and Size describe the plaintext, so
// the app can verify after decrypting.
type Artifact struct {
	Name   string `json:"name"`
	Key    string `json:"key"`
	Size   int64  `json:"size"`
	Sha256 string `json:"sha256"`
}

// maxGrantBytes is the contract's UploadGrant bound: 5 GiB, the S3 POST object
// maximum (README §2.4). The runtime has no smaller export cap of its own.
const maxGrantBytes = 5368709120

// Config is the policy around grants. The zero value refuses plaintext
// grants (encryption required) and every host, which is the safe default for
// a misconfiguration.
type Config struct {
	// RequireEncryption refuses a grant with no recipient unless the tenant
	// opted out. cmd/runtime defaults it to true; tests set it explicitly.
	RequireEncryption bool
	// PlaintextTenants is OUTPUT_PLAINTEXT_TENANTS: tenants that explicitly
	// accept plaintext outputs. Every such delivery is recorded in audit.
	PlaintextTenants []string
	// AllowedHosts is OUTPUT_URL_HOSTS: exact host names, with or without a
	// port. It is compared case-insensitively.
	AllowedHosts []string
	// AllowPrivate is OUTPUT_ALLOW_PRIVATE, the development escape hatch.
	// False (the default) still allows private RFC1918/ULA storage — the
	// allowlisted on-prem endpoint — while refusing loopback, link-local,
	// unspecified and multicast answers. True permits any address, for a
	// development stack with SeaweedFS on localhost.
	AllowPrivate bool
	// Client overrides the HTTP client. Nil uses the netguard client.
	Client *http.Client
	// Now overrides the clock for tests. Nil uses time.Now.
	Now func() time.Time
}

// Uploader delivers exports for the configured policy.
type Uploader struct {
	requireEncryption bool
	plaintextTenants  map[string]bool
	allowPrivate      bool
	hosts             []string
	client            *http.Client
	now               func() time.Time
}

// NewUploader builds an uploader. A nil client becomes a redirect-refusing
// netguard client with the NotLocal policy: the grant's host was allowlisted,
// so its private on-prem address is reachable, while a DNS answer that points
// at loopback, the link, the metadata service or multicast is refused.
func NewUploader(cfg Config) *Uploader {
	hosts := make([]string, 0, len(cfg.AllowedHosts))
	for _, host := range cfg.AllowedHosts {
		if host = strings.ToLower(strings.TrimSpace(host)); host != "" {
			hosts = append(hosts, host)
		}
	}
	plaintext := make(map[string]bool, len(cfg.PlaintextTenants))
	for _, tenant := range cfg.PlaintextTenants {
		if tenant = strings.TrimSpace(tenant); tenant != "" {
			plaintext[tenant] = true
		}
	}
	if cfg.AllowPrivate {
		slog.Warn("outputgrant: OUTPUT_ALLOW_PRIVATE is enabled; it also lifts the metadata-address block",
			"address_policy", "allow_all")
	}
	client := cfg.Client
	if client == nil {
		allow := netguard.NotLocal
		if cfg.AllowPrivate {
			allow = func(netip.Addr) bool { return true }
		}
		client = netguard.ClientWithPolicy(defaultTimeout, allow)
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Uploader{
		requireEncryption: cfg.RequireEncryption,
		plaintextTenants:  plaintext,
		allowPrivate:      cfg.AllowPrivate,
		hosts:             hosts,
		client:            client,
		now:               now,
	}
}

// Encrypts reports whether this grant's exports are encrypted for tenant.
// With no recipient, only an explicit plaintext tenant is accepted when
// encryption is required.
func (u *Uploader) Encrypts(g Grant, _ string) bool {
	return g.Recipient != ""
}

// Check validates the grant before a run starts. It is the same check Upload
// repeats, so an expired policy is refused clearly rather than surfacing as a
// storage error after the work is done.
func (u *Uploader) Check(g Grant, tenant string) error {
	if err := u.checkURL(g); err != nil {
		return err
	}
	if g.MaxBytes <= 0 {
		return fmt.Errorf("%w: max_bytes must be positive", ErrInvalid)
	}
	if g.MaxBytes > maxGrantBytes {
		return fmt.Errorf("%w: max_bytes exceeds 5 GiB", ErrInvalid)
	}
	if g.Expires.IsZero() || !g.Expires.After(u.now()) {
		return ErrExpired
	}
	key, ok := g.Fields["key"]
	if !ok || !strings.Contains(key, "${filename}") {
		return fmt.Errorf("%w: fields[key] must contain ${filename}", ErrInvalid)
	}
	if g.Recipient == "" {
		if u.requireEncryption && !u.plaintextTenants[tenant] {
			return ErrRecipientRequired
		}
		return nil
	}
	if _, err := age.ParseX25519Recipient(g.Recipient); err != nil { //nolint:staticcheck // X25519 is the required wire format (design §13a).
		return fmt.Errorf("%w: recipient is not an age X25519 key", ErrInvalid)
	}
	return nil
}

// checkURL refuses every URL whose scheme, userinfo or host is not approved.
func (u *Uploader) checkURL(g Grant) error {
	parsed, err := url.Parse(g.URL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return fmt.Errorf("%w: url must be an absolute http or https URL", ErrInvalid)
	}
	if parsed.Scheme != "https" && !u.allowPrivate {
		return fmt.Errorf("%w: url must use https", ErrInvalid)
	}
	if parsed.User != nil {
		return fmt.Errorf("%w: url must not carry userinfo", ErrInvalid)
	}
	host := strings.ToLower(parsed.Hostname())
	withPort := strings.ToLower(parsed.Host)
	for _, allowed := range u.hosts {
		if allowed == host || allowed == withPort {
			return nil
		}
	}
	return ErrHostNotAllowed
}

// Upload streams one export to the app's storage and returns what the app
// needs to find and verify it.
//
// When a recipient is set the source is read exactly once into the digest and
// age's encryptor, so only ciphertext is ever spooled. The plaintext spool
// exists only for the explicit OUTPUT_PLAINTEXT_TENANTS opt-out, where nothing
// is encrypted anyway. Every temporary file lives in a 0700 directory that is
// removed on every return path.
func (u *Uploader) Upload(ctx context.Context, tenant string, g Grant, name string, r io.Reader, size int64) (Artifact, error) {
	if err := u.Check(g, tenant); err != nil {
		return Artifact{}, err
	}
	if !validName(name) {
		return Artifact{}, fmt.Errorf("%w: export name is not a plain file name", ErrInvalid)
	}
	key, err := resolveKey(g.Fields["key"], name)
	if err != nil {
		return Artifact{}, err
	}

	dir, err := os.MkdirTemp("", "outputgrant-*")
	if err != nil {
		return Artifact{}, errors.New("output upload failed: cannot stage the export")
	}
	defer func() { _ = os.RemoveAll(dir) }()

	digest := sha256.New()
	var (
		payload     *os.File
		payloadSize int64
		written     int64
	)
	if g.Recipient != "" {
		recipient, err := age.ParseX25519Recipient(g.Recipient) //nolint:staticcheck // X25519 is the required wire format (design §13a).
		if err != nil {
			return Artifact{}, fmt.Errorf("%w: recipient is not an age X25519 key", ErrInvalid)
		}
		ciphertext, err := createTemp(dir, "cipher-*")
		if err != nil {
			return Artifact{}, errors.New("output upload failed: cannot stage the encrypted export")
		}
		defer func() { _ = ciphertext.Close() }()
		encryptor, err := age.Encrypt(ciphertext, recipient)
		if err != nil {
			return Artifact{}, fmt.Errorf("%w: encrypt the export", ErrUploadFailed)
		}
		// One pass: the plaintext goes to the digest and the encryptor; only
		// the encryptor's output reaches the file. The limit is on the
		// plaintext, so an oversized export is refused before it can fill the
		// disk.
		written, err = io.Copy(io.MultiWriter(digest, encryptor), io.LimitReader(r, g.MaxBytes+1))
		if err != nil {
			_ = encryptor.Close()
			return Artifact{}, fmt.Errorf("%w: read the export", ErrUploadFailed)
		}
		if written > g.MaxBytes {
			_ = encryptor.Close()
			return Artifact{}, ErrTooLarge
		}
		if size >= 0 && written != size {
			_ = encryptor.Close()
			return Artifact{}, fmt.Errorf("%w: export size changed while uploading", ErrUploadFailed)
		}
		if err := encryptor.Close(); err != nil {
			return Artifact{}, fmt.Errorf("%w: finish encrypting the export", ErrUploadFailed)
		}
		info, err := ciphertext.Stat()
		if err != nil {
			return Artifact{}, fmt.Errorf("%w: encrypted export size", ErrUploadFailed)
		}
		// The policy's content-length-range applies to the ciphertext: the
		// object the app's bucket stores must fit too.
		if info.Size() > g.MaxBytes {
			return Artifact{}, ErrTooLarge
		}
		payload, payloadSize = ciphertext, info.Size()
	} else {
		plain, err := createTemp(dir, "plain-*")
		if err != nil {
			return Artifact{}, errors.New("output upload failed: cannot stage the export")
		}
		defer func() { _ = plain.Close() }()
		written, err = io.Copy(io.MultiWriter(plain, digest), io.LimitReader(r, g.MaxBytes+1))
		if err != nil {
			return Artifact{}, fmt.Errorf("%w: read the export", ErrUploadFailed)
		}
		if written > g.MaxBytes {
			return Artifact{}, ErrTooLarge
		}
		if size >= 0 && written != size {
			return Artifact{}, fmt.Errorf("%w: export size changed while uploading", ErrUploadFailed)
		}
		payload, payloadSize = plain, written
	}

	if _, err := payload.Seek(0, io.SeekStart); err != nil {
		return Artifact{}, fmt.Errorf("%w: rewind the export", ErrUploadFailed)
	}
	if err := u.post(ctx, g, key, name, payload, payloadSize); err != nil {
		return Artifact{}, err
	}
	return Artifact{
		Name:   name,
		Key:    key,
		Size:   written,
		Sha256: hex.EncodeToString(digest.Sum(nil)),
	}, nil
}

// createTemp makes a 0600 file in the upload's private staging directory.
func createTemp(dir, pattern string) (*os.File, error) {
	file, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return nil, err
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		_ = os.Remove(file.Name())
		return nil, err
	}
	return file, nil
}

// post sends the multipart form. The body is assembled from the field headers,
// the payload and the closing boundary, so the request streams and its
// Content-Length is computed rather than spooled.
func (u *Uploader) post(ctx context.Context, g Grant, key, name string, payload *os.File, payloadSize int64) error {
	var head bytes.Buffer
	w := multipart.NewWriter(&head)
	for field, value := range g.Fields {
		if field == "key" {
			value = key
		}
		if err := w.WriteField(field, value); err != nil {
			return fmt.Errorf("%w: encode the form", ErrUploadFailed)
		}
	}
	// CreateFormFile writes the file part's headers into head. The payload and
	// the closing boundary follow it directly; that is exactly the byte
	// sequence Close would produce, without ever buffering the payload.
	if _, err := w.CreateFormFile("file", name); err != nil {
		return fmt.Errorf("%w: encode the file part", ErrUploadFailed)
	}
	prefix := append([]byte(nil), head.Bytes()...)
	tail := []byte("\r\n--" + w.Boundary() + "--\r\n")
	body := io.MultiReader(
		bytes.NewReader(prefix),
		io.NewSectionReader(payload, 0, payloadSize),
		bytes.NewReader(tail),
	)
	contentLength := int64(len(prefix)) + payloadSize + int64(len(tail))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.URL, body)
	if err != nil {
		return fmt.Errorf("%w: build the request", ErrUploadFailed)
	}
	req.ContentLength = contentLength
	req.Header.Set("Content-Type", w.FormDataContentType())
	// A redirect would replay the signed fields and the export to whatever
	// host the storage named. The grant is for one allowlisted URL; any 3xx
	// is a failed upload.
	client := *u.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		// Deliberately not wrapping err: *url.Error contains the URL.
		return fmt.Errorf("%w: storage unreachable", ErrUploadFailed)
	}
	defer func() { _ = res.Body.Close() }()
	// Drain a bounded amount so the connection can be reused; the body may
	// echo request details, so it is never included in the error.
	_, _ = io.CopyN(io.Discard, res.Body, 4<<10)
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("%w: status %d", ErrUploadFailed, res.StatusCode)
	}
	return nil
}

// resolveKey expands the grant's ${filename} template and refuses a key that
// could escape the prefix the policy names.
func resolveKey(template, name string) (string, error) {
	key := strings.ReplaceAll(template, "${filename}", name)
	if key == "" || strings.HasPrefix(key, "/") || strings.Contains(key, `\`) {
		return "", fmt.Errorf("%w: object key is not a relative key", ErrInvalid)
	}
	clean := path.Clean(key)
	if clean != key || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("%w: object key escapes its prefix", ErrInvalid)
	}
	prefix, _, _ := strings.Cut(template, "${filename}")
	if !strings.HasPrefix(key, prefix) {
		return "", fmt.Errorf("%w: object key escapes its prefix", ErrInvalid)
	}
	return key, nil
}

// validName accepts one path segment: the object key is built from it, so a
// separator or a parent reference must never reach the template.
func validName(name string) bool {
	switch name {
	case "", ".", "..", "/":
		return false
	}
	if len(name) > 255 || strings.ContainsAny(name, "/\\") || strings.ContainsRune(name, 0) {
		return false
	}
	return path.Base(name) == name
}
