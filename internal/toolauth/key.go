package toolauth

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/laenenai/agent-runtime/internal/baoauth"
)

// Environment variables the runtime reads for its signing keys. The file form
// is what development and a host with a mounted secret use; the OpenBao form is
// for production, where the key never reaches a file on disk.
const (
	// EnvKeyFile is the current key's PKCS#8 PEM file (mode 0600).
	EnvKeyFile = "TOOL_SIGNING_KEY_FILE"
	// EnvKeyID overrides the kid the current key is published under. When it
	// is empty the RFC 7638 thumbprint is used.
	EnvKeyID = "TOOL_SIGNING_KID"
	// EnvPreviousKeyFile is the key being rotated out. Its public half stays
	// in the JWKS until the longest previous token has expired.
	EnvPreviousKeyFile = "TOOL_SIGNING_PREVIOUS_KEY_FILE"
	// EnvPreviousKeyID overrides the previous key's kid.
	EnvPreviousKeyID = "TOOL_SIGNING_PREVIOUS_KID"
	// EnvBaoPath is the OpenBao KV v2 path holding the key material. It is used
	// only when no key file is configured.
	EnvBaoPath = "TOOL_SIGNING_KEY_BAO"

	baoMaxBytes = 1 << 20
	baoTimeout  = 10 * time.Second
)

// LoadSignerFromEnv loads the runtime's signing key from the first configured
// source: TOOL_SIGNING_KEY_FILE, then TOOL_SIGNING_KEY_BAO. It returns nil, nil
// when neither is set, so a deployment that does not mount MCP tools can start
// without a key; the caller decides whether a gateway requires one.
func LoadSignerFromEnv(ctx context.Context) (*Signer, error) {
	if file := os.Getenv(EnvKeyFile); file != "" {
		current, err := readPrivateKeyFile(file)
		if err != nil {
			return nil, err
		}
		var previous ed25519.PrivateKey
		if prevFile := os.Getenv(EnvPreviousKeyFile); prevFile != "" {
			previous, err = readPrivateKeyFile(prevFile)
			if err != nil {
				return nil, err
			}
		} else if os.Getenv(EnvPreviousKeyID) != "" {
			return nil, errors.New("toolauth: a previous key id requires a previous key file")
		}
		return parseWithPrevious(current, os.Getenv(EnvKeyID), previous, os.Getenv(EnvPreviousKeyID)), nil
	}

	if path := os.Getenv(EnvBaoPath); path != "" {
		return loadSignerFromBao(ctx, path)
	}
	return nil, nil
}

// readPrivateKeyFile reads one Ed25519 private key. The file must not be
// readable by group or others: a signing key that another local account can
// read is not a secret.
func readPrivateKeyFile(path string) (ed25519.PrivateKey, error) {
	//nolint:gosec // the path is operator configuration, never request data
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("toolauth: stat signing key %s: %w", path, err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("toolauth: signing key %s must be mode 0600", path)
	}
	data, err := os.ReadFile(path) //nolint:gosec // the path is operator configuration, checked above
	if err != nil {
		return nil, fmt.Errorf("toolauth: read signing key %s: %w", path, err)
	}
	return ParsePrivateKey(data)
}

// ParsePrivateKey decodes an Ed25519 private key from PKCS#8 PEM, or from a raw
// RFC 8032 seed or private key. It never includes the key bytes in an error.
func ParsePrivateKey(data []byte) (ed25519.PrivateKey, error) {
	if block, _ := pem.Decode(data); block != nil {
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("toolauth: parse PKCS#8 key: %w", err)
		}
		key, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("toolauth: key is not Ed25519")
		}
		if len(key) != ed25519.PrivateKeySize {
			return nil, errors.New("toolauth: Ed25519 key has the wrong length")
		}
		return append(ed25519.PrivateKey(nil), key...), nil
	}

	switch len(data) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(data), nil
	case ed25519.PrivateKeySize:
		return append(ed25519.PrivateKey(nil), data...), nil
	default:
		return nil, errors.New("toolauth: key is not PEM or a raw Ed25519 key")
	}
}

// baoSecret is the KV v2 payload this package expects:
//
//	{"data":{"data":{"current":"<PKCS#8 PEM>","current_kid":"...",
//	                  "previous":"<PKCS#8 PEM>","previous_kid":"..."}}}
//
// current is required; previous is optional.
type baoSecret struct {
	Data struct {
		Data struct {
			Current     string `json:"current"`
			CurrentKID  string `json:"current_kid"`
			Previous    string `json:"previous"`
			PreviousKID string `json:"previous_kid"`
		} `json:"data"`
	} `json:"data"`
}

// loadSignerFromBao reads the signing key from OpenBao's KV v2 API. The address
// and token come from BAO_ADDR/BAO_TOKEN, falling back to the OPENBAO_* names.
// A production policy may allow the runtime to read this one path only.
func loadSignerFromBao(ctx context.Context, path string) (*Signer, error) {
	baoCfg := baoauth.ConfigFromEnv()
	baoCfg.Address = firstEnv("BAO_ADDR", "OPENBAO_ADDR")
	baoCfg.Token = firstEnv("BAO_TOKEN", "OPENBAO_TOKEN")
	if baoCfg.Address == "" {
		return nil, errors.New("toolauth: " + EnvBaoPath + " requires BAO_ADDR and OpenBao auth")
	}
	tokens, err := baoauth.NewTokenSource(baoCfg)
	if err != nil {
		return nil, fmt.Errorf("toolauth: OpenBao auth: %w", err)
	}
	client, err := baoauth.NewHTTPClient(baoCfg.CACert, baoTimeout)
	if err != nil {
		return nil, fmt.Errorf("toolauth: OpenBao HTTP client: %w", err)
	}
	addr := baoCfg.Address
	base, err := url.Parse(addr)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") {
		return nil, errors.New("toolauth: BAO_ADDR must be an http or https URL")
	}
	endpoint := strings.TrimRight(addr, "/") + "/v1/" + strings.TrimLeft(path, "/")

	ctx, cancel := context.WithTimeout(ctx, baoTimeout)
	defer cancel()
	//nolint:gosec // BAO_ADDR is operator configuration, never request data
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("toolauth: bao request: %w", err)
	}
	//nolint:gosec // the URL is BAO_ADDR, operator configuration
	res, err := baoauth.Do(client, req, tokens)
	if err != nil {
		return nil, fmt.Errorf("toolauth: bao fetch: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("toolauth: bao fetch: status %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, baoMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("toolauth: bao read: %w", err)
	}
	if len(body) > baoMaxBytes {
		return nil, errors.New("toolauth: bao response exceeds the size limit")
	}
	var secret baoSecret
	if err := json.Unmarshal(body, &secret); err != nil {
		return nil, fmt.Errorf("toolauth: bao decode: %w", err)
	}
	if secret.Data.Data.Current == "" {
		return nil, errors.New("toolauth: bao secret has no current key")
	}
	current, err := ParsePrivateKey([]byte(secret.Data.Data.Current))
	if err != nil {
		return nil, err
	}
	var previous ed25519.PrivateKey
	if secret.Data.Data.Previous != "" {
		previous, err = ParsePrivateKey([]byte(secret.Data.Data.Previous))
		if err != nil {
			return nil, err
		}
	}
	return parseWithPrevious(current, secret.Data.Data.CurrentKID, previous, secret.Data.Data.PreviousKID), nil
}

// firstEnv returns the first non-empty environment value.
func firstEnv(keys ...string) string {
	for _, key := range keys {
		if value := os.Getenv(key); value != "" {
			return value
		}
	}
	return ""
}
