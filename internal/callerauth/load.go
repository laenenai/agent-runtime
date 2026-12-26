package callerauth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/laenenai/agent-runtime/internal/baoauth"
	"github.com/laenenai/agent-runtime/internal/toolauth"
)

// The environment the processes read. The file form is for development and a
// host with a mounted secret; the OpenBao form is for production, where a
// private key never reaches a file. These keys are separate from the tool
// signing key (TOOL_SIGNING_*): they sign nothing an app ever receives.
const (
	// EnvSigningKeyFile is the caller's PKCS#8 PEM private key (mode 0600).
	EnvSigningKeyFile = "CALLER_SIGNING_KEY_FILE"
	// EnvSigningKeyID is the kid the key is listed under in the registry.
	EnvSigningKeyID = "CALLER_SIGNING_KID"
	// EnvSigningKeyBao is an OpenBao KV v2 path holding {"key": PEM, "kid": ...}.
	EnvSigningKeyBao = "CALLER_SIGNING_KEY_BAO"
	// EnvRegistryFile is the verifier's caller registry (RegistryDoc JSON).
	EnvRegistryFile = "CALLER_REGISTRY_FILE"
	// EnvRegistryBao is an OpenBao KV v2 path holding {"registry": "<JSON>"}.
	EnvRegistryBao = "CALLER_REGISTRY_BAO"

	baoMaxBytes = 1 << 20
	baoTimeout  = 10 * time.Second
)

// LoadSignerFromEnv loads role's signing key from CALLER_SIGNING_KEY_FILE (with
// CALLER_SIGNING_KID) or CALLER_SIGNING_KEY_BAO. It returns nil, nil when
// neither is set; the caller decides whether that is allowed.
func LoadSignerFromEnv(ctx context.Context, role Role) (*Signer, error) {
	if file := os.Getenv(EnvSigningKeyFile); file != "" {
		key, err := readPrivateKeyFile(file)
		if err != nil {
			return nil, err
		}
		kid := os.Getenv(EnvSigningKeyID)
		if kid == "" {
			return nil, errors.New("callerauth: " + EnvSigningKeyID + " is required with " + EnvSigningKeyFile)
		}
		return NewSigner(role, kid, key)
	}
	if path := os.Getenv(EnvSigningKeyBao); path != "" {
		var secret struct {
			Key string `json:"key"`
			KID string `json:"kid"`
		}
		if err := readBao(ctx, path, &secret); err != nil {
			return nil, err
		}
		if secret.Key == "" || secret.KID == "" {
			return nil, errors.New("callerauth: the signing key secret needs key and kid")
		}
		key, err := toolauth.ParsePrivateKey([]byte(secret.Key))
		if err != nil {
			return nil, errors.New("callerauth: the signing key secret is not an Ed25519 key")
		}
		return NewSigner(role, secret.KID, key)
	}
	return nil, nil
}

// LoadRegistryFromEnv loads the caller registry from CALLER_REGISTRY_FILE or
// CALLER_REGISTRY_BAO. It returns nil, nil when neither is set.
func LoadRegistryFromEnv(ctx context.Context) (*Registry, error) {
	if file := os.Getenv(EnvRegistryFile); file != "" {
		raw, err := os.ReadFile(file) //nolint:gosec // the path is operator configuration, never request data
		if err != nil {
			return nil, fmt.Errorf("callerauth: read registry: %w", err)
		}
		return ParseRegistry(raw)
	}
	if path := os.Getenv(EnvRegistryBao); path != "" {
		var secret struct {
			Registry string `json:"registry"`
		}
		if err := readBao(ctx, path, &secret); err != nil {
			return nil, err
		}
		if secret.Registry == "" {
			return nil, errors.New("callerauth: the registry secret has no registry")
		}
		return ParseRegistry([]byte(secret.Registry))
	}
	return nil, nil
}

// NewEphemeralSigner returns a signer with a fresh key, for a development
// process with no configured key. Its public key is known only to the process
// that made it.
func NewEphemeralSigner(role Role, kid string) (*Signer, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("callerauth: generate key: %w", err)
	}
	return NewSigner(role, kid, key)
}

// RegistryFor builds a registry from signers, each allowed allow. It is how a
// development runtime trusts its own ephemeral key, and how tests build one.
func RegistryFor(allow map[Role][]string, signers ...*Signer) (*Registry, error) {
	doc := RegistryDoc{Callers: map[string]CallerDoc{}}
	for _, s := range signers {
		c := doc.Callers[string(s.Caller())]
		if c.Keys == nil {
			c.Keys = map[string]string{}
		}
		c.Keys[s.KeyID()] = EncodePublicKey(s.PublicKey())
		c.Allow = allow[s.Caller()]
		doc.Callers[string(s.Caller())] = c
	}
	return NewRegistry(doc)
}

// readPrivateKeyFile reads one Ed25519 private key that only its owner can
// read.
func readPrivateKeyFile(path string) (ed25519.PrivateKey, error) {
	info, err := os.Stat(path) //nolint:gosec // the path is operator configuration
	if err != nil {
		return nil, fmt.Errorf("callerauth: stat signing key: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("callerauth: the signing key file must be mode 0600")
	}
	data, err := os.ReadFile(path) //nolint:gosec // the path is operator configuration, checked above
	if err != nil {
		return nil, fmt.Errorf("callerauth: read signing key: %w", err)
	}
	key, err := toolauth.ParsePrivateKey(data)
	if err != nil {
		return nil, errors.New("callerauth: the signing key file is not an Ed25519 key")
	}
	return key, nil
}

// readBao reads one OpenBao KV v2 secret's data into out. The address and
// token come from BAO_ADDR/BAO_TOKEN, falling back to the OPENBAO_* names.
func readBao(ctx context.Context, path string, out any) error {
	baoCfg := baoauth.ConfigFromEnv()
	baoCfg.Address = firstEnv("BAO_ADDR", "OPENBAO_ADDR")
	baoCfg.Token = firstEnv("BAO_TOKEN", "OPENBAO_TOKEN")
	if baoCfg.Address == "" {
		return errors.New("callerauth: an OpenBao path requires BAO_ADDR and OpenBao auth")
	}
	tokens, err := baoauth.NewTokenSource(baoCfg)
	if err != nil {
		return fmt.Errorf("callerauth: OpenBao auth: %w", err)
	}
	client, err := baoauth.NewHTTPClient(baoCfg.CACert, baoTimeout)
	if err != nil {
		return fmt.Errorf("callerauth: OpenBao HTTP client: %w", err)
	}
	addr := baoCfg.Address
	base, err := url.Parse(addr)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") {
		return errors.New("callerauth: BAO_ADDR must be an http or https URL")
	}
	endpoint := strings.TrimRight(addr, "/") + "/v1/" + strings.TrimLeft(path, "/")
	ctx, cancel := context.WithTimeout(ctx, baoTimeout)
	defer cancel()
	//nolint:gosec // BAO_ADDR is operator configuration, never request data
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("callerauth: bao request: %w", err)
	}
	res, err := baoauth.Do(client, req, tokens) //nolint:gosec // the URL is BAO_ADDR, operator configuration
	if err != nil {
		return fmt.Errorf("callerauth: bao fetch: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("callerauth: bao fetch: status %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, baoMaxBytes+1))
	if err != nil {
		return fmt.Errorf("callerauth: bao read: %w", err)
	}
	if len(body) > baoMaxBytes {
		return errors.New("callerauth: bao response exceeds the size limit")
	}
	var envelope struct {
		Data struct {
			Data json.RawMessage `json:"data"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil || len(envelope.Data.Data) == 0 {
		return errors.New("callerauth: bao secret is not KV v2 data")
	}
	if err := json.Unmarshal(envelope.Data.Data, out); err != nil {
		return errors.New("callerauth: bao secret has the wrong shape")
	}
	return nil
}

func firstEnv(keys ...string) string {
	for _, key := range keys {
		if value := os.Getenv(key); value != "" {
			return value
		}
	}
	return ""
}
