package modelkeys

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/laenenai/agent-runtime/internal/baoauth"
)

// tenancyTagWith computes the versioned tag from a secret and its KV v2
// version. The HMAC input is length-prefixed so no concatenation of the three
// values can collide with another triple.
func tenancyTagWith(secret string, version int, app, tenancyKey string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	for _, part := range []string{"tenancy-metadata", app, tenancyKey} {
		writeLengthPrefixed(mac, part)
	}
	sum := mac.Sum(nil)
	return fmt.Sprintf("tm%d_%s", version, hex.EncodeToString(sum[:16]))
}

// writeLengthPrefixed writes u32 big-endian length ‖ UTF-8 bytes.
func writeLengthPrefixed(w interface{ Write([]byte) (int, error) }, s string) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(s))) //nolint:gosec // bounded input strings
	_, _ = w.Write(n[:])
	_, _ = w.Write([]byte(s))
}

// WriteTenancyTagSecret writes a fresh random tenancy-tag secret to
// runtime/telemetry/tenancy-tag (KV v2 mount runtime, field key) with an
// operator's OpenBao token. With rotate false it only creates the first
// version (check-and-set 0): an existing secret is left alone and created is
// false. With rotate true it writes a new version, which new model calls pick
// up within the refresh interval (tm<v+1>_ tags). The value is generated here,
// sent only to OpenBao and never returned, printed or logged.
func WriteTenancyTagSecret(ctx context.Context, address, token string, rotate bool) (version int, created bool, err error) {
	r, err := New(Config{Address: address, Token: token, RuntimeMount: os.Getenv("OPENBAO_RUNTIME_MOUNT")})
	if err != nil {
		return 0, false, err
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return 0, false, errors.New("modelkeys: generate tenancy-tag secret")
	}
	payload := map[string]any{"data": map[string]string{fieldKey: hex.EncodeToString(raw[:])}}
	if !rotate {
		payload["options"] = map[string]int{"cas": 0}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, false, errors.New("modelkeys: encode tenancy-tag secret")
	}
	reqCtx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	endpoint := r.address + "/v1/" + r.runtimeMount + "/data/" + pathTenancyTag
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, false, errors.New("modelkeys: build tenancy-tag write")
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := baoauth.Do(r.client, req, r.tokens)
	if err != nil {
		return 0, false, errors.New("modelkeys: tenancy-tag write failed")
	}
	defer func() { _ = res.Body.Close() }()
	resBody, _ := io.ReadAll(io.LimitReader(res.Body, maxResponse))
	switch {
	case res.StatusCode == http.StatusBadRequest && !rotate && strings.Contains(string(resBody), "check-and-set"):
		// The secret already exists: first setup is done.
		_, v, err := r.readKV(ctx, r.runtimeMount, pathTenancyTag)
		if err != nil {
			return 0, false, fmt.Errorf("modelkeys: read existing tenancy-tag secret: %w", err)
		}
		return v, false, nil
	case res.StatusCode/100 != 2:
		return 0, false, fmt.Errorf("modelkeys: tenancy-tag write: status %d", res.StatusCode)
	}
	var doc struct {
		Data struct {
			Version int `json:"version"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resBody, &doc); err != nil || doc.Data.Version < 1 {
		return 0, false, errors.New("modelkeys: tenancy-tag write: no version in the response")
	}
	return doc.Data.Version, true, nil
}

// Keys derived from a shared secret.
//
// Rule: every key derived from a shared secret uses HKDF-SHA256 with its own
// versioned info string ("agent-runtime/<purpose>/v<n>"), never the raw
// secret and never a label inside the MAC. A new purpose adds a new info
// string; changing how a key is used bumps its version.

// abandonKeyInfo is the HKDF info of the abandon idempotency key's MAC key.
const abandonKeyInfo = "agent-runtime/abandon-idempotency/v1"

// mcpKeyInfo is the HKDF info of the MCP Idempotency-Key's MAC key.
const mcpKeyInfo = "agent-runtime/mcp-idempotency/v1"

// derivedKeySize is the length of every HKDF subkey.
const derivedKeySize = 32

// deriveKey is HKDF-SHA256 over secret (no salt) with info, 32 bytes.
func deriveKey(secret, info string) ([]byte, error) {
	k, err := hkdf.Key(sha256.New, []byte(secret), nil, info, derivedKeySize)
	if err != nil {
		return nil, errors.New("modelkeys: derive key")
	}
	return k, nil
}

// derivedKey returns the subkey for info of the secret at mount/path,
// derived once per secret version and cached next to the secret.
func (r *Resolver) derivedKey(ctx context.Context, mount, path, info string) ([]byte, error) {
	cacheKey := mount + "/" + path
	secret, version, err := r.secret(ctx, cacheKey, mount, path)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	entry, ok := r.cache[cacheKey]
	if ok && entry.version == version && entry.derived != nil {
		if k, ok := entry.derived[info]; ok {
			r.mu.Unlock()
			return k, nil
		}
	}
	r.mu.Unlock()
	k, err := deriveKey(secret, info)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	if entry, ok := r.cache[cacheKey]; ok && entry.version == version {
		if entry.derived == nil {
			entry.derived = map[string][]byte{}
		}
		entry.derived[info] = k
		r.cache[cacheKey] = entry
	}
	r.mu.Unlock()
	return k, nil
}

// AbandonKeyMAC is the unguessable part of the stuck-run sweep's Run/Abandon
// idempotency key (R3 Task 16): base64url, without padding, of the first 16
// bytes of HMAC-SHA256 over the length-prefixed run id and decimal hour,
// keyed by the HKDF subkey (info "agent-runtime/abandon-idempotency/v1") of
// the runtime's tenancy-tag secret (OpenBao KV runtime/telemetry/tenancy-tag,
// the same on every replica). Without the secret nobody at the ingress can
// compute a key the sweep will use, so nobody can plant a refusal under it.
// An unreadable secret fails closed (ErrKeyUnavailable).
func (r *Resolver) AbandonKeyMAC(ctx context.Context, run string, hour int64) (string, error) {
	key, err := r.derivedKey(ctx, r.runtimeMount, pathTenancyTag, abandonKeyInfo)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	for _, part := range []string{run, strconv.FormatInt(hour, 10)} {
		writeLengthPrefixed(mac, part)
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16]), nil
}

// MCPIdempotencyKey is the Idempotency-Key of one MCP tool call (R3 Task
// 16g): "mcp:" + base64url, without padding, of the first 16 bytes of
// HMAC-SHA256 over the length-prefixed run and step ids, keyed by the HKDF
// subkey (info "agent-runtime/mcp-idempotency/v1") of the runtime's
// tenancy-tag secret. The same run and step give the same key on every
// replica and every replay; without the secret nobody can derive it from the
// ids. An unreadable secret fails closed (ErrKeyUnavailable).
func (r *Resolver) MCPIdempotencyKey(ctx context.Context, run, step string) (string, error) {
	key, err := r.derivedKey(ctx, r.runtimeMount, pathTenancyTag, mcpKeyInfo)
	if err != nil {
		return "", err
	}
	return MCPIdempotencyKeyWith(key, run, step), nil
}

// MCPIdempotencyKeyWith is MCPIdempotencyKey under an already derived key.
func MCPIdempotencyKeyWith(key []byte, run, step string) string {
	mac := hmac.New(sha256.New, key)
	writeLengthPrefixed(mac, run)
	writeLengthPrefixed(mac, step)
	return "mcp:" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
}
