package modelkeys

import (
	"bytes"
	"context"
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
	"strconv"
	"strings"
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
	r, err := New(Config{Address: address, Token: token})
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
	endpoint := r.address + "/v1/" + mountRuntime + "/data/" + pathTenancyTag
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, false, errors.New("modelkeys: build tenancy-tag write")
	}
	req.Header.Set("X-Vault-Token", r.token)
	req.Header.Set("Content-Type", "application/json")
	res, err := r.client.Do(req)
	if err != nil {
		return 0, false, errors.New("modelkeys: tenancy-tag write failed")
	}
	defer func() { _ = res.Body.Close() }()
	resBody, _ := io.ReadAll(io.LimitReader(res.Body, maxResponse))
	switch {
	case res.StatusCode == http.StatusBadRequest && !rotate && strings.Contains(string(resBody), "check-and-set"):
		// The secret already exists: first setup is done.
		_, v, err := r.readKV(ctx, mountRuntime, pathTenancyTag)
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

// abandonKeyLabel separates the abandon idempotency key's MAC from the
// tenancy tag computed under the same secret.
const abandonKeyLabel = "abandon-idempotency-key"

// AbandonKeyMAC is the unguessable part of the stuck-run sweep's Run/Abandon
// idempotency key (R3 Task 16): base64url, without padding, of the first 16
// bytes of HMAC-SHA256 under the runtime's tenancy-tag secret (OpenBao KV
// runtime/telemetry/tenancy-tag, the same on every replica), over the
// length-prefixed label "abandon-idempotency-key", the run id and the decimal
// hour. Without the secret nobody at the ingress can compute a key the sweep
// will use, so nobody can plant a refusal under it. An unreadable secret fails
// closed (ErrKeyUnavailable).
func (r *Resolver) AbandonKeyMAC(ctx context.Context, run string, hour int64) (string, error) {
	secret, _, err := r.secret(ctx, mountRuntime+"/"+pathTenancyTag, mountRuntime, pathTenancyTag)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, []byte(secret))
	for _, part := range []string{abandonKeyLabel, run, strconv.FormatInt(hour, 10)} {
		writeLengthPrefixed(mac, part)
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16]), nil
}
