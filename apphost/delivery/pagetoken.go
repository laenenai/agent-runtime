package delivery

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/laenenai/agent-runtime/apphost/domain"
)

const (
	pageTokenVersion = 1
	pageTokenMACSize = 16
	pageTokenRawSize = 1 + 4 + 8 + pageTokenMACSize
)

var errInvalidPageToken = errors.New("apphost/delivery: invalid page token")

// PageTokenKey is the secret HMAC key for search continuations. It never
// renders its material, regardless of the rendering mechanism used.
type PageTokenKey struct {
	raw *[32]byte
}

// NewPageTokenKey copies exactly 32 bytes of key material.
func NewPageTokenKey(raw []byte) (PageTokenKey, error) {
	if len(raw) != sha256.Size {
		return PageTokenKey{}, errors.New("apphost/delivery: the page token key must be exactly 32 bytes")
	}
	key := PageTokenKey{raw: new([32]byte)}
	copy(key.raw[:], raw)
	return key, nil
}

// String implements fmt.Stringer.
func (k PageTokenKey) String() string { return "delivery.PageTokenKey(redacted)" }

// Format implements fmt.Formatter.
func (k PageTokenKey) Format(state fmt.State, _ rune) { writeRedacted(state, k.String()) }

// MarshalJSON implements json.Marshaler.
func (k PageTokenKey) MarshalJSON() ([]byte, error) { return json.Marshal(k.String()) }

// LogValue implements slog.LogValuer.
func (k PageTokenKey) LogValue() slog.Value { return slog.StringValue(k.String()) }

// PageBinding is the verified request identity and search state a continuation
// is valid for. QueryDigest binds the query without placing its text in a token.
type PageBinding struct {
	Issuer      domain.Issuer
	Deployment  string
	Sub         string
	Thread      string
	MJTI        string
	QueryDigest [32]byte
	RunState    domain.RunState
}

// PageTokens encodes and authenticates opaque search continuations.
type PageTokens struct {
	key PageTokenKey
	now func() time.Time
}

// NewPageTokens returns a continuation codec using now for issuance and expiry.
func NewPageTokens(key PageTokenKey, now func() time.Time) *PageTokens {
	if now == nil {
		now = time.Now
	}
	return &PageTokens{key: key, now: now}
}

// Encode issues a continuation for offset and binding.
func (p *PageTokens) Encode(binding PageBinding, offset int) string {
	if p == nil || p.key.raw == nil || offset < 0 || int64(offset) > math.MaxUint32 {
		return ""
	}
	issued := p.now().Unix()
	unsigned := uint32(offset) //nolint:gosec // The guard above proves this int fits uint32.
	message := pageMessage(binding, unsigned, issued)
	mac := hmac.New(sha256.New, p.key.raw[:])
	_, _ = mac.Write(message)
	raw := make([]byte, pageTokenRawSize)
	raw[0] = pageTokenVersion
	binary.BigEndian.PutUint32(raw[1:5], unsigned)
	binary.BigEndian.PutUint64(raw[5:13], uint64(issued)) //nolint:gosec // Exact i64be two's-complement representation.
	copy(raw[13:], mac.Sum(nil)[:pageTokenMACSize])
	return base64.RawURLEncoding.EncodeToString(raw)
}

// Decode authenticates a continuation for exactly binding and returns its
// offset. Malformed, mismatched and expired tokens return one opaque error.
func (p *PageTokens) Decode(token string, binding PageBinding) (int, error) {
	if p == nil || p.key.raw == nil {
		return 0, errInvalidPageToken
	}
	if len(token) != 39 {
		return 0, errInvalidPageToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != pageTokenRawSize || raw[0] != pageTokenVersion {
		return 0, errInvalidPageToken
	}
	offset := binary.BigEndian.Uint32(raw[1:5])
	issued := int64(binary.BigEndian.Uint64(raw[5:13])) //nolint:gosec // Exact inverse of the signed i64be representation.
	message := pageMessage(binding, offset, issued)
	mac := hmac.New(sha256.New, p.key.raw[:])
	_, _ = mac.Write(message)
	if !hmac.Equal(raw[13:], mac.Sum(nil)[:pageTokenMACSize]) {
		return 0, errInvalidPageToken
	}
	if !p.now().Before(time.Unix(issued, 0).Add(PageTokenTTL)) {
		return 0, errInvalidPageToken
	}
	return int(offset), nil
}

func pageMessage(binding PageBinding, offset uint32, issued int64) []byte {
	var message bytes.Buffer
	writePageField(&message, []byte("apphost-page-v1"))
	writePageField(&message, []byte(binding.Issuer))
	writePageField(&message, []byte(binding.Deployment))
	writePageField(&message, []byte(binding.Sub))
	writePageField(&message, []byte(binding.Thread))
	writePageField(&message, []byte(binding.MJTI))
	writePageField(&message, binding.QueryDigest[:])
	state := binding.RunState.Label.Level.String() + "|" +
		strings.Join(binding.RunState.Label.Compartments, ",") + "|" +
		strconv.Itoa(int(binding.RunState.Model))
	writePageField(&message, []byte(state))
	var encoded [8]byte
	binary.BigEndian.PutUint32(encoded[:4], offset)
	writePageField(&message, encoded[:4])
	binary.BigEndian.PutUint64(encoded[:], uint64(issued)) //nolint:gosec // Exact i64be two's-complement representation.
	writePageField(&message, encoded[:])
	return message.Bytes()
}

func writePageField(message *bytes.Buffer, field []byte) {
	if int64(len(field)) > math.MaxUint32 {
		return
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(field))) //nolint:gosec // The guard above proves this length fits uint32.
	_, _ = message.Write(size[:])
	_, _ = message.Write(field)
}

// String redacts PageTokens because it holds PageTokenKey.
func (p PageTokens) String() string { return "delivery.PageTokens(redacted)" }

// Format redacts every fmt verb because PageTokens holds PageTokenKey.
func (p PageTokens) Format(state fmt.State, _ rune) { writeRedacted(state, p.String()) }

// MarshalJSON redacts PageTokens.
func (p PageTokens) MarshalJSON() ([]byte, error) { return json.Marshal(p.String()) }

// LogValue redacts PageTokens in structured logs.
func (p PageTokens) LogValue() slog.Value { return slog.StringValue(p.String()) }

// String redacts Deps because it transitively holds PageTokenKey.
func (d Deps) String() string { return "delivery.Deps(redacted)" }

// Format redacts every fmt verb because Deps holds PageTokenKey.
func (d Deps) Format(state fmt.State, _ rune) { writeRedacted(state, d.String()) }

// MarshalJSON redacts Deps.
func (d Deps) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

// LogValue redacts Deps in structured logs.
func (d Deps) LogValue() slog.Value { return slog.StringValue(d.String()) }

// String redacts Service because it transitively holds PageTokenKey.
func (s Service) String() string { return "delivery.Service(redacted)" }

// Format redacts every fmt verb because Service holds PageTokenKey.
func (s Service) Format(state fmt.State, _ rune) { writeRedacted(state, s.String()) }

// MarshalJSON redacts Service.
func (s Service) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// LogValue redacts Service in structured logs.
func (s Service) LogValue() slog.Value { return slog.StringValue(s.String()) }

func writeRedacted(state fmt.State, placeholder string) {
	_, _ = io.WriteString(state, placeholder)
}
