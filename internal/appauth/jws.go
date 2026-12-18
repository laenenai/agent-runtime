package appauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// The typ values the runtime checks on every App-signed object (contract §2.2).
// There are no aliases: the former kin-… names are refused as unknown types.
const (
	typThreadSettings = "app-thread-settings+jwt"
	typMessage        = "app-message+jwt"
	typApproval       = "app-approval+jwt"
	typControl        = "app-control+jwt"
	typWatch          = "app-watch+jwt" //nolint:gosec // a JWT typ header value, not a credential
)

// Verify checks raw as one App-signed object of the given typ and returns its
// signed payload and the issuer that signed it. A maxLife of zero means the
// object must carry no exp; any other value is the longest lifetime it may
// have, measured from iat.
//
// The issuer is chosen from the payload's iss claim before the signature is
// checked, but only among the issuers in this registry, each of which maps to a
// pinned JWKS URL. A token cannot introduce a new key source by naming one.
func (r *Registry) Verify(ctx context.Context, raw, typ string, maxLife time.Duration, now time.Time) ([]byte, Issuer, error) {
	if r == nil {
		return nil, Issuer{}, ErrRefused
	}
	limit := MaxTokenBytes
	if typ == typThreadSettings {
		limit = MaxSettingsBytes
	}
	if len(raw) > limit {
		return nil, Issuer{}, ErrRefused
	}

	headerJSON, payloadJSON, err := splitCompact(raw)
	if err != nil {
		return nil, Issuer{}, ErrRefused
	}
	// Duplicate members are refused because Go's decoder would otherwise take
	// the last one, which is a different value from the one a reviewer sees.
	if rejectDuplicates(headerJSON) != nil || rejectDuplicates(payloadJSON) != nil {
		return nil, Issuer{}, ErrRefused
	}

	var hdr jwsHeader
	if err := json.Unmarshal(headerJSON, &hdr); err != nil {
		return nil, Issuer{}, ErrRefused
	}
	if hdr.Alg != string(jose.ES256) || hdr.Kid == "" || hdr.Typ != typ || hdr.Crit != nil {
		return nil, Issuer{}, ErrRefused
	}

	signed, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || len(signed.Signatures) != 1 {
		return nil, Issuer{}, ErrRefused
	}

	issName, ok := envelopeIss(payloadJSON)
	if !ok {
		return nil, Issuer{}, ErrRefused
	}
	// Read the entry's generation from the registry before touching the JWKS
	// cache: the KV is authoritative, so a token from a removed issuer or one
	// signed by a replaced JWKS is refused even on a stale node.
	entry, err := r.currentEntry(ctx, issName)
	if err != nil {
		return nil, Issuer{}, err
	}
	issuer := entry.Issuer
	if !allowsTyp(issuer, typ) {
		return nil, Issuer{}, ErrRefused
	}

	keys, err := entry.keys(ctx, hdr.Kid, now)
	if err != nil {
		return nil, Issuer{}, ErrRefused
	}
	payload, ok := verifyWithAny(signed, keys, hdr.Kid)
	if !ok {
		return nil, Issuer{}, ErrRefused
	}

	var env envelope
	if err := json.Unmarshal(payload, &env); err != nil {
		return nil, Issuer{}, ErrRefused
	}
	if !claimsOK(env, issuer, maxLife, now) {
		return nil, Issuer{}, ErrRefused
	}
	return payload, issuer, nil
}

// jwsHeader is the part of a protected header this package checks. jku, x5u,
// x5c and jwk are deliberately absent: they are ignored, never followed.
type jwsHeader struct {
	Alg  string          `json:"alg"`
	Kid  string          `json:"kid"`
	Typ  string          `json:"typ"`
	Crit json.RawMessage `json:"crit"`
}

// envelope is the part of a payload the common checks need. The time members
// are raw so a string, a float or an exponent is refused rather than accepted
// as an integer.
type envelope struct {
	Iss string           `json:"iss"`
	Aud json.RawMessage  `json:"aud"`
	Iat *json.RawMessage `json:"iat"`
	Exp *json.RawMessage `json:"exp"`
	Nbf *json.RawMessage `json:"nbf"`
}

// claimsOK applies the §2.7 clock and lifetime rules, plus iss and aud.
func claimsOK(env envelope, iss Issuer, maxLife time.Duration, now time.Time) bool {
	if env.Iss != iss.Iss {
		return false
	}
	if !audienceMatches(env.Aud, iss.DeploymentID) {
		return false
	}

	iat, ok := numericDate(env.Iat)
	if !ok {
		return false
	}
	issuedAt := time.Unix(iat, 0)
	if issuedAt.After(now.Add(Leeway)) {
		return false
	}

	if env.Nbf != nil {
		nbf, ok := numericDate(env.Nbf)
		if !ok || time.Unix(nbf, 0).After(now.Add(Leeway)) {
			return false
		}
	}

	if maxLife == 0 {
		return env.Exp == nil
	}
	exp, ok := numericDate(env.Exp)
	if !ok {
		return false
	}
	expiresAt := time.Unix(exp, 0)
	lifetime := expiresAt.Sub(issuedAt)
	if lifetime <= 0 || lifetime > maxLife {
		return false
	}
	if expiresAt.After(now.Add(maxLife + Leeway)) {
		return false
	}
	return !now.After(expiresAt.Add(Leeway))
}

// numericDate reports whether raw is a JSON integer and returns it. JSON
// numbers with a fraction or an exponent, and JSON strings, are refused.
func numericDate(raw *json.RawMessage) (int64, bool) {
	if raw == nil {
		return 0, false
	}
	v, err := strconv.ParseInt(string(*raw), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// audienceMatches requires aud to be a JSON string exactly equal to want: the
// contract makes aud the deployment id, not a set that contains it.
func audienceMatches(raw json.RawMessage, want string) bool {
	var aud string
	if err := json.Unmarshal(raw, &aud); err != nil {
		return false
	}
	return aud == want
}

// allowsTyp reports whether the issuer's configuration accepts typ. The core
// objects every app signs are always accepted; a capability's own objects
// require that capability to be on.
func allowsTyp(iss Issuer, typ string) bool {
	if coreTyp(typ) {
		return true
	}
	if capability, ok := typNeedsCapability[typ]; ok {
		return iss.Has(capability)
	}
	return false
}

// coreTyp reports whether typ is one of the core object types every app signs.
func coreTyp(typ string) bool {
	switch typ {
	case typThreadSettings, typMessage, typApproval, typControl, typWatch:
		return true
	default:
		return false
	}
}

// typNeedsCapability maps each capability-owned object type to its capability
// (design §3.2).
var typNeedsCapability = map[string]Capability{
	"app-connect+jwt":         CapConnections,
	"app-connect-confirm+jwt": CapConnections,
	"app-connection+jwt":      CapConnections,
	"app-job+jwt":             CapJobs,
}

// splitCompact decodes the protected header and payload of a compact JWS. JSON
// serialization is refused: every App-signed object is compact.
func splitCompact(raw string) (header, payload []byte, err error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return nil, nil, errors.New("appauth: not a compact JWS")
	}
	header, err = base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, nil, err
	}
	payload, err = base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, nil, err
	}
	return header, payload, nil
}

// rejectDuplicates refuses a JSON value that names the same member twice at any
// depth. Go's decoder keeps the last duplicate, which is how a payload can show
// a reviewer one value and the verifier another.
func rejectDuplicates(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := scanValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("appauth: trailing JSON value")
		}
		return err
	}
	return nil
}

// scanValue walks one JSON value, tracking the members already seen in every
// object it enters.
func scanValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("appauth: object key is not a string")
			}
			if _, dup := seen[key]; dup {
				return errors.New("appauth: duplicate JSON member")
			}
			seen[key] = struct{}{}
			if err := scanValue(dec); err != nil {
				return err
			}
		}
		_, err = dec.Token() // the closing brace
		return err
	case '[':
		for dec.More() {
			if err := scanValue(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token() // the closing bracket
		return err
	default:
		return errors.New("appauth: unexpected JSON delimiter")
	}
}

// envelopeIss reads iss from the unverified payload so the pinned key set for
// that issuer can be selected. The claim is checked again after the signature
// verifies.
func envelopeIss(payload []byte) (string, bool) {
	var e struct {
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(payload, &e); err != nil || e.Iss == "" {
		return "", false
	}
	return e.Iss, true
}

// verifyWithAny tries every published key with the token's kid. More than one
// is possible while a key is being rotated under the same id; the first
// signature that verifies wins.
func verifyWithAny(signed *jose.JSONWebSignature, keys jose.JSONWebKeySet, kid string) ([]byte, bool) {
	for _, key := range keys.Key(kid) {
		if key.Key == nil {
			continue
		}
		if payload, err := signed.Verify(key); err == nil {
			return payload, true
		}
	}
	return nil, false
}
