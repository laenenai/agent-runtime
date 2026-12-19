package core

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func b64URL(s string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}

func mockEdJWK(pub ed25519.PublicKey, kid string) JWK {
	return JWK{
		Kty: "OKP",
		Crv: "Ed25519",
		Kid: kid,
		Alg: "EdDSA",
		Use: "sig",
		X:   base64.RawURLEncoding.EncodeToString(pub),
	}
}

func mockECJWK(pub *ecdsa.PublicKey, kid string) JWK {
	x := make([]byte, 32)
	y := make([]byte, 32)
	pub.X.FillBytes(x)
	pub.Y.FillBytes(y)
	return JWK{
		Kty: "EC",
		Crv: "P-256",
		Kid: kid,
		Alg: "ES256",
		Use: "sig",
		X:   base64.RawURLEncoding.EncodeToString(x),
		Y:   base64.RawURLEncoding.EncodeToString(y),
	}
}

func esSignerFunc(t *testing.T, key *ecdsa.PrivateKey) func([]byte) []byte {
	t.Helper()
	return func(input []byte) []byte {
		digest := sha256.Sum256(input)
		r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
		if err != nil {
			t.Fatalf("ecdsa sign: %v", err)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return sig
	}
}

func edSignerFunc(key ed25519.PrivateKey) func([]byte) []byte {
	return func(input []byte) []byte {
		return ed25519.Sign(key, input)
	}
}

func compactWith(header, payload string, sign func([]byte) []byte) string {
	input := b64URL(header) + "." + b64URL(payload)
	sig := sign([]byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestVerifyHeaderRules(t *testing.T) {
	t.Parallel()

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ES256 key: %v", err)
	}
	edPub, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	otherEdPub, otherEdKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate other Ed25519 key: %v", err)
	}

	algos := []struct {
		name    string
		alg     string
		typ     string
		keys    JWKSet
		sign    func([]byte) []byte
		payload string
	}{
		{
			name:    "ES256",
			alg:     "ES256",
			typ:     TypMessage,
			keys:    JWKSet{Keys: []JWK{mockECJWK(&ecKey.PublicKey, "test-kid")}},
			sign:    esSignerFunc(t, ecKey),
			payload: `{"iss":"https://app.example","aud":"agent-runtime:test","sub":"s","tenant":"t","thread":"th","settings_version":1,"messages":"sha256:` + strings.Repeat("a", 64) + `","jti":"j","iat":1700000000,"exp":1700000900}`,
		},
		{
			name:    "EdDSA",
			alg:     "EdDSA",
			typ:     TypCall,
			keys:    JWKSet{Keys: []JWK{mockEdJWK(edPub, "test-kid")}},
			sign:    edSignerFunc(edKey),
			payload: `{"iss":"https://app.example","aud":"agent-runtime:test","app":"https://app.example","sub":"s","tenant":"t","space":"","thread":"th","mjti":"m","act":{"kind":"runtime","name":"agent-runtime","hash":""},"scope":"threads.settings","jti":"j","iat":1700000000,"exp":1700000060}`,
		},
	}

	otherPayload := `{"iss":"https://other.example","aud":"agent-runtime:test","app":"https://app.example","sub":"s","tenant":"t","space":"","thread":"th","mjti":"m","act":{"kind":"runtime","name":"agent-runtime","hash":""},"scope":"threads.settings","jti":"j","iat":1700000000,"exp":1700000060}`

	for _, a := range algos {
		a := a
		payload := a.payload
		t.Run(a.name, func(t *testing.T) {
			t.Parallel()
			verify := func(raw string) error {
				_, err := verifyCompact(raw, a.keys, a.alg, a.typ, MaxTokenBytes)
				return err
			}
			header := func(extra map[string]any) string {
				h := map[string]any{"alg": a.alg, "kid": "test-kid", "typ": a.typ}
				for k, v := range extra {
					h[k] = v
				}
				data, err := json.Marshal(h)
				if err != nil {
					t.Fatalf("marshal header: %v", err)
				}
				return string(data)
			}
			requireRefused := func(raw string) {
				t.Helper()
				err := verify(raw)
				if err == nil {
					t.Fatal("verified, want refusal")
				}
				if !errors.Is(err, ErrVerify) {
					t.Fatalf("error = %v, want errors.Is(err, ErrVerify)", err)
				}
			}

			if err := verify(compactWith(header(nil), payload, a.sign)); err != nil {
				t.Fatalf("valid token refused: %v", err)
			}

			// jku, x5u, x5c and jwk are ignored, not honoured and not
			// refused as unknown header members.
			ignored := map[string]any{
				"jku": "https://attacker.example/jwks.json",
				"x5u": "https://attacker.example/cert.pem",
				"x5c": []string{"MIIBfake"},
				"jwk": map[string]any{"kty": "OKP", "crv": "Ed25519", "x": mockEdJWK(otherEdPub, "test-kid").X},
			}
			for name, value := range ignored {
				t.Run(name+"_ignored", func(t *testing.T) {
					if err := verify(compactWith(header(map[string]any{name: value}), payload, a.sign)); err != nil {
						t.Fatalf("%s header refused: %v", name, err)
					}
				})
			}

			t.Run("alg_none_refused", func(t *testing.T) {
				raw := compactWith(header(map[string]any{"alg": "none"}), payload, func([]byte) []byte { return nil })
				requireRefused(raw)
			})

			t.Run("alg_HS256_refused", func(t *testing.T) {
				raw := compactWith(header(map[string]any{"alg": "HS256"}), payload, func(input []byte) []byte {
					mac := hmac.New(sha256.New, []byte("symmetric-key"))
					mac.Write(input)
					return mac.Sum(nil)
				})
				requireRefused(raw)
			})

			t.Run("crit_refused", func(t *testing.T) {
				requireRefused(compactWith(header(map[string]any{"crit": []string{"exp"}}), payload, a.sign))
			})

			t.Run("empty_crit_refused", func(t *testing.T) {
				requireRefused(compactWith(header(map[string]any{"crit": []string{}}), payload, a.sign))
			})

			t.Run("wrong_typ_refused", func(t *testing.T) {
				requireRefused(compactWith(header(map[string]any{"typ": "app-control+jwt"}), payload, a.sign))
			})

			t.Run("unknown_header_member_refused", func(t *testing.T) {
				requireRefused(compactWith(header(map[string]any{"extra": "x"}), payload, a.sign))
			})

			t.Run("duplicate_header_member_refused", func(t *testing.T) {
				dup := `{"alg":"` + a.alg + `","alg":"` + a.alg + `","kid":"test-kid","typ":"` + a.typ + `"}`
				requireRefused(compactWith(dup, payload, a.sign))
			})

			t.Run("unknown_payload_member_refused", func(t *testing.T) {
				bad := strings.TrimSuffix(payload, "}") + `,"extra":1}`
				requireRefused(compactWith(header(nil), bad, a.sign))
			})

			t.Run("duplicate_payload_member_refused", func(t *testing.T) {
				requireRefused(compactWith(header(nil), `{"iss":"https://app.example","iss":"https://other.example"}`, a.sign))
			})
		})
	}

	// A token signed by a key named only in the header's jwk member is refused:
	// only the pinned key set is trusted.
	t.Run("header_jwk_not_trusted", func(t *testing.T) {
		t.Parallel()
		attacker := mockEdJWK(otherEdPub, "test-kid")
		h, err := json.Marshal(map[string]any{
			"alg": "EdDSA",
			"kid": "test-kid",
			"typ": "runtime-call+jwt",
			"jku": "https://attacker.example/jwks.json",
			"jwk": attacker,
		})
		if err != nil {
			t.Fatalf("marshal header: %v", err)
		}
		raw := compactWith(string(h), otherPayload, edSignerFunc(otherEdKey))
		_, err = verifyCompact(raw, JWKSet{Keys: []JWK{mockEdJWK(edPub, "test-kid")}}, "EdDSA", "runtime-call+jwt", MaxTokenBytes)
		if !errors.Is(err, ErrVerify) {
			t.Fatalf("error = %v, want ErrVerify", err)
		}
	})

	// The same key with a different alg is refused: alg is an exact allow-list.
	t.Run("alg_mismatch_refused", func(t *testing.T) {
		t.Parallel()
		h, err := json.Marshal(map[string]any{"alg": "ES256", "kid": "test-kid", "typ": "runtime-call+jwt"})
		if err != nil {
			t.Fatalf("marshal header: %v", err)
		}
		raw := compactWith(string(h), algos[1].payload, edSignerFunc(edKey))
		_, err = verifyCompact(raw, JWKSet{Keys: []JWK{mockEdJWK(edPub, "test-kid")}}, "EdDSA", "runtime-call+jwt", MaxTokenBytes)
		if !errors.Is(err, ErrVerify) {
			t.Fatalf("error = %v, want ErrVerify", err)
		}
	})
}
