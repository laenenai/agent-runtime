package core_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/sdk/go/core"
)

func contractPath(t testing.TB, parts ...string) string {
	t.Helper()
	all := append([]string{"..", "..", "..", "docs", "contracts", "app-runtime-v1"}, parts...)
	return filepath.Join(all...)
}

func digestHex(canonical []byte) string {
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func jcsRefusal(code string) error {
	switch code {
	case "invalid_json":
		return core.ErrInvalidJSON
	case "duplicate_key":
		return core.ErrDuplicateKey
	case "lone_surrogate":
		return core.ErrLoneSurrogate
	case "unsafe_number":
		return core.ErrUnsafeNumber
	case "too_deep":
		return core.ErrTooDeep
	default:
		return nil
	}
}

type jcsExpect struct {
	Canonical  string `json:"canonical"`
	SHA256     string `json:"sha256"`
	ActionHash string `json:"action_hash"`
	Refused    string `json:"refused"`
}

type canonicalVector struct {
	Name   string    `json:"name"`
	What   string    `json:"what"`
	Input  string    `json:"input"`
	Expect jcsExpect `json:"expect"`
}

type actionVector struct {
	Name      string    `json:"name"`
	Tool      string    `json:"tool"`
	Arguments string    `json:"arguments"`
	Expect    jcsExpect `json:"expect"`
}

type jcsVectorFile struct {
	Canonical  []canonicalVector `json:"canonical"`
	ActionHash []actionVector    `json:"action_hash"`
}

func loadJCSVectors(t testing.TB) jcsVectorFile {
	t.Helper()
	raw, err := os.ReadFile(contractPath(t, "fixtures", "jcs-vectors.json")) // #nosec G304 -- a fixed contract path, not request input.
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var f jcsVectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	return f
}

func TestJCSVectors(t *testing.T) {
	t.Parallel()
	f := loadJCSVectors(t)
	if got := len(f.Canonical) + len(f.ActionHash); got != 35 {
		t.Fatalf("vectors: got %d, want 35", got)
	}
	for _, v := range f.Canonical {
		v := v
		t.Run(v.Name, func(t *testing.T) {
			t.Parallel()
			checkJCSVector(t, v.Input, v.Expect, v.Expect.SHA256)
		})
	}
	for _, v := range f.ActionHash {
		v := v
		t.Run("action/"+v.Name, func(t *testing.T) {
			t.Parallel()
			got, err := core.ActionHash(v.Tool, json.RawMessage(v.Arguments))
			if v.Expect.Refused != "" {
				if err == nil {
					t.Fatalf("got %s, want refusal %q", got, v.Expect.Refused)
				}
				if !errors.Is(err, jcsRefusal(v.Expect.Refused)) {
					t.Fatalf("refusal: got %v, want %q", err, v.Expect.Refused)
				}
				return
			}
			if err != nil {
				t.Fatalf("ActionHash: %v", err)
			}
			if got != v.Expect.ActionHash {
				t.Fatalf("action hash: got %s, want %s", got, v.Expect.ActionHash)
			}
			if digestHex([]byte(v.Expect.Canonical)) != v.Expect.ActionHash {
				t.Fatalf("vector's canonical form does not hash to its action hash")
			}
			// The wrapper adds a level the profile's depth limit does not
			// count, so arguments at the limit cannot be re-canonicalized as a
			// whole document.
			if strings.HasPrefix(v.Name, "depth-") {
				return
			}
			input := fmt.Sprintf(`{"v":1,"tool":%q,"arguments":%s}`, v.Tool, v.Arguments)
			checkJCSVector(t, input, v.Expect, digestHex([]byte(v.Expect.Canonical)))
		})
	}
}

func checkJCSVector(t *testing.T, input string, want jcsExpect, wantHash string) {
	t.Helper()
	got, err := core.Canonicalize([]byte(input))
	if want.Refused != "" {
		if err == nil {
			t.Fatalf("got %s, want refusal %q", got, want.Refused)
		}
		if !errors.Is(err, jcsRefusal(want.Refused)) {
			t.Fatalf("refusal: got %v, want %q", err, want.Refused)
		}
		return
	}
	if err != nil {
		t.Fatalf("canonicalize: %v", err)
	}
	if string(got) != want.Canonical {
		t.Fatalf("canonical:\n got %s\nwant %s", got, want.Canonical)
	}
	if h := digestHex(got); h != wantHash {
		t.Fatalf("hash: got %s, want %s", h, wantHash)
	}
}

type messagesVector struct {
	Name      string               `json:"name"`
	Messages  []core.DigestMessage `json:"messages"`
	Canonical string               `json:"canonical"`
	Digest    string               `json:"digest"`
}

type outputGrantVector struct {
	Name  string `json:"name"`
	Grant struct {
		URL         string           `json:"url"`
		Fields      []core.FormField `json:"fields"`
		MaxBytes    int64            `json:"max_bytes"`
		ExpiresUnix int64            `json:"expires_unix"`
		Recipient   string           `json:"recipient"`
	} `json:"grant"`
	Canonical string `json:"canonical"`
	Digest    string `json:"digest"`
}

type messagesVectorFile struct {
	Vectors            []messagesVector    `json:"vectors"`
	OutputGrantVectors []outputGrantVector `json:"output_grant_vectors"`
}

func loadMessagesVectors(t *testing.T) messagesVectorFile {
	t.Helper()
	raw, err := os.ReadFile(contractPath(t, "conformance", "messages-vectors.json")) // #nosec G304 -- a fixed contract path, not request input.
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var f messagesVectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	return f
}

func TestMessagesVectors(t *testing.T) {
	t.Parallel()
	f := loadMessagesVectors(t)
	if len(f.Vectors) != 6 {
		t.Fatalf("messages vectors = %d, want 6", len(f.Vectors))
	}
	if len(f.OutputGrantVectors) == 0 {
		t.Fatal("messages-vectors.json has no output_grant_vectors")
	}
	for _, v := range f.Vectors {
		v := v
		t.Run(v.Name, func(t *testing.T) {
			t.Parallel()
			got, err := core.MessagesDigest(v.Messages)
			if err != nil {
				t.Fatalf("MessagesDigest: %v", err)
			}
			if got != v.Digest {
				t.Fatalf("MessagesDigest = %s, want %s", got, v.Digest)
			}
			if h := digestHex([]byte(v.Canonical)); h != v.Digest {
				t.Fatalf("sha256(canonical) = %s, want %s", h, v.Digest)
			}
		})
	}
	for _, v := range f.OutputGrantVectors {
		v := v
		t.Run(v.Name, func(t *testing.T) {
			t.Parallel()
			got, err := core.OutputsDigest(core.OutputGrant{
				URL:         v.Grant.URL,
				Fields:      v.Grant.Fields,
				MaxBytes:    v.Grant.MaxBytes,
				ExpiresUnix: v.Grant.ExpiresUnix,
				Recipient:   v.Grant.Recipient,
			})
			if err != nil {
				t.Fatalf("OutputsDigest: %v", err)
			}
			if got != v.Digest {
				t.Fatalf("OutputsDigest = %s, want %s", got, v.Digest)
			}
			if h := digestHex([]byte(v.Canonical)); h != v.Digest {
				t.Fatalf("sha256(canonical) = %s, want %s", h, v.Digest)
			}
		})
	}
	t.Run("output_grant_fields_keep_request_order", func(t *testing.T) {
		t.Parallel()
		const canonical = `{"expires_unix":1797508800,"fields":[{"name":"z","value":"1"},{"name":"a","value":"2"}],"max_bytes":10,"recipient":"","url":"https://s3.example/app","v":1}`
		got, err := core.OutputsDigest(core.OutputGrant{
			URL: "https://s3.example/app",
			Fields: []core.FormField{
				{Name: "z", Value: "1"},
				{Name: "a", Value: "2"},
			},
			MaxBytes:    10,
			ExpiresUnix: 1797508800,
		})
		if err != nil {
			t.Fatalf("OutputsDigest: %v", err)
		}
		if want := digestHex([]byte(canonical)); got != want {
			t.Fatalf("OutputsDigest = %s, want %s", got, want)
		}
	})
}

func TestJCSExponentBoundaries(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		input   string
		refused error
		want    string
	}{
		{name: "at-max-emax", input: `{"n":1e999999999999999999}`, refused: core.ErrUnsafeNumber},
		{name: "above-max-emax", input: `{"n":1e1000000000000000000}`, refused: core.ErrInvalidJSON},
		{name: "at-min-etiny", input: `{"n":1e-1999999999999999997}`, want: `{"n":0}`},
		{name: "below-min-etiny", input: `{"n":1e-1999999999999999998}`, refused: core.ErrInvalidJSON},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := core.Canonicalize([]byte(tc.input))
			if tc.refused != nil {
				if !errors.Is(err, tc.refused) {
					t.Fatalf("canonicalize %s: got (%s, %v), want %v", tc.input, got, err, tc.refused)
				}
				return
			}
			if err != nil {
				t.Fatalf("canonicalize %s: %v", tc.input, err)
			}
			if string(got) != tc.want {
				t.Fatalf("canonicalize %s = %s, want %s", tc.input, got, tc.want)
			}
		})
	}
}

func FuzzCanonicalizeNoPanic(f *testing.F) {
	vectors := loadJCSVectors(f)
	for _, v := range vectors.Canonical {
		f.Add([]byte(v.Input))
	}
	for _, v := range vectors.ActionHash {
		f.Add([]byte(v.Arguments))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = core.Canonicalize(data)
	})
}

func TestInputsVector(t *testing.T) {
	t.Parallel()
	entries := []core.InputEntry{
		{
			Set:    "input",
			Name:   "brief.pdf",
			SHA256: "29a8825bd242f14386ee528d76e0e8f1e38f3c8c4047d7b2d6df7493368a17d0",
			Label:  core.Label{Level: "internal"},
		},
		{
			Set:    "input",
			Name:   "salaries.xlsx",
			SHA256: "e54207260c3c9f22df95e55553a1cd8174d778d3570866fa92aff4a20edf2181",
			Label:  core.Label{Level: "confidential", Compartments: []string{"hr"}},
		},
	}
	got, err := core.InputsDigest(entries)
	if err != nil {
		t.Fatalf("InputsDigest: %v", err)
	}
	const want = "sha256:dcf5ceff46d42a0b57f5f7c6631f5c0024b65f93ba772e68342381b95d9e71a5"
	if got != want {
		t.Fatalf("InputsDigest = %s, want %s", got, want)
	}
}

type keyVector struct {
	Name         string `json:"name"`
	Iss          string `json:"iss"`
	Tenant       string `json:"tenant"`
	Sub          string `json:"sub"`
	ConnectionID string `json:"connection_id"`
	AK           string `json:"ak"`
	TK           string `json:"tk"`
	PK           string `json:"pk"`
}

func TestKeyVectors(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(contractPath(t, "conformance", "key-vectors.json")) // #nosec G304 -- a fixed contract path, not request input.
	if err != nil {
		t.Fatalf("read key vectors: %v", err)
	}
	var doc struct {
		Vectors []keyVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse key vectors: %v", err)
	}
	if len(doc.Vectors) == 0 {
		t.Fatal("key-vectors.json has no vectors")
	}
	for _, v := range doc.Vectors {
		v := v
		t.Run(v.Name, func(t *testing.T) {
			t.Parallel()
			if got := core.AppKey(v.Iss); got != v.AK {
				t.Errorf("AppKey(%q) = %s, want %s", v.Iss, got, v.AK)
			}
			tk := core.TenancyKey(v.Iss, v.Tenant)
			if tk != v.TK {
				t.Errorf("TenancyKey(%q, %q) = %s, want %s", v.Iss, v.Tenant, tk, v.TK)
			}
			if got := core.PersonKey(tk, v.Sub); got != v.PK {
				t.Errorf("PersonKey(%q, %q) = %s, want %s", tk, v.Sub, got, v.PK)
			}
		})
	}
}
