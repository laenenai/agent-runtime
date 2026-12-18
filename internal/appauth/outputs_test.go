package appauth_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/jcs"
)

// TestOutputsVector (HIS-10) proves every pinned output-grant vector reproduces
// with the Go implementation, and that the fields stay in request order.
func TestOutputsVector(t *testing.T) {
	t.Parallel()

	path := filepath.Join("..", "..", "docs", "contracts", "app-runtime-v1",
		"conformance", "messages-vectors.json")
	data, err := os.ReadFile(path) // #nosec G304 -- a fixed contract path, not request input.
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var doc struct {
		OutputGrantVectors []struct {
			Name  string `json:"name"`
			Grant struct {
				URL    string `json:"url"`
				Fields []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"fields"`
				MaxBytes    int64  `json:"max_bytes"`
				ExpiresUnix int64  `json:"expires_unix"`
				Recipient   string `json:"recipient"`
			} `json:"grant"`
			Canonical string `json:"canonical"`
			Digest    string `json:"digest"`
		} `json:"output_grant_vectors"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	if len(doc.OutputGrantVectors) == 0 {
		t.Fatal("messages-vectors.json has no output_grant_vectors")
	}
	for _, v := range doc.OutputGrantVectors {
		v := v
		t.Run(v.Name, func(t *testing.T) {
			t.Parallel()
			fields := make([]appauth.DigestFormField, 0, len(v.Grant.Fields))
			for _, f := range v.Grant.Fields {
				fields = append(fields, appauth.DigestFormField{Name: f.Name, Value: f.Value})
			}
			got, err := appauth.OutputsDigest(appauth.DigestOutputGrant{
				URL:         v.Grant.URL,
				Fields:      fields,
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
			sum := sha256.Sum256([]byte(v.Canonical))
			if want := "sha256:" + hex.EncodeToString(sum[:]); want != v.Digest {
				t.Fatalf("sha256(canonical) = %s, want %s", want, v.Digest)
			}
		})
	}

	// A field order other than sorted order must be kept: sorting the fields
	// would produce a different digest.
	t.Run("field order is kept", func(t *testing.T) {
		t.Parallel()
		const canonical = `{"expires_unix":1797508800,"fields":[{"name":"z","value":"1"},{"name":"a","value":"2"}],"max_bytes":10,"recipient":"","url":"https://s3.example/app","v":1}`
		got, err := appauth.OutputsDigest(appauth.DigestOutputGrant{
			URL: "https://s3.example/app",
			Fields: []appauth.DigestFormField{
				{Name: "z", Value: "1"},
				{Name: "a", Value: "2"},
			},
			MaxBytes:    10,
			ExpiresUnix: 1797508800,
		})
		if err != nil {
			t.Fatalf("OutputsDigest: %v", err)
		}
		raw, err := json.Marshal(map[string]any{
			"v":   1,
			"url": "https://s3.example/app",
			"fields": []any{
				map[string]any{"name": "z", "value": "1"},
				map[string]any{"name": "a", "value": "2"},
			},
			"max_bytes":    10,
			"expires_unix": 1797508800,
			"recipient":    "",
		})
		if err != nil {
			t.Fatalf("marshal expected grant: %v", err)
		}
		jcsBody, err := jcs.Canonicalize(raw)
		if err != nil {
			t.Fatalf("canonicalize expected grant: %v", err)
		}
		if string(jcsBody) != canonical {
			t.Fatalf("canonical expected grant = %s, want %s", jcsBody, canonical)
		}
		sum := sha256.Sum256([]byte(canonical))
		if want := "sha256:" + hex.EncodeToString(sum[:]); got != want {
			t.Fatalf("OutputsDigest = %s, want %s", got, want)
		}
	})
}
