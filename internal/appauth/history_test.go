package appauth_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/authn"
)

// TestHistoryVectors proves every pinned history vector in the contract hashes
// to its digest with the Go implementation, and that the pinned canonical form
// hashes to the same digest.
func TestHistoryVectors(t *testing.T) {
	t.Parallel()

	path := filepath.Join("..", "..", "docs", "contracts", "app-runtime-v1",
		"conformance", "messages-vectors.json")
	data, err := os.ReadFile(path) // #nosec G304 -- a fixed contract path, not request input.
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var doc struct {
		Vectors []struct {
			Name      string                   `json:"name"`
			Messages  []appauth.HistoryMessage `json:"messages"`
			Canonical string                   `json:"canonical"`
			Digest    string                   `json:"digest"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	if len(doc.Vectors) != 6 {
		t.Fatalf("history vectors = %d, want 6", len(doc.Vectors))
	}
	for _, v := range doc.Vectors {
		v := v
		t.Run(v.Name, func(t *testing.T) {
			t.Parallel()
			got, err := appauth.HistoryDigest(v.Messages)
			if err != nil {
				t.Fatalf("HistoryDigest: %v", err)
			}
			if got != v.Digest {
				t.Fatalf("HistoryDigest = %s, want %s", got, v.Digest)
			}
			sum := sha256.Sum256([]byte(v.Canonical))
			if want := "sha256:" + hex.EncodeToString(sum[:]); want != v.Digest {
				t.Fatalf("sha256(canonical) = %s, want %s", want, v.Digest)
			}
		})
	}
}

// TestHistoryEmptyAndContinuation proves the pinned empty-history digest is
// produced for no messages and accepted on a message token. A continuation
// carries no new message (§9a.3), so its history is empty; SendMessage's
// continuation path itself lands in R3.
func TestHistoryEmptyAndContinuation(t *testing.T) {
	t.Parallel()

	const emptyDigest = "sha256:f4c58647ca26dc59ce0cd08d2f55ecf9d9cff4cce9b050e98b7f641d3a16b822"
	got, err := appauth.HistoryDigest(nil)
	if err != nil {
		t.Fatalf("HistoryDigest(nil): %v", err)
	}
	if got != emptyDigest {
		t.Fatalf("HistoryDigest(nil) = %s, want %s", got, emptyDigest)
	}
	got, err = appauth.HistoryDigest([]appauth.HistoryMessage{})
	if err != nil {
		t.Fatalf("HistoryDigest(empty): %v", err)
	}
	if got != emptyDigest {
		t.Fatalf("HistoryDigest(empty) = %s, want %s", got, emptyDigest)
	}

	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)
	doc := messageDoc(now)
	doc["history"] = emptyDigest
	raw := iss.mint(t, typMessage, iss.kid, doc)
	token, err := r.VerifyMessage(context.Background(), raw, now, authn.NewMemoryReplayCache())
	if err != nil {
		t.Fatalf("VerifyMessage with empty-history digest: %v, want success", err)
	}
	if token.History != emptyDigest {
		t.Fatalf("token.History = %q, want %q", token.History, emptyDigest)
	}
}

// TestHistoryTokenWithin2KiB proves a realistic message token carrying a
// history claim stays within the contract's 2 KiB cap and verifies.
func TestHistoryTokenWithin2KiB(t *testing.T) {
	t.Parallel()

	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	doc := messageDoc(now)
	doc["history"] = "sha256:" + strings.Repeat("a", 64)
	atCap := ctxDoc(16, 38)
	for i := range 15 {
		atCap[fmt.Sprintf("k%02d", i)] = strings.Repeat("a", 39)
	}
	doc["ctx"] = atCap
	raw := iss.mint(t, typMessage, iss.kid, doc)
	if len(raw) > appauth.MaxTokenBytes {
		t.Fatalf("message token with history is %d bytes, want at most %d", len(raw), appauth.MaxTokenBytes)
	}
	token, err := r.VerifyMessage(context.Background(), raw, now, authn.NewMemoryReplayCache())
	if err != nil {
		t.Fatalf("VerifyMessage: %v, want success", err)
	}
	if want := "sha256:" + strings.Repeat("a", 64); token.History != want {
		t.Fatalf("token.History = %q, want %q", token.History, want)
	}
}
