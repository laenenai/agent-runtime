package appauth_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/authn"
)

// TestMessagesVectors proves every pinned messages vector in the contract hashes
// to its digest with the Go implementation, and that the pinned canonical form
// hashes to the same digest.
func TestMessagesVectors(t *testing.T) {
	t.Parallel()

	path := filepath.Join("..", "..", "docs", "contracts", "app-runtime-v1",
		"conformance", "messages-vectors.json")
	data, err := os.ReadFile(path) // #nosec G304 -- a fixed contract path, not request input.
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var doc struct {
		Vectors []struct {
			Name      string                  `json:"name"`
			Messages  []appauth.DigestMessage `json:"messages"`
			Canonical string                  `json:"canonical"`
			Digest    string                  `json:"digest"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	if len(doc.Vectors) != 6 {
		t.Fatalf("messages vectors = %d, want 6", len(doc.Vectors))
	}
	for _, v := range doc.Vectors {
		v := v
		t.Run(v.Name, func(t *testing.T) {
			t.Parallel()
			got, err := appauth.MessagesDigest(v.Messages)
			if err != nil {
				t.Fatalf("MessagesDigest: %v", err)
			}
			if got != v.Digest {
				t.Fatalf("MessagesDigest = %s, want %s", got, v.Digest)
			}
			sum := sha256.Sum256([]byte(v.Canonical))
			if want := "sha256:" + hex.EncodeToString(sum[:]); want != v.Digest {
				t.Fatalf("sha256(canonical) = %s, want %s", want, v.Digest)
			}
		})
	}
}

// TestMessagesEmptyDigest proves the pinned empty-list digest is produced for
// no messages and accepted on a message token. A continuation carries no new
// message (§9a.3), so its messages digest is over the empty list.
func TestMessagesEmptyDigest(t *testing.T) {
	t.Parallel()

	const emptyDigest = "sha256:f4c58647ca26dc59ce0cd08d2f55ecf9d9cff4cce9b050e98b7f641d3a16b822"
	got, err := appauth.MessagesDigest(nil)
	if err != nil {
		t.Fatalf("MessagesDigest(nil): %v", err)
	}
	if got != emptyDigest {
		t.Fatalf("MessagesDigest(nil) = %s, want %s", got, emptyDigest)
	}
	got, err = appauth.MessagesDigest([]appauth.DigestMessage{})
	if err != nil {
		t.Fatalf("MessagesDigest(empty): %v", err)
	}
	if got != emptyDigest {
		t.Fatalf("MessagesDigest(empty) = %s, want %s", got, emptyDigest)
	}

	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)
	doc := messageDoc(now)
	doc["messages"] = emptyDigest
	raw := iss.mint(t, typMessage, iss.kid, doc)
	token, err := r.VerifyMessage(context.Background(), raw, now, authn.NewMemoryReplayCache())
	if err != nil {
		t.Fatalf("VerifyMessage with empty-list digest: %v, want success", err)
	}
	if token.Messages != emptyDigest {
		t.Fatalf("token.Messages = %q, want %q", token.Messages, emptyDigest)
	}
}

// TestHistoryClaimRefusedAsUnknown proves a token carrying the former history
// claim, with or without messages, is refused like any unknown member.
func TestHistoryClaimRefusedAsUnknown(t *testing.T) {
	t.Parallel()

	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)
	for _, withMessages := range []bool{false, true} {
		name := "history_only"
		if withMessages {
			name = "history_and_messages"
		}
		t.Run(name, func(t *testing.T) {
			doc := messageDoc(now)
			if !withMessages {
				delete(doc, "messages")
			}
			doc["history"] = "sha256:" + strings.Repeat("a", 64)
			raw := iss.mint(t, typMessage, iss.kid, doc)
			_, err := r.VerifyMessage(context.Background(), raw, now, authn.NewMemoryReplayCache())
			if !errors.Is(err, appauth.ErrRefused) {
				t.Fatalf("VerifyMessage with history = %v, want ErrRefused", err)
			}
		})
	}
}

// TestMessagesTokenWithin2KiB proves a realistic message token carrying a
// messages claim stays within the contract's 2 KiB cap and verifies.
func TestMessagesTokenWithin2KiB(t *testing.T) {
	t.Parallel()

	iss := newTestIssuer(t)
	srv := newJWKS(t, iss.jwks(t))
	r := newRegistry(t, srv.URL())
	now := time.Now().UTC().Truncate(time.Second)

	doc := messageDoc(now)
	doc["messages"] = "sha256:" + strings.Repeat("a", 64)
	atCap := ctxDoc(16, 38)
	for i := range 15 {
		atCap[fmt.Sprintf("k%02d", i)] = strings.Repeat("a", 39)
	}
	doc["ctx"] = atCap
	raw := iss.mint(t, typMessage, iss.kid, doc)
	if len(raw) > appauth.MaxTokenBytes {
		t.Fatalf("message token with messages is %d bytes, want at most %d", len(raw), appauth.MaxTokenBytes)
	}
	token, err := r.VerifyMessage(context.Background(), raw, now, authn.NewMemoryReplayCache())
	if err != nil {
		t.Fatalf("VerifyMessage: %v, want success", err)
	}
	if want := "sha256:" + strings.Repeat("a", 64); token.Messages != want {
		t.Fatalf("token.Messages = %q, want %q", token.Messages, want)
	}
}
