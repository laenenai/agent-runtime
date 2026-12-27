package domain_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/laenenai/agent-runtime/apphost/domain"
)

func TestPublisherKeyIDVector(t *testing.T) {
	raw, err := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := domain.PublisherKeyIDOf(ed25519.PublicKey(raw)), domain.PublisherKeyID("pk_21fe31dfa154a261626bf854046fd227"); got != want {
		t.Errorf("PublisherKeyIDOf() = %q, want %q", got, want)
	}
}
