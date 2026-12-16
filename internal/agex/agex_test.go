package agex_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"testing"

	"filippo.io/age"

	"github.com/laenenai/agent-runtime/internal/agex"
)

// TestDecryptReader pins the streaming boundary: a plaintext body is returned
// unchanged, an age body addressed to the runtime is decrypted as it is read,
// and neither a missing identity nor the wrong one can turn ciphertext into a
// plaintext pass-through.
func TestDecryptReader(t *testing.T) {
	t.Parallel()

	identity, err := agex.Generate()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	other, err := agex.Generate()
	if err != nil {
		t.Fatalf("generate second identity: %v", err)
	}

	plaintext := make([]byte, 64<<10)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatalf("random plaintext: %v", err)
	}

	encrypted := encryptTo(t, identity, plaintext)

	read := func(t *testing.T, r io.Reader) []byte {
		t.Helper()
		data, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		return data
	}

	t.Run("plaintext passes through", func(t *testing.T) {
		t.Parallel()
		r, err := agex.DecryptReader(bytes.NewReader(plaintext), identity)
		if err != nil {
			t.Fatalf("DecryptReader: %v", err)
		}
		if got := read(t, r); !bytes.Equal(got, plaintext) {
			t.Fatal("plaintext was not returned byte-equal")
		}
	})

	t.Run("encrypted to the identity", func(t *testing.T) {
		t.Parallel()
		r, err := agex.DecryptReader(bytes.NewReader(encrypted), identity)
		if err != nil {
			t.Fatalf("DecryptReader: %v", err)
		}
		if got := read(t, r); !bytes.Equal(got, plaintext) {
			t.Fatal("ciphertext did not decrypt to the original plaintext")
		}
	})

	t.Run("wrong identity", func(t *testing.T) {
		t.Parallel()
		if _, err := agex.DecryptReader(bytes.NewReader(encrypted), other); err == nil {
			t.Fatal("ciphertext encrypted to another key was accepted")
		}
	})

	t.Run("nil identity", func(t *testing.T) {
		t.Parallel()
		_, err := agex.DecryptReader(bytes.NewReader(encrypted), nil)
		if err == nil {
			t.Fatal("encrypted input was accepted with no identity")
		}
		if !errors.Is(err, agex.ErrNoIdentity) {
			t.Fatalf("error = %v, want agex.ErrNoIdentity", err)
		}
	})
}

// encryptTo wraps plaintext in an age v1 file addressed to identity.
func encryptTo(t *testing.T, identity *age.X25519Identity, plaintext []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, identity.Recipient())
	if err != nil {
		t.Fatalf("age.Encrypt: %v", err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatalf("write plaintext: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close age writer: %v", err)
	}
	return buf.Bytes()
}
