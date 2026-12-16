// Package agex is the runtime's small age boundary.
//
// The runtime uses age (X25519) in two directions: it encrypts exports to the
// app's recipient, and it decrypts inputs that the app encrypted to the
// runtime's recipient. Both directions share the same header test, so plain
// input keeps working unchanged.
package agex

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"
)

// Header is the start of an age v1 file. A payload that begins with it is
// ciphertext; anything else is treated as plaintext input.
const Header = "age-encryption.org/v1"

// ErrNoIdentity reports encrypted input when the runtime has no identity to
// open it with. It never contains the input.
var ErrNoIdentity = errors.New("agex: encrypted input but no identity is configured")

// IsEncrypted reports whether data starts with the age header.
func IsEncrypted(data []byte) bool {
	return bytes.HasPrefix(data, []byte(Header))
}

// Generate returns a fresh X25519 identity. The identity is the secret; its
// Recipient is what is published. Callers keep the identity in memory or a
// 0600 file and never log it.
func Generate() (*age.X25519Identity, error) {
	identity, err := age.GenerateX25519Identity() //nolint:staticcheck // X25519 is the design's recipient format (§13a).
	if err != nil {
		return nil, fmt.Errorf("agex: generate identity: %w", err)
	}
	return identity, nil
}

// LoadIdentity reads one X25519 identity from a file. The file is the
// runtime's INPUT_AGE_IDENTITY_FILE; it is parsed, never echoed.
func LoadIdentity(path string) (*age.X25519Identity, error) {
	if path == "" {
		return nil, errors.New("agex: identity file path is empty")
	}
	data, err := os.ReadFile(path) // #nosec G304 -- the operator names this file.
	if err != nil {
		return nil, fmt.Errorf("agex: read identity file: %w", err)
	}
	identity, err := age.ParseX25519Identity(strings.TrimSpace(string(data)))
	if err != nil {
		// age's error names the line, not the key, but narrow it anyway so no
		// caller can accidentally print a fragment of the secret.
		return nil, errors.New("agex: identity file is not an age X25519 identity")
	}
	return identity, nil
}

// LoadOrGenerate reads path when it names a file, and otherwise generates an
// ephemeral identity. The bool reports whether the identity is ephemeral, so a
// caller can warn that encrypted input addressed to it will not survive a
// restart.
func LoadOrGenerate(path string) (*age.X25519Identity, bool, error) {
	if strings.TrimSpace(path) != "" {
		identity, err := LoadIdentity(path)
		if err != nil {
			return nil, false, err
		}
		return identity, false, nil
	}
	identity, err := Generate()
	if err != nil {
		return nil, false, err
	}
	return identity, true, nil
}

// Recipient returns the public "age1..." key for identity.
func Recipient(identity *age.X25519Identity) string {
	if identity == nil {
		return ""
	}
	return identity.Recipient().String()
}

// DecryptReader returns a reader for a stream that may or may not be age
// ciphertext. It peeks the first bytes without buffering the body: the age
// header makes it decrypt as it is read, and anything else is passed through
// unchanged. The runtime's input path uses this so a 100 MiB file is decrypted
// in one pass and never held in memory.
//
// Encrypted input with no identity is ErrNoIdentity, and ciphertext for
// another recipient is an error, never a plaintext pass-through.
func DecryptReader(r io.Reader, identity *age.X25519Identity) (io.Reader, error) {
	br := bufio.NewReader(r)
	head, err := br.Peek(len(Header))
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
		// The stream itself is failing; let the caller's first Read surface
		// it rather than calling an unreadable stream undecryptable.
		return br, nil
	}
	if !IsEncrypted(head) {
		return br, nil
	}
	if identity == nil {
		return nil, ErrNoIdentity
	}
	reader, err := age.Decrypt(br, identity)
	if err != nil {
		return nil, errors.New("agex: input is not decryptable with the runtime's identity")
	}
	return reader, nil
}

// DecryptIfEncrypted opens data when it is age ciphertext and returns it
// otherwise unchanged. An encrypted payload with no identity is an error, not
// a plaintext pass-through: silently staging ciphertext as an input would fail
// the run much later.
func DecryptIfEncrypted(data []byte, identity *age.X25519Identity) ([]byte, error) {
	if !IsEncrypted(data) {
		return data, nil
	}
	if identity == nil {
		return nil, ErrNoIdentity
	}
	reader, err := age.Decrypt(bytes.NewReader(data), identity)
	if err != nil {
		return nil, errors.New("agex: input is not decryptable with the runtime's identity")
	}
	plaintext, err := io.ReadAll(reader)
	if err != nil {
		return nil, errors.New("agex: decrypt input")
	}
	return plaintext, nil
}
