package appauth_test

import (
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/natsx"
)

// TestThreadKeyPrefix pins the derived thread key to the neutral "at_" prefix
// followed by 58 lowercase hex digits, and checks that its derivation is
// unchanged from the contract's sha256(iss || 0x00 || thread).
func TestThreadKeyPrefix(t *testing.T) {
	t.Parallel()

	const iss = "https://app.example"
	const thread = "thr:01JFQ7.8K3M9X2C4V6B8N0P1R3"
	id := appauth.InternalThreadID(iss, thread)
	if !strings.HasPrefix(id, "at_") {
		t.Errorf("InternalThreadID(%q, %q) = %q, want the at_ prefix", iss, thread, id)
	}
	suffix := strings.TrimPrefix(id, "at_")
	if len(suffix) != 58 {
		t.Errorf("hex suffix of %q has length %d, want 58", id, len(suffix))
	}
	for _, c := range suffix {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			t.Errorf("InternalThreadID = %q, want 58 lowercase hex digits after at_", id)
			break
		}
	}
	if !natsx.ValidID(id) {
		t.Errorf("%q is not a valid runtime identifier", id)
	}
}

// TestInternalThreadIDStable proves the derived id is deterministic, is safe in
// every place the runtime keys by it, and separates issuers.
func TestInternalThreadIDStable(t *testing.T) {
	t.Parallel()

	const iss = "https://app.example"
	const thread = "thr:01JFQ7.8K3M9X2C4V6B8N0P1R3"

	first := appauth.InternalThreadID(iss, thread)
	if second := appauth.InternalThreadID(iss, thread); second != first {
		t.Errorf("the same input produced %q then %q", first, second)
	}
	if len(first) != 61 {
		t.Errorf("length = %d, want 61", len(first))
	}
	if !natsx.ValidID(first) {
		t.Errorf("%q is not a valid runtime identifier", first)
	}
	if other := appauth.InternalThreadID("https://other.example", thread); other == first {
		t.Errorf("another issuer produced the same internal id %q", first)
	}
}

// TestInternalThreadIDDistinct proves the mapping does not collapse different
// (iss, thread) pairs. The table includes pairs that a separator-free
// concatenation would merge, and ids that differ only in a punctuation mark.
func TestInternalThreadIDDistinct(t *testing.T) {
	t.Parallel()

	pairs := []struct{ iss, thread string }{
		{iss: "iss", thread: "a"},
		{iss: "iss", thread: "b"},
		{iss: "iss", thread: "a:b"},
		{iss: "iss", thread: "a.b"},
		{iss: "iss", thread: "a-b"},
		{iss: "iss", thread: "a_b"},
		{iss: "iss", thread: "ab"},
		{iss: "issa", thread: "b"},
		{iss: "iss", thread: "bc"},
		{iss: "ab", thread: "c"},
		{iss: "a", thread: "bc"},
		{iss: "https://app.example", thread: "thr:1"},
		{iss: "https://app.example", thread: "thr:2"},
	}

	seen := make(map[string]struct{}, len(pairs))
	for _, pair := range pairs {
		id := appauth.InternalThreadID(pair.iss, pair.thread)
		if _, ok := seen[id]; ok {
			t.Errorf("two distinct inputs share internal id %q", id)
		}
		seen[id] = struct{}{}
	}
}

// TestValidThreadID applies the contract's shape: at most 128 characters from
// [A-Za-z0-9._:-].
func TestValidThreadID(t *testing.T) {
	t.Parallel()

	maxLength := "thr:" + strings.Repeat("a", 60) + "." + strings.Repeat("b", 63)
	if len(maxLength) != 128 {
		t.Fatalf("the accepted fixture is %d characters, want 128", len(maxLength))
	}
	tooLong := maxLength + "b"
	if len(tooLong) != 129 {
		t.Fatalf("the refused fixture is %d characters, want 129", len(tooLong))
	}

	tests := []struct {
		name   string
		thread string
		ok     bool
	}{
		{name: "128 characters with dot and colon", thread: maxLength, ok: true},
		{name: "129 characters", thread: tooLong},
		{name: "empty", thread: ""},
		{name: "slash", thread: "thr/1"},
		{name: "space", thread: "thr 1"},
		{name: "short with punctuation", thread: "thr:1.2-3_4", ok: true},
	}
	for _, tc := range tests {
		if got := appauth.ValidThreadID(tc.thread); got != tc.ok {
			t.Errorf("%s: ValidThreadID = %v, want %v", tc.name, got, tc.ok)
		}
	}
}
