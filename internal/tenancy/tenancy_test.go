package tenancy_test

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

func TestKeyForStable(t *testing.T) {
	t.Parallel()
	pattern := regexp.MustCompile(`^tn_[0-9a-f]{32}$`)
	first := tenancy.KeyFor("https://a", "t1")
	if second := tenancy.KeyFor("https://a", "t1"); first != second {
		t.Fatalf("KeyFor not stable: %q != %q", first, second)
	}
	if got := first.String(); !pattern.MatchString(got) {
		t.Errorf("key %q does not match %s", got, pattern)
	}
	if !natsx.ValidID(first.String()) {
		t.Errorf("key %q is not natsx.ValidID-safe", first)
	}
}

func TestKeyForSeparatesIssuers(t *testing.T) {
	t.Parallel()
	if a, b := tenancy.KeyFor("https://a", "t1"), tenancy.KeyFor("https://b", "t1"); a == b {
		t.Errorf("keys for different issuers must differ: %q", a)
	}
}

func TestKeyForNoConcatAmbiguity(t *testing.T) {
	t.Parallel()
	if a, b := tenancy.KeyFor("a", "bc"), tenancy.KeyFor("ab", "c"); a == b {
		t.Errorf("KeyFor has concatenation ambiguity: %q", a)
	}
}

func TestDeriveNoSeparatorCollision(t *testing.T) {
	t.Parallel()
	if a, b := tenancy.KeyFor("a\x00b", "c"), tenancy.KeyFor("a", "b\x00c"); a == b {
		t.Errorf("KeyFor collides across NUL separators: %q", a.String())
	}
}

func TestKeyZeroIsZero(t *testing.T) {
	t.Parallel()
	// Unforgeability is a compile-time property: Key and IssuerKey have an
	// unexported field, so tenancy.Key("raw") does not compile outside this
	// package. These assertions cover the zero value, which callers must
	// reject rather than use as an address.
	var k tenancy.Key
	if !k.IsZero() {
		t.Errorf("zero Key must report IsZero, got %q", k.String())
	}
	if tenancy.KeyFor("https://a", "t1").IsZero() {
		t.Error("derived Key must not be zero")
	}
	var ik tenancy.IssuerKey
	if !ik.IsZero() {
		t.Errorf("zero IssuerKey must report IsZero, got %q", ik.String())
	}
	if tenancy.IssuerKeyFor("https://a").IsZero() {
		t.Error("derived IssuerKey must not be zero")
	}
}

func TestKeyJSONRoundTrip(t *testing.T) {
	t.Parallel()
	k := tenancy.KeyFor("https://a", "t1")
	data, err := json.Marshal(k)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if string(data) != `"`+k.String()+`"` {
		t.Errorf("Marshal = %s, want the wire string %q", data, k.String())
	}
	var got tenancy.Key
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if got != k {
		t.Errorf("Unmarshal = %q, want %q", got, k)
	}
	for _, raw := range []string{`"t1"`, `"tenant.t1"`, `"tn_XYZ"`} {
		var malformed tenancy.Key
		if err := json.Unmarshal([]byte(raw), &malformed); err == nil {
			t.Errorf("Unmarshal(%s) accepted a malformed key", raw)
		}
		if !malformed.IsZero() {
			t.Errorf("failed Unmarshal changed the key to %q", malformed)
		}
	}
}

func TestParseKeyRefusesMalformed(t *testing.T) {
	t.Parallel()
	for _, s := range []string{
		"",
		"t1",
		"tn_XYZ",
		"tn_" + strings.Repeat("a", 31),
		"at_" + strings.Repeat("a", 32),
		tenancy.KeyFor("https://a", "t1").String() + "\n",
	} {
		if _, err := tenancy.ParseKey(s); err == nil {
			t.Errorf("ParseKey(%q) accepted malformed key: %q", s, s)
		}
	}
}

func TestIssuerKeyFor(t *testing.T) {
	t.Parallel()
	pattern := regexp.MustCompile(`^ap_[0-9a-f]{32}$`)
	first := tenancy.IssuerKeyFor("https://a")
	if second := tenancy.IssuerKeyFor("https://a"); first != second {
		t.Fatalf("IssuerKeyFor not stable: %q != %q", first, second)
	}
	if got := first.String(); !pattern.MatchString(got) {
		t.Errorf("issuer key %q does not match %s", got, pattern)
	}
	if first.String() == tenancy.KeyFor("https://a", "https://a").String() {
		t.Errorf("issuer key must differ from tenant key for same string")
	}
	if parsed, err := tenancy.ParseIssuerKey(first.String()); err != nil || parsed != first {
		t.Errorf("ParseIssuerKey(%q) = %q, %v; want %q, nil", first, parsed, err, first)
	}
	if _, err := tenancy.ParseIssuerKey("ap_XYZ"); err == nil {
		t.Error("ParseIssuerKey accepted malformed issuer key")
	}
}
