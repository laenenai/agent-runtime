package domain_test

import (
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/apphost/domain"
)

func TestParseQualifiedName(t *testing.T) {
	for _, tc := range []struct {
		name, level, id string
	}{
		{name: "platform/a", level: "platform", id: ""},
		{name: "org/invoice-reader", level: "org", id: ""},
		{name: "space/spc_01ARZ3NDEKTSV4RRFFQ69G5FAV/x", level: "space", id: "spc_01ARZ3NDEKTSV4RRFFQ69G5FAV"},
		{name: "personal/idn_01ARZ3NDEKTSV4RRFFQ69G5FAV/x", level: "personal", id: "idn_01ARZ3NDEKTSV4RRFFQ69G5FAV"},
	} {
		t.Run("accept "+tc.name, func(t *testing.T) {
			name, err := domain.ParseQualifiedName(tc.name)
			if err != nil {
				t.Fatal(err)
			}
			level, id := name.Level()
			if string(level) != tc.level || id != tc.id {
				t.Errorf("Level() = %q, %q; want %q, %q", level, id, tc.level, tc.id)
			}
		})
	}
	for _, name := range []string{"org/", "org/A", "space/spc_short/x", "kin/x", "org/" + strings.Repeat("a", 125), "org/a/b", "org/invoice reader"} {
		t.Run("refuse "+name, func(t *testing.T) {
			if _, err := domain.ParseQualifiedName(name); err == nil {
				t.Errorf("accepted invalid qualified name")
			}
		})
	}
}

func TestParseSkillHash(t *testing.T) {
	valid := "sha256:" + strings.Repeat("a", 64)
	hash, err := domain.ParseSkillHash(valid)
	if err != nil {
		t.Fatal(err)
	}
	if got := hash.Hex(); got != strings.Repeat("a", 64) {
		t.Errorf("Hex() = %q", got)
	}
	for _, value := range []string{"sha256:" + strings.Repeat("a", 63), "sha256:" + strings.Repeat("A", 64), "sha512:" + strings.Repeat("a", 64)} {
		if _, err := domain.ParseSkillHash(value); err == nil {
			t.Errorf("accepted invalid skill hash")
		}
	}
}

func TestParseTenant(t *testing.T) {
	for _, value := range []string{"a", "a.Z:9-_", strings.Repeat("x", 128)} {
		if _, err := domain.ParseTenant(value); err != nil {
			t.Errorf("ParseTenant rejected a valid opaque id: %v", err)
		}
	}
	for _, value := range []string{"", "bad tenant", "a/b", strings.Repeat("x", 129)} {
		if _, err := domain.ParseTenant(value); err == nil {
			t.Errorf("ParseTenant accepted an invalid opaque id")
		}
	}
	tenantTests := []struct {
		name, tenant string
		valid        bool
	}{
		{name: "platform/a", tenant: "", valid: true},
		{name: "platform/a", tenant: "tenant-a", valid: false},
		{name: "org/a", tenant: "", valid: false},
		{name: "space/spc_01ARZ3NDEKTSV4RRFFQ69G5FAV/a", tenant: "", valid: false},
		{name: "personal/idn_01ARZ3NDEKTSV4RRFFQ69G5FAV/a", tenant: "tenant-a", valid: true},
	}
	for _, tc := range tenantTests {
		name := domain.QualifiedName(tc.name)
		err := domain.ValidateTenantFor(name, domain.Tenant(tc.tenant))
		if (err == nil) != tc.valid {
			t.Errorf("ValidateTenantFor(%q) error = %v, valid=%v", tc.name, err, tc.valid)
		}
	}
}

func TestParseIssuer(t *testing.T) {
	if _, err := domain.ParseIssuer("https://app.example:443"); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"http://app.example", "https://app.example/path", "https://app.example?q", "https://app.example#f", "https://user@app.example"} {
		if _, err := domain.ParseIssuer(value); err == nil {
			t.Errorf("ParseIssuer accepted an invalid origin")
		}
	}
}
