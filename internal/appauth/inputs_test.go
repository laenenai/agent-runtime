package appauth_test

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"testing"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/labels"
)

func hexSHA(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func mustParse(t *testing.T, level string, comps []string) labels.Label {
	t.Helper()
	l, err := labels.Parse(level, comps)
	if err != nil {
		t.Fatalf("parse %q %v: %v", level, comps, err)
	}
	return l
}

func TestInputsVector(t *testing.T) {
	t.Parallel()

	briefSHA := hexSHA("brief")
	salariesSHA := hexSHA("salaries")
	if briefSHA != "29a8825bd242f14386ee528d76e0e8f1e38f3c8c4047d7b2d6df7493368a17d0" {
		t.Fatalf("brief sha256: got %s", briefSHA)
	}
	if salariesSHA != "e54207260c3c9f22df95e55553a1cd8174d778d3570866fa92aff4a20edf2181" {
		t.Fatalf("salaries sha256: got %s", salariesSHA)
	}

	entries := []appauth.InputEntry{
		{Set: "input", Name: "brief.pdf", SHA256: briefSHA, Label: mustParse(t, "internal", nil)},
		{Set: "input", Name: "salaries.xlsx", SHA256: salariesSHA, Label: mustParse(t, "confidential", []string{"hr"})},
	}

	got, err := appauth.InputsDigest(entries)
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	const want = "sha256:dcf5ceff46d42a0b57f5f7c6631f5c0024b65f93ba772e68342381b95d9e71a5"
	if got != want {
		t.Fatalf("digest: got %s, want %s", got, want)
	}

	start := appauth.StartLabel(entries)
	if start.Level != "confidential" || !slices.Equal(start.Compartments, []string{"hr"}) {
		t.Fatalf("start label: got %+v", start)
	}
}

func TestInputsRefusals(t *testing.T) {
	t.Parallel()

	internal := mustParse(t, "internal", nil)
	sha := hexSHA("x")
	valid := appauth.InputEntry{Set: "input", Name: "a.pdf", SHA256: sha, Label: internal}

	tests := []struct {
		name    string
		entries []appauth.InputEntry
	}{
		{
			name: "duplicate name within a set",
			entries: []appauth.InputEntry{
				valid,
				{Set: "input", Name: "a.pdf", SHA256: hexSHA("y"), Label: internal},
			},
		},
		{
			name: "unsorted compartments",
			entries: []appauth.InputEntry{
				{Set: "input", Name: "a.pdf", SHA256: sha, Label: labels.Label{Level: "confidential", Compartments: []string{"b", "a"}}},
			},
		},
		{
			name: "duplicate compartments",
			entries: []appauth.InputEntry{
				{Set: "input", Name: "a.pdf", SHA256: sha, Label: labels.Label{Level: "confidential", Compartments: []string{"a", "a"}}},
			},
		},
		{
			name: "unknown set",
			entries: []appauth.InputEntry{
				{Set: "other", Name: "a.pdf", SHA256: sha, Label: internal},
			},
		},
		{
			name: "sha256 is not lowercase hex",
			entries: []appauth.InputEntry{
				{Set: "input", Name: "a.pdf", SHA256: "ABC", Label: internal},
			},
		},
		{
			name: "empty name",
			entries: []appauth.InputEntry{
				{Set: "input", Name: "", SHA256: sha, Label: internal},
			},
		},
		{
			name: "name is not valid UTF-8",
			entries: []appauth.InputEntry{
				{Set: "input", Name: "a\xff.pdf", SHA256: sha, Label: internal},
			},
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got, err := appauth.InputsDigest(tc.entries); err == nil {
				t.Fatalf("digest: got %s, want refusal", got)
			}
		})
	}
}

func TestStartLabelEmpty(t *testing.T) {
	t.Parallel()
	got := appauth.StartLabel(nil)
	if got.Level != "public" || len(got.Compartments) != 0 {
		t.Fatalf("start label: got %+v, want public{}", got)
	}
}
