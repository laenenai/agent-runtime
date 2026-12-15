package skills_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/skills"
)

func TestParseValid(t *testing.T) {
	t.Parallel()

	s, err := skills.Parse("data-analyst", []byte("---\nname: data-analyst\ndescription: Analyse tabular files.\nallowed-tools: python bash\nmetadata:\n  x-runtime.sandbox.image: base\n---\n# Steps\nUse duckdb.\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got, want := s.AllowedTools, []string{"python", "bash"}; !slices.Equal(got, want) {
		t.Errorf("AllowedTools = %v, want %v", got, want)
	}
	if got, want := s.Metadata["x-runtime.sandbox.image"], "base"; got != want {
		t.Errorf("Metadata[x-runtime.sandbox.image] = %q, want %q", got, want)
	}
	if got, want := s.Body, "# Steps\nUse duckdb."; got != want {
		t.Errorf("Body = %q, want %q", got, want)
	}
}

func TestParseRejectsNamePattern(t *testing.T) {
	t.Parallel()

	// dirName equals the frontmatter name, so only the character and length
	// rules can reject these; the name-equals-directory rule cannot.
	for _, name := range []string{"Data", "a--b", "-ab", "ab-", strings.Repeat("x", 65)} {
		front := "---\nname: " + name + "\ndescription: d\n---\n"
		if _, err := skills.Parse(name, []byte(front)); err == nil {
			t.Errorf("Parse(%q) accepted an invalid name", name)
		}
	}
}

func TestParseRejects(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"name mismatch":       "---\nname: other\ndescription: d\n---\n",
		"uppercase":           "---\nname: Data\ndescription: d\n---\n",
		"double hyphen":       "---\nname: a--b\ndescription: d\n---\n",
		"leading hyphen":      "---\nname: -ab\ndescription: d\n---\n",
		"trailing hyphen":     "---\nname: ab-\ndescription: d\n---\n",
		"name too long":       "---\nname: " + strings.Repeat("x", 65) + "\ndescription: d\n---\n",
		"no description":      "---\nname: data-analyst\n---\n",
		"long description":    "---\nname: data-analyst\ndescription: " + strings.Repeat("x", 1025) + "\n---\n",
		"long compatibility":  "---\nname: data-analyst\ndescription: d\ncompatibility: " + strings.Repeat("x", 501) + "\n---\n",
		"non-string meta":     "---\nname: data-analyst\ndescription: d\nmetadata:\n  k: [1,2]\n---\n",
		"no frontmatter":      "# just markdown",
		"unterminated header": "---\nname: data-analyst\ndescription: d\n",
	}
	for name, md := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := skills.Parse("data-analyst", []byte(md)); err == nil {
				t.Fatal("want error")
			}
		})
	}
}
