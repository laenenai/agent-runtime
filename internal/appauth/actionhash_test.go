package appauth_test

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/sdk/go/core"
)

type actionHashExpect struct {
	ActionHash string `json:"action_hash"`
	Refused    string `json:"refused"`
}

type actionHashVector struct {
	Name      string           `json:"name"`
	Tool      string           `json:"tool"`
	Arguments string           `json:"arguments"`
	Expect    actionHashExpect `json:"expect"`
}

type actionHashFile struct {
	ActionHash []actionHashVector `json:"action_hash"`
}

// TestActionHashVectors reproduces every action-hash vector in the contract's
// fixtures and the README's write_file example (APR-1).
func TestActionHashVectors(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../docs/contracts/app-runtime-v1/fixtures/jcs-vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var f actionHashFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(f.ActionHash) == 0 {
		t.Fatal("no action-hash vectors found")
	}
	for _, v := range f.ActionHash {
		t.Run(v.Name, func(t *testing.T) {
			t.Parallel()
			got, err := appauth.ActionHash(v.Tool, json.RawMessage(v.Arguments))
			if v.Expect.Refused != "" {
				if !errors.Is(err, hashRefusal(v.Expect.Refused)) {
					t.Fatalf("error = %v, want refusal %q", err, v.Expect.Refused)
				}
				return
			}
			if err != nil {
				t.Fatalf("ActionHash: %v, want success", err)
			}
			if got != v.Expect.ActionHash {
				t.Fatalf("action hash = %s, want %s", got, v.Expect.ActionHash)
			}
		})
	}

	t.Run("readme_write_file", func(t *testing.T) {
		t.Parallel()
		got, err := appauth.ActionHash("write_file",
			json.RawMessage(`{"path":"report.md","overwrite":true,"lines":3}`))
		if err != nil {
			t.Fatalf("ActionHash: %v", err)
		}
		const want = "sha256:101089334341e13f0be543f69d8de49edfd5f0c3ce4bd1e6473529e8ff1c8843"
		if got != want {
			t.Fatalf("action hash = %s, want %s", got, want)
		}
	})

	t.Run("unsafe_number_1e21", func(t *testing.T) {
		t.Parallel()
		_, err := appauth.ActionHash("transfer", json.RawMessage(`{"amount":1e21}`))
		if !errors.Is(err, core.ErrUnsafeNumber) {
			t.Fatalf("error = %v, want unsafe_number", err)
		}
	})
}

// TestActionHashRefusesNonObjectArguments follows the reference profile: the
// tool call's arguments must be a JSON object.
func TestActionHashRefusesNonObjectArguments(t *testing.T) {
	t.Parallel()
	for _, args := range []string{`[]`, `"x"`, `1`, `null`, ``, `{"a":1} trailing`} {
		if _, err := appauth.ActionHash("write_file", json.RawMessage(args)); !errors.Is(err, core.ErrInvalidJSON) {
			t.Fatalf("ActionHash(%s) error = %v, want invalid_json", args, err)
		}
	}
}

func hashRefusal(code string) error {
	switch code {
	case "invalid_json":
		return core.ErrInvalidJSON
	case "duplicate_key":
		return core.ErrDuplicateKey
	case "lone_surrogate":
		return core.ErrLoneSurrogate
	case "unsafe_number":
		return core.ErrUnsafeNumber
	case "too_deep":
		return core.ErrTooDeep
	default:
		return nil
	}
}

// TestCheckArgumentsSize proves arguments whose JCS form exceeds 65,536
// characters are refused as arguments_too_large, counted in characters, not
// bytes (README §9.1, change P-1).
func TestCheckArgumentsSize(t *testing.T) {
	t.Parallel()
	// {"a":"<n chars>"} is n + 8 characters.
	at := `{"a":"` + strings.Repeat("x", appauth.MaxArgumentsChars-8) + `"}`
	if err := appauth.CheckArgumentsSize(json.RawMessage(at)); err != nil {
		t.Fatalf("65,536 characters: %v, want accepted", err)
	}
	over := `{"a":"` + strings.Repeat("x", appauth.MaxArgumentsChars-7) + `"}`
	if err := appauth.CheckArgumentsSize(json.RawMessage(over)); !errors.Is(err, appauth.ErrArgumentsTooLarge) {
		t.Fatalf("65,537 characters: %v, want arguments_too_large", err)
	}
	// Two-byte characters: 65,536 characters is more than 65,536 bytes.
	wide := `{"a":"` + strings.Repeat("\u00e9", appauth.MaxArgumentsChars-8) + `"}`
	if err := appauth.CheckArgumentsSize(json.RawMessage(wide)); err != nil {
		t.Fatalf("65,536 two-byte characters: %v, want accepted", err)
	}
}
