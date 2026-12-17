package jcs_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/laenenai/agent-runtime/internal/jcs"
)

type jcsExpect struct {
	Canonical  string `json:"canonical"`
	SHA256     string `json:"sha256"`
	ActionHash string `json:"action_hash"`
	Refused    string `json:"refused"`
}

type canonicalVector struct {
	Name   string    `json:"name"`
	What   string    `json:"what"`
	Input  string    `json:"input"`
	Expect jcsExpect `json:"expect"`
}

type actionVector struct {
	Name      string    `json:"name"`
	Tool      string    `json:"tool"`
	Arguments string    `json:"arguments"`
	Expect    jcsExpect `json:"expect"`
}

type vectorFile struct {
	Canonical  []canonicalVector `json:"canonical"`
	ActionHash []actionVector    `json:"action_hash"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	raw, err := os.ReadFile("../../docs/contracts/app-runtime-v1/fixtures/jcs-vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var f vectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	return f
}

func refusal(code string) error {
	switch code {
	case "invalid_json":
		return jcs.ErrInvalidJSON
	case "duplicate_key":
		return jcs.ErrDuplicateKey
	case "lone_surrogate":
		return jcs.ErrLoneSurrogate
	case "unsafe_number":
		return jcs.ErrUnsafeNumber
	default:
		return nil
	}
}

func digest(canonical []byte) string {
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestJCSVectors(t *testing.T) {
	t.Parallel()
	f := loadVectors(t)
	if got := len(f.Canonical) + len(f.ActionHash); got != 15 {
		t.Fatalf("vectors: got %d, want 15", got)
	}

	for _, v := range f.Canonical {
		v := v
		t.Run(v.Name, func(t *testing.T) {
			t.Parallel()
			checkVector(t, v.Input, v.Expect, v.Expect.SHA256)
		})
	}
	for _, v := range f.ActionHash {
		v := v
		t.Run("action/"+v.Name, func(t *testing.T) {
			t.Parallel()
			input := fmt.Sprintf(`{"v":1,"tool":%q,"arguments":%s}`, v.Tool, v.Arguments)
			checkVector(t, input, v.Expect, v.Expect.ActionHash)
		})
	}
}

func checkVector(t *testing.T, input string, want jcsExpect, wantHash string) {
	t.Helper()
	got, err := jcs.Canonicalize([]byte(input))
	if want.Refused != "" {
		if err == nil {
			t.Fatalf("got %s, want refusal %q", got, want.Refused)
		}
		if !errors.Is(err, refusal(want.Refused)) {
			t.Fatalf("refusal: got %v, want %q", err, want.Refused)
		}
		return
	}
	if err != nil {
		t.Fatalf("canonicalize: %v", err)
	}
	if string(got) != want.Canonical {
		t.Fatalf("canonical:\n got %s\nwant %s", got, want.Canonical)
	}
	if h := digest(got); h != wantHash {
		t.Fatalf("hash: got %s, want %s", h, wantHash)
	}
}
