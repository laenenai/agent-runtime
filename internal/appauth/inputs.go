// Package appauth validates App-signed documents and builds the input
// manifest digest of the app-runtime-v1 contract.
package appauth

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"unicode/utf8"

	"github.com/laenenai/agent-runtime/internal/jcs"
	"github.com/laenenai/agent-runtime/internal/labels"
)

// InputEntry is one SendMessage input or dev file, as it enters the input
// manifest digest of README §11.1.
type InputEntry struct {
	Set    string
	Name   string
	SHA256 string
	Label  labels.Label
}

// InputsDigest returns "sha256:" + lowercase hex of the canonical input
// manifest. Entries are sorted by set, then by name bytes; compartments must
// already be sorted and unique.
func InputsDigest(entries []InputEntry) (string, error) {
	sorted := make([]InputEntry, len(entries))
	copy(sorted, entries)
	for _, e := range sorted {
		if err := e.validate(); err != nil {
			return "", err
		}
	}
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Set != sorted[j].Set {
			return sorted[i].Set < sorted[j].Set
		}
		return sorted[i].Name < sorted[j].Name
	})
	for i := 1; i < len(sorted); i++ {
		if sorted[i].Set == sorted[i-1].Set && sorted[i].Name == sorted[i-1].Name {
			return "", fmt.Errorf("appauth: duplicate input name in set %q", sorted[i].Set)
		}
	}

	m := manifest{V: 1, Inputs: make([]manifestInput, 0, len(sorted))}
	for _, e := range sorted {
		m.Inputs = append(m.Inputs, manifestInput{
			Set:    e.Set,
			Name:   e.Name,
			SHA256: e.SHA256,
			Label:  manifestLabel{Level: e.Label.Level, Compartments: e.Label.Compartments},
		})
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("appauth: marshal input manifest: %w", err)
	}
	canonical, err := jcs.Canonicalize(raw)
	if err != nil {
		return "", fmt.Errorf("appauth: canonicalize input manifest: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// StartLabel is the join of every input's label, or public{} when there are
// none (README §11.1).
func StartLabel(entries []InputEntry) labels.Label {
	if len(entries) == 0 {
		return labels.Label{Level: "public", Compartments: []string{}}
	}
	out := entries[0].Label
	for _, e := range entries[1:] {
		out = out.Join(e.Label)
	}
	return out
}

func (e InputEntry) validate() error {
	if e.Set != "input" && e.Set != "dev" {
		return fmt.Errorf("appauth: input set %q is neither input nor dev", e.Set)
	}
	if e.Name == "" {
		return fmt.Errorf("appauth: input name is empty")
	}
	if !utf8.ValidString(e.Name) {
		return fmt.Errorf("appauth: input name is not valid UTF-8")
	}
	if !isLowerHex(e.SHA256, 64) {
		return fmt.Errorf("appauth: input sha256 must be 64 lowercase hex characters")
	}
	canonical, err := labels.Parse(e.Label.Level, e.Label.Compartments)
	if err != nil {
		return fmt.Errorf("appauth: input label: %w", err)
	}
	if !equalStrings(canonical.Compartments, e.Label.Compartments) {
		return fmt.Errorf("appauth: input compartments are not sorted and unique")
	}
	return nil
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

type manifest struct {
	V      int             `json:"v"`
	Inputs []manifestInput `json:"inputs"`
}

type manifestInput struct {
	Set    string        `json:"set"`
	Name   string        `json:"name"`
	SHA256 string        `json:"sha256"`
	Label  manifestLabel `json:"label"`
}

type manifestLabel struct {
	Level        string   `json:"level"`
	Compartments []string `json:"compartments"`
}
