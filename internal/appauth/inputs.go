// Package appauth validates App-signed documents and builds the input
// manifest digest of the app-runtime-v1 contract.
package appauth

import (
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/sdk/go/core"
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
	coreEntries := make([]core.InputEntry, 0, len(entries))
	for _, e := range entries {
		coreEntries = append(coreEntries, core.InputEntry{
			Set:    e.Set,
			Name:   e.Name,
			SHA256: e.SHA256,
			Label: core.Label{
				Level:        e.Label.Level,
				Compartments: e.Label.Compartments,
			},
		})
	}
	return core.InputsDigest(coreEntries)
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
