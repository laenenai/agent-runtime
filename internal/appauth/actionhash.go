package appauth

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"unicode/utf8"

	"github.com/laenenai/agent-runtime/internal/jcs"
)

// ActionHash returns action hash v1 (README §9.1):
//
//	"sha256:" + hex(sha256(JCS({"v":1,"tool":<tool>,"arguments":<args>})))
//
// The arguments must be a JSON object; any refusal of the contract's JCS
// profile (invalid JSON, duplicate key, lone surrogate, unsafe number) is
// returned as that profile's sentinel error.
func ActionHash(tool string, args json.RawMessage) (string, error) {
	if !utf8.ValidString(tool) {
		return "", jcs.ErrInvalidJSON
	}
	canonicalArgs, err := jcs.Canonicalize(args)
	if err != nil {
		return "", err
	}
	if len(canonicalArgs) == 0 || canonicalArgs[0] != '{' {
		return "", jcs.ErrInvalidJSON
	}

	toolJSON, err := json.Marshal(tool)
	if err != nil {
		return "", jcs.ErrInvalidJSON
	}
	manifest := make([]byte, 0, len(toolJSON)+len(canonicalArgs)+32)
	manifest = append(manifest, `{"v":1,"tool":`...)
	manifest = append(manifest, toolJSON...)
	manifest = append(manifest, `,"arguments":`...)
	manifest = append(manifest, canonicalArgs...)
	manifest = append(manifest, '}')

	canonical, err := jcs.Canonicalize(manifest)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
