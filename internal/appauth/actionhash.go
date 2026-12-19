package appauth

import (
	"encoding/json"
	"errors"
	"unicode/utf8"

	"github.com/laenenai/agent-runtime/sdk/go/core"
)

// ActionHash returns action hash v1 (README §9.1):
//
//	"sha256:" + hex(sha256(JCS({"v":1,"tool":<tool>,"arguments":<args>})))
//
// The arguments must be a JSON object; any refusal of the contract's JCS
// profile (invalid JSON, duplicate key, lone surrogate, unsafe number) is
// returned as that profile's sentinel error.
func ActionHash(tool string, args json.RawMessage) (string, error) {
	return core.ActionHash(tool, args)
}

// MaxArgumentsChars bounds the JCS form of an action's arguments, in
// characters (README §9.1, change P-1): the approval_requested signal carries
// it as arguments_json, which the app accepts up to this length.
const MaxArgumentsChars = 65536

// ErrArgumentsTooLarge is the tool-call refusal for arguments whose JCS form
// exceeds MaxArgumentsChars.
var ErrArgumentsTooLarge = errors.New("arguments_too_large")

// CheckArgumentsSize refuses arguments whose JCS form is longer than
// MaxArgumentsChars characters. A profile refusal is returned unchanged.
func CheckArgumentsSize(args json.RawMessage) error {
	canonical, err := core.Canonicalize(args)
	if err != nil {
		return err
	}
	if utf8.RuneCount(canonical) > MaxArgumentsChars {
		return ErrArgumentsTooLarge
	}
	return nil
}

// CanonicalArguments returns the JCS form of an action's arguments under the
// §9.1 profile: exactly the bytes ActionHash covers, which approval_requested
// carries as arguments_json (change P-1).
func CanonicalArguments(args json.RawMessage) ([]byte, error) {
	return core.Canonicalize(args)
}
