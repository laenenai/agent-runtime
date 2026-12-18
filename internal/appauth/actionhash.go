package appauth

import (
	"encoding/json"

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
