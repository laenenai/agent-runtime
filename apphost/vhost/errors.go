package vhost

import (
	"encoding/json"
	"net/http"
)

// errorBody is the exact shape every non-200 answer on the app listener
// carries: {"code":"<code>"} and nothing else (README §3.2).
type errorBody struct {
	Code string `json:"code"`
}

// WriteJSONError writes a plain-JSON refusal: Cache-Control: no-store,
// Content-Type: application/json, and a body of exactly {"code":"<code>"}.
// The router has already set x-request-id on the writer by the time a
// handler calls this.
func WriteJSONError(w http.ResponseWriter, status int, code string) {
	body, err := json.Marshal(errorBody{Code: code})
	if err != nil {
		// A string cannot fail to marshal; this branch is unreachable.
		// Keep the body exact even so.
		status = http.StatusInternalServerError
		body = []byte(`{"code":"internal"}`)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
