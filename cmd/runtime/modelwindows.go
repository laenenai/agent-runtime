package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// modelWindowsTimeout bounds the one startup read of LiteLLM's model list. A
// gateway that does not answer must not hold the runtime's start indefinitely.
const modelWindowsTimeout = 10 * time.Second

// maxModelInfoBytes caps the model-list response. LiteLLM repeats every model's
// parameters in this document, and its keys are not ours to trust.
const maxModelInfoBytes = 8 << 20

// loadModelWindows reads LiteLLM's GET /model/info once at startup and returns
// each model name's input window. A model that reports no window is absent, so
// the caller's unknown-model default applies rather than a zero window.
//
// A failure is returned, not fatal: the runtime works with default windows, and
// the caller logs a warning. The error never carries the response body, which
// can include upstream credentials.
func loadModelWindows(ctx context.Context, litellmURL, apiKey string) (map[string]int, error) {
	if litellmURL == "" {
		return nil, errors.New("runtime: model info: LITELLM_URL is empty")
	}
	ctx, cancel := context.WithTimeout(ctx, modelWindowsTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, //nolint:gosec // operator configuration, not model input
		strings.TrimRight(litellmURL, "/")+"/model/info", nil)
	if err != nil {
		return nil, fmt.Errorf("runtime: model info: request: %w", err)
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	//nolint:gosec // LITELLM_URL is operator configuration, never request data
	resp, err := (&http.Client{Timeout: modelWindowsTimeout}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("runtime: model info: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("runtime: model info: HTTP %s", resp.Status)
	}

	var payload struct {
		Data []struct {
			ModelName string `json:"model_name"`
			Model     string `json:"model"`
			// max_input_tokens is on the entry in newer LiteLLM versions and
			// inside model_info in older ones.
			MaxInputTokens int `json:"max_input_tokens"`
			ModelInfo      struct {
				MaxInputTokens int `json:"max_input_tokens"`
			} `json:"model_info"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxModelInfoBytes)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("runtime: model info: decode: %w", err)
	}

	windows := make(map[string]int, len(payload.Data))
	for _, m := range payload.Data {
		name := m.ModelName
		if name == "" {
			name = m.Model
		}
		window := m.MaxInputTokens
		if window <= 0 {
			window = m.ModelInfo.MaxInputTokens
		}
		if name == "" || window <= 0 {
			continue
		}
		windows[name] = window
	}
	return windows, nil
}
