package modelcatalog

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

// FetchTimeout bounds one LiteLLM /model/info read so a gateway that does not
// answer cannot hold the writer or startup indefinitely.
const FetchTimeout = 10 * time.Second

// maxModelInfoBytes caps the response. LiteLLM repeats every model's parameters
// in this document, and its keys are not ours to trust.
const maxModelInfoBytes = 8 << 20

// FetchLiteLLM reads LiteLLM's GET /model/info and returns every listed model
// name with its input context window (0 when not reported). Membership in the
// map means LiteLLM serves the model. The error never carries the API key or a
// response body, which can include upstream credentials.
func FetchLiteLLM(ctx context.Context, litellmURL, apiKey string) (map[string]int, error) {
	if litellmURL == "" {
		return nil, errors.New("modelcatalog: LITELLM_URL is empty")
	}
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, //nolint:gosec // operator configuration, not model input
		strings.TrimRight(litellmURL, "/")+"/model/info", nil)
	if err != nil {
		return nil, fmt.Errorf("modelcatalog: model info request: %w", err)
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	//nolint:gosec // LITELLM_URL is operator configuration, never request data
	resp, err := (&http.Client{Timeout: FetchTimeout}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("modelcatalog: model info: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("modelcatalog: model info: HTTP %s", resp.Status)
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
		return nil, fmt.Errorf("modelcatalog: model info decode: %w", err)
	}

	models := make(map[string]int, len(payload.Data))
	for _, m := range payload.Data {
		name := m.ModelName
		if name == "" {
			name = m.Model
		}
		if name == "" {
			continue
		}
		window := m.MaxInputTokens
		if window <= 0 {
			window = m.ModelInfo.MaxInputTokens
		}
		if window < 0 {
			window = 0
		}
		models[name] = window
	}
	return models, nil
}
