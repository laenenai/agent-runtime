// Package upstream holds the HTTP details every toolsd upstream shares: one
// timeout, one User-Agent, bounded reads, and errors that never carry the
// upstream's response body. A response body is outside content and may contain
// anything; it must not become a log line or an error string.
package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

const (
	// Timeout bounds every upstream call. It is one constant so a slow
	// upstream cannot hold a tool call open indefinitely.
	Timeout = 5 * time.Second
	// UserAgent identifies toolsd without a contact address.
	UserAgent = "agent-runtime-toolsd"

	// maxBody bounds a decoded upstream response. Every upstream here returns
	// a few kilobytes; the ceiling is a guard, not a working limit.
	maxBody = 2 << 20
)

// StatusError is a non-2xx upstream answer. It carries the status code only:
// the body is never read into an error.
type StatusError struct {
	Code int
}

// Error implements error.
func (e *StatusError) Error() string {
	return fmt.Sprintf("upstream returned status %d", e.Code)
}

// Client returns the shared HTTP client configuration for an upstream.
func Client() *http.Client {
	return &http.Client{Timeout: Timeout}
}

// GetJSON performs one GET and decodes a JSON response into out. The caller
// maps a StatusError or a timeout onto a Connect code; GetJSON itself keeps the
// reason short and the upstream body out of every error.
func GetJSON(ctx context.Context, hc *http.Client, rawURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("upstream: request: %w", err)
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "application/json")

	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("upstream: get: %w", err)
	}
	defer func() {
		// The body is drained and closed; a close error cannot change the
		// result already decoded.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &StatusError{Code: resp.StatusCode}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(out); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return fmt.Errorf("upstream: decode: %w", err)
	}
	return nil
}

// IsTimeout reports whether err is a deadline from the HTTP client or the
// caller's context. It is what turns a hung upstream into a deadline code
// rather than a generic unavailable one.
func IsTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
