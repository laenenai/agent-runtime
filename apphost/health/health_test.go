package health_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/apphost/health"
)

func request(handler http.Handler, method, target string) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequestWithContext(context.Background(), method, target, nil))
	return recorder
}

func TestHealthz(t *testing.T) {
	handler := health.Handler(func(context.Context) error { return nil })
	for _, tc := range []struct {
		name, method, target string
		want                 int
	}{
		{name: "healthz GET", method: http.MethodGet, target: "/healthz", want: http.StatusOK},
		{name: "healthz HEAD", method: http.MethodHead, target: "/healthz", want: http.StatusOK},
		{name: "readyz GET", method: http.MethodGet, target: "/readyz", want: http.StatusOK},
		{name: "readyz HEAD", method: http.MethodHead, target: "/readyz", want: http.StatusOK},
		{name: "POST refused", method: http.MethodPost, target: "/healthz", want: http.StatusMethodNotAllowed},
		{name: "other path", method: http.MethodGet, target: "/other", want: http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := request(handler, tc.method, tc.target)
			if response.Code != tc.want {
				t.Errorf("status = %d, want %d", response.Code, tc.want)
			}
		})
	}
}

func TestEveryHealthAnswerHasFreshRequestID(t *testing.T) {
	const inbound = "0123456789abcdef0123456789abcdef"
	pattern := regexp.MustCompile(`^[0-9a-f]{32}$`)
	handler := health.Handler(func(context.Context) error { return errors.New("not ready") })
	for _, tc := range []struct {
		name, method, target string
	}{
		{name: "200", method: http.MethodGet, target: "/healthz"},
		{name: "404", method: http.MethodGet, target: "/other"},
		{name: "405", method: http.MethodPost, target: "/healthz"},
		{name: "503", method: http.MethodGet, target: "/readyz"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(context.Background(), tc.method, tc.target, nil)
			req.Header.Set("x-request-id", inbound)
			handler.ServeHTTP(recorder, req)
			got := recorder.Header().Get("x-request-id")
			if !pattern.MatchString(got) {
				t.Errorf("x-request-id = %q, want 32 lowercase hex characters", got)
			}
			if got == inbound {
				t.Error("health endpoint echoed the inbound request id")
			}
			second := request(handler, tc.method, tc.target)
			if other := second.Header().Get("x-request-id"); other == got {
				t.Error("health endpoint reused a request id")
			}
		})
	}
}

func TestReadyzErrorAndDeadline(t *testing.T) {
	t.Run("error", func(t *testing.T) {
		handler := health.Handler(func(context.Context) error { return errors.New("not ready") })
		if got := request(handler, http.MethodGet, "/readyz").Code; got != http.StatusServiceUnavailable {
			t.Errorf("status = %d, want 503", got)
		}
	})
	t.Run("over two seconds", func(t *testing.T) {
		finished := make(chan struct{})
		handler := health.Handler(func(ctx context.Context) error {
			<-ctx.Done()
			close(finished)
			return ctx.Err()
		})
		start := time.Now()
		if got := request(handler, http.MethodGet, "/readyz").Code; got != http.StatusServiceUnavailable {
			t.Errorf("status = %d, want 503", got)
		}
		if elapsed := time.Since(start); elapsed < 1800*time.Millisecond || elapsed > 5*time.Second {
			t.Errorf("ready deadline elapsed = %s, want about 2s", elapsed)
		}
		select {
		case <-finished:
		case <-time.After(time.Second):
			t.Fatal("readiness callback did not observe context cancellation")
		}
	})
}
