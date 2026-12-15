package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1/toolsv1connect"
	"github.com/laenenai/agent-runtime/internal/toolctx"
)

// headerTransport adds a fixed set of headers to every request.
type headerTransport struct {
	base   http.RoundTripper
	header http.Header
}

func (t headerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	for name, values := range t.header {
		req.Header[name] = append([]string(nil), values...)
	}
	return t.base.RoundTrip(req)
}

func TestRequireContext(t *testing.T) {
	t.Parallel()

	handler, err := newHandler(config{
		FrankfurterURL:  "http://127.0.0.1:1",
		NagerURL:        "http://127.0.0.1:1",
		OpenMeteoURL:    "http://127.0.0.1:1",
		OpenMeteoGeoURL: "http://127.0.0.1:1",
		RequireContext:  true,
	})
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	call := func(header http.Header) error {
		t.Helper()
		base := srv.Client().Transport
		if base == nil {
			base = http.DefaultTransport
		}
		client := toolsv1connect.NewUnitsServiceClient(
			&http.Client{Transport: headerTransport{base: base, header: header}},
			srv.URL,
		)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := client.Convert(ctx, connect.NewRequest(&v1.UnitsServiceConvertRequest{
			Value: 1, FromUnit: "km", ToUnit: "m",
		}))
		return err
	}

	if err := call(nil); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("call without context: %v (code %v), want Unauthenticated", err, connect.CodeOf(err))
	}

	header := toolctx.Context{
		Tenant:        "t1",
		User:          "u1",
		Thread:        "th1",
		Run:           "r1",
		Model:         "glm-4.6",
		Label:         "internal",
		ContextWindow: 131072,
		TokensUsed:    0,
	}.Header()
	if err := call(header); err != nil {
		t.Fatalf("call with context: %v", err)
	}
}
