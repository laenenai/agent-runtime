package openbaotransit_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/baoauth"
	"github.com/laenenai/agent-runtime/internal/keyring/keymanager/openbaotransit"
)

func TestCloseReleasesTokenSource(t *testing.T) {
	tokens := baoauth.StaticToken("CLOSE-TOKEN-CANARY")
	km, err := openbaotransit.Open(context.Background(), openbaotransit.Config{
		Address: "https://openbao.invalid:8200", TokenSource: tokens,
		HTTPClient: &http.Client{Timeout: time.Second},
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := km.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if token, err := tokens.Token(context.Background()); token != "" || err == nil {
		t.Fatalf("closed token source returned a credential")
	}
}
