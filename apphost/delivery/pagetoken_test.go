package delivery_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/laenenai/agent-runtime/apphost/apphosttest"
	"github.com/laenenai/agent-runtime/apphost/delivery"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/vhost"
)

func seedPage(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	for i := range 21 {
		putVersion(t, f.store, fmt.Sprintf("org/page%02d", i), "v1", domain.VersionApproved, admittingPolicy())
	}
	return f
}

func TestPageTokenBinding(t *testing.T) {
	f := seedPage(t)
	first, err := search(f.ctx, t, f.service, validRunState(), "find", 20, "")
	if err != nil || first.NextPageToken == "" {
		t.Fatalf("first page = %v, %v", first, err)
	}
	token := first.NextPageToken
	if len(token) != 39 {
		t.Fatalf("token length = %d; want 39", len(token))
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		t.Fatalf("token is not raw base64url: %v", err)
	}
	if strings.Contains(token, "find") || bytes.Contains(decoded, []byte("find")) {
		t.Fatal("page token contains the query")
	}

	tests := []struct {
		name   string
		mutate func(call *vhost.Call, query *string)
	}{
		{name: "another sub", mutate: func(call *vhost.Call, _ *string) { call.Claims.Sub = "idn_01ARZ3NDEKTSV4RRFFQ69G5FAV" }},
		{name: "another thread", mutate: func(call *vhost.Call, _ *string) { call.Claims.Thread = "thr_01ARZ3NDEKTSV4RRFFQ69G5FAV" }},
		{name: "another mjti", mutate: func(call *vhost.Call, _ *string) { call.Claims.MJTI = "msg_01ARZ3NDEKTSV4RRFFQ69G5FAV" }},
		{name: "another deployment", mutate: func(call *vhost.Call, _ *string) { call.Claims.Issuer = "agent-runtime:other" }},
		{name: "another app", mutate: func(call *vhost.Call, _ *string) { call.Host.App.Issuer = "https://other.apphost.example.eu" }},
		{name: "another query", mutate: func(_ *vhost.Call, query *string) { *query = "find approved" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			call, _ := vhost.CallFromContext(f.ctx)
			hostCopy := *call.Host
			call.Host = &hostCopy
			query := "find"
			test.mutate(&call, &query)
			_, err := search(vhost.WithCall(f.ctx, call), t, f.service, validRunState(), query, 20, token)
			_ = requireConnectCode(t, err, connect.CodeInvalidArgument)
		})
	}
	t.Run("another run state", func(t *testing.T) {
		state := validRunState()
		state.Label.Level = "internal"
		_, err := search(f.ctx, t, f.service, state, "find", 20, token)
		_ = requireConnectCode(t, err, connect.CodeInvalidArgument)
	})

	key, err := delivery.NewPageTokenKey(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	current := testNow
	pages := delivery.NewPageTokens(key, func() time.Time { return current })
	binding := delivery.PageBinding{
		Issuer: testIssuer, Deployment: "agent-runtime:test-eu-1", Sub: "subject", Thread: "thread", MJTI: "run",
		QueryDigest: [32]byte{1, 2, 3}, RunState: domain.RunState{Label: domain.Label{Level: domain.LevelPublic}, Model: domain.ModelPublic},
	}
	direct := pages.Encode(binding, 20)
	current = testNow.Add(delivery.PageTokenTTL - time.Second)
	if offset, err := pages.Decode(direct, binding); err != nil || offset != 20 {
		t.Fatalf("Decode at 14:59 = %d, %v; want 20, nil", offset, err)
	}
	current = testNow.Add(delivery.PageTokenTTL + time.Second)
	if _, err := pages.Decode(direct, binding); err == nil {
		t.Fatal("Decode at 15:01 accepted an expired token")
	}
}

func TestPageTokenRejectsSingleBitMACMutation(t *testing.T) {
	f := seedPage(t)
	first, err := search(f.ctx, t, f.service, validRunState(), "find", 20, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(first.NextPageToken)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	mutated := base64.RawURLEncoding.EncodeToString(raw)
	_, err = search(f.ctx, t, f.service, validRunState(), "find", 20, mutated)
	_ = requireConnectCode(t, err, connect.CodeInvalidArgument)
}

func TestSearchOffsetOverMaximum(t *testing.T) {
	f := seedPage(t)
	key, err := delivery.NewPageTokenKey(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	pages := delivery.NewPageTokens(key, func() time.Time { return testNow })
	call, _ := vhost.CallFromContext(f.ctx)
	state, violations := delivery.ValidateRunState(validRunState(), "run_state")
	if len(violations) != 0 {
		t.Fatal(violations)
	}
	binding := delivery.PageBinding{
		Issuer: testIssuer, Deployment: call.Claims.Issuer, Sub: call.Claims.Sub,
		Thread: call.Claims.Thread, MJTI: call.Claims.MJTI,
		QueryDigest: sha256.Sum256([]byte("find")), RunState: state,
	}
	token := pages.Encode(binding, delivery.MaxSearchOffset+1)
	_, err = search(f.ctx, t, f.service, validRunState(), "find", 20, token)
	connectErr := requireConnectCode(t, err, connect.CodeInvalidArgument)
	for _, violation := range validationViolations(t, connectErr) {
		if violation.Field != "page_token" {
			t.Errorf("violation field = %q; want page_token", violation.Field)
		}
	}
}

func TestPageTokenKeyNoSecretLeaksInAnyRendering(t *testing.T) {
	raw := []byte("0123456789abcdef0123456789abcdef")
	key, err := delivery.NewPageTokenKey(raw)
	if err != nil {
		t.Fatalf("NewPageTokenKey: %v", err)
	}
	apphosttest.NoSecretLeaksInAnyRendering(t, key, raw)
	apphosttest.RendersOnlyARedactionMarker(t, key)
	pages := delivery.NewPageTokens(key, func() time.Time { return testNow })
	apphosttest.NoSecretLeaksInAnyRendering(t, pages, raw)
	deps := delivery.Deps{Pages: pages}
	apphosttest.NoSecretLeaksInAnyRendering(t, deps, raw)
	apphosttest.NoSecretLeaksInAnyRendering(t, delivery.NewService(deps), raw)
}

func TestNewPageTokenKeyLength(t *testing.T) {
	for _, size := range []int{0, 31, 33} {
		if _, err := delivery.NewPageTokenKey(make([]byte, size)); err == nil {
			t.Errorf("NewPageTokenKey accepted %d bytes", size)
		}
	}
	key, err := delivery.NewPageTokenKey(make([]byte, 32))
	if err != nil {
		t.Fatalf("32-byte key refused: %v", err)
	}
	_ = key
}
