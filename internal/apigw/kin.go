package apigw

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/kinauth"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/restatex"
)

// Restate names the Kin thread handlers use. They address the registered
// objects, not Go identifiers.
const (
	threadIndexService = "ThreadIndex"
	threadIndexClaim   = "Claim"
	threadIndexOwner   = "Owner"
	putSettingsHandler = "PutSettings"
)

// peerTLSKey carries the TLS connection state from the HTTP layer into the
// Connect handler. Connect's Peer exposes the address and protocol only, and
// the issuer's client-certificate pin needs the peer chain.
type peerTLSKey struct{}

// kinPeerTLS puts r.TLS in the request context for the Kin handlers.
func kinPeerTLS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			r = r.WithContext(context.WithValue(r.Context(), peerTLSKey{}, r.TLS))
		}
		next.ServeHTTP(w, r)
	})
}

// CreateThread verifies Kin's first settings document and creates the thread
// it names. The same thread id under another tenant or space is already_exists.
func (a *api) CreateThread(
	ctx context.Context,
	req *connect.Request[threadsv1.CreateThreadRequest],
) (*connect.Response[threadsv1.CreateThreadResponse], error) {
	settings, err := a.verifyKinSettings(ctx, req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	if !natsx.ValidID(settings.Tenant) {
		return nil, invalidArgument("tenant")
	}
	if !kinauth.ValidThreadID(settings.Thread) {
		return nil, invalidArgument("thread id")
	}
	if a.sender == nil {
		return nil, kinUnavailable()
	}

	// Kin's raw thread id may contain '.' and ':'; the Restate key may not. The
	// derived id is what both the index and the Thread object are keyed by, and
	// it is the only form allowed in telemetry.
	internalID := kinauth.InternalThreadID(settings.Iss, settings.Thread)
	var owner agent.ThreadOwner
	if err := a.sender.Call(ctx, threadIndexService, internalID, threadIndexClaim,
		agent.ThreadOwner{Tenant: settings.Tenant, Space: settings.Space, Thread: settings.Thread}, &owner); err != nil {
		return nil, kinIngressError(err, connect.CodeAlreadyExists,
			"the thread id already belongs to another tenant or space")
	}

	var result agent.PutResult
	key := settings.Tenant + "/" + internalID
	if err := a.sender.Call(ctx, threadService, key, putSettingsHandler, settings, &result); err != nil {
		return nil, kinIngressError(err, connect.CodeAlreadyExists,
			"the thread already holds different settings")
	}
	return connect.NewResponse(&threadsv1.CreateThreadResponse{
		ThreadId:        settings.Thread,
		SettingsVersion: result.Version,
	}), nil
}

// UpdateThreadSettings verifies Kin's next settings document and stores it at
// the thread the index already knows. A version at or below the stored one is
// failed_precondition unless it is the identical document.
func (a *api) UpdateThreadSettings(
	ctx context.Context,
	req *connect.Request[threadsv1.UpdateThreadSettingsRequest],
) (*connect.Response[threadsv1.UpdateThreadSettingsResponse], error) {
	settings, err := a.verifyKinSettings(ctx, req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	if !kinauth.ValidThreadID(settings.Thread) {
		return nil, invalidArgument("thread id")
	}
	if a.sender == nil {
		return nil, kinUnavailable()
	}

	internalID := kinauth.InternalThreadID(settings.Iss, settings.Thread)
	var owner agent.ThreadOwner
	if err := a.sender.Call(ctx, threadIndexService, internalID, threadIndexOwner, nil, &owner); err != nil {
		// An unknown thread id names a thread that was never created.
		return nil, kinIngressError(err, connect.CodeInvalidArgument,
			"the thread id is not known")
	}
	if owner.Tenant != settings.Tenant || owner.Space != settings.Space || owner.Thread != settings.Thread {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			errors.New("the settings change the thread identity"))
	}
	if !natsx.ValidID(owner.Tenant) {
		// The index only ever stores a validated tenant; a bad one is the
		// runtime's fault, not the caller's.
		return nil, kinUnavailable()
	}

	var result agent.PutResult
	key := owner.Tenant + "/" + internalID
	if err := a.sender.Call(ctx, threadService, key, putSettingsHandler, settings, &result); err != nil {
		return nil, kinIngressError(err, connect.CodeFailedPrecondition,
			"the settings version is not newer than the stored one")
	}
	return connect.NewResponse(&threadsv1.UpdateThreadSettingsResponse{
		SettingsVersion: result.Version,
	}), nil
}

// ShredThread refuses until the shredding control path lands.
func (a *api) ShredThread(
	context.Context,
	*connect.Request[threadsv1.ShredThreadRequest],
) (*connect.Response[threadsv1.ShredThreadResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("thread shredding is not implemented"))
}

// ShredRun refuses until the shredding control path lands.
func (a *api) ShredRun(
	context.Context,
	*connect.Request[threadsv1.ShredRunRequest],
) (*connect.Response[threadsv1.ShredRunResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("run shredding is not implemented"))
}

// verifyKinSettings checks one compact settings document and its caller. Every
// refusal is Unauthenticated and names no check: which one failed is not the
// caller's to learn.
func (a *api) verifyKinSettings(ctx context.Context, raw string) (kinauth.Settings, error) {
	if a.kin == nil {
		return kinauth.Settings{}, unauthenticated("Kin is not configured")
	}
	settings, err := a.kin.VerifySettings(ctx, raw, time.Now())
	if err != nil {
		return kinauth.Settings{}, unauthenticated("the settings document was refused")
	}
	if a.kinDeployment != "" && settings.Aud != a.kinDeployment {
		return kinauth.Settings{}, unauthenticated("the settings document was refused")
	}
	if err := a.kinClientCertOK(ctx, settings.Iss); err != nil {
		return kinauth.Settings{}, err
	}
	return settings, nil
}

// kinClientCertOK enforces the issuer's client-certificate pin, if it has one.
// The certificate is defence in depth: the signature remains the authority.
func (a *api) kinClientCertOK(ctx context.Context, iss string) error {
	issuer, ok := a.kin.Lookup(iss)
	if !ok {
		return unauthenticated("the settings document was refused")
	}
	pin := strings.ToLower(strings.ReplaceAll(issuer.ClientCertSHA256, ":", ""))
	if pin == "" {
		return nil
	}
	state, _ := ctx.Value(peerTLSKey{}).(*tls.ConnectionState)
	if state == nil || len(state.PeerCertificates) == 0 {
		return unauthenticated("Kin's client certificate is required")
	}
	sum := sha256.Sum256(state.PeerCertificates[0].Raw)
	got := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(got), []byte(pin)) != 1 {
		return unauthenticated("Kin's client certificate was refused")
	}
	return nil
}

// kinIngressError maps a Thread call failure onto a Connect code without
// forwarding the ingress body. conflict is the code for a 409: already_exists
// at CreateThread, failed_precondition at UpdateThreadSettings.
func kinIngressError(err error, conflict connect.Code, reason string) error {
	var httpErr *restatex.HTTPError
	if errors.As(err, &httpErr) {
		switch httpErr.Status {
		case http.StatusConflict:
			return connect.NewError(conflict, errors.New(reason))
		case http.StatusBadRequest, http.StatusUnprocessableEntity, http.StatusNotFound:
			return connect.NewError(connect.CodeInvalidArgument, errors.New("the thread refused the settings"))
		}
		return connect.NewError(connect.CodeUnavailable,
			fmt.Errorf("thread ingress returned %d", httpErr.Status))
	}
	return connect.NewError(connect.CodeUnavailable, errors.New("thread call failed"))
}

// kinUnavailable refuses when the gateway cannot reach the thread services.
func kinUnavailable() error {
	return connect.NewError(connect.CodeUnavailable, errors.New("the thread service is not configured"))
}
