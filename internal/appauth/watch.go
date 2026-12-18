package appauth

import (
	"context"
	"time"

	"github.com/laenenai/agent-runtime/internal/authn"
)

// watchMaxLife is the longest a watch token may live, measured from iat
// (README §2.2, §2.7). A stream opened in time is not cut at exp.
const watchMaxLife = 60 * time.Second

// WatchToken is the verified payload of an app-watch+jwt token. It authorises
// opening one WatchRun stream for one run of one tenant (README §2.2).
type WatchToken struct {
	Iss, Tenant, Run, JTI string
	IAT, EXP              int64
}

// watchWire is the strict wire view of WatchToken. Required members are
// pointers so a missing one is detectable.
type watchWire struct {
	Iss    *string  `json:"iss"`
	Aud    *string  `json:"aud"`
	Tenant *string  `json:"tenant"`
	Run    *string  `json:"run"`
	JTI    *string  `json:"jti"`
	IAT    *jsonInt `json:"iat"`
	EXP    *jsonInt `json:"exp"`
}

// VerifyWatch checks raw as an app-signed watch token, validates every claim,
// and records its jti once in the shared replay store until exp plus the
// leeway. Every refusal wraps ErrRefused; an unreachable issuer registry keeps
// its ErrUnavailable so the gateway can answer unavailable.
func (r *Registry) VerifyWatch(ctx context.Context, raw string, now time.Time, replay authn.ReplayCache) (WatchToken, error) {
	if replay == nil {
		return WatchToken{}, ErrRefused
	}
	payload, _, err := r.Verify(ctx, raw, typWatch, watchMaxLife, now)
	if err != nil {
		return WatchToken{}, err
	}
	var wire watchWire
	if !strictDecode(payload, &wire) {
		return WatchToken{}, ErrRefused
	}
	token, ok := wire.token()
	if !ok {
		return WatchToken{}, ErrRefused
	}
	if !consumeReplay(ctx, replay, token.Iss, token.JTI, token.EXP) {
		return WatchToken{}, ErrRefused
	}
	return token, nil
}

// token validates the wire view against README §2.2 and §2.7.
func (w watchWire) token() (WatchToken, bool) {
	if w.Iss == nil || *w.Iss == "" || w.Aud == nil || *w.Aud == "" {
		return WatchToken{}, false
	}
	if w.Tenant == nil || !validContractID(*w.Tenant) ||
		w.Run == nil || !validContractID(*w.Run) ||
		w.JTI == nil || !validContractID(*w.JTI) {
		return WatchToken{}, false
	}
	iat, ok := w.IAT.intIn(1, int64(maxSafeInteger))
	if !ok {
		return WatchToken{}, false
	}
	exp, ok := w.EXP.intIn(1, int64(maxSafeInteger))
	if !ok {
		return WatchToken{}, false
	}
	return WatchToken{
		Iss:    *w.Iss,
		Tenant: *w.Tenant,
		Run:    *w.Run,
		JTI:    *w.JTI,
		IAT:    iat,
		EXP:    exp,
	}, true
}
