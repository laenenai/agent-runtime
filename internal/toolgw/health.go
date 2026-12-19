package toolgw

import (
	"net/http"
	"time"
)

// defaultStaleAfter is how long a watch may be disconnected before toolgw
// reports itself not ready and refuses requests (design F12).
const defaultStaleAfter = 10 * time.Second

// Ready reports whether the registry, controls and provider watches have
// loaded and are fresh. A stale watch fails closed: the gateway is not ready
// and serves nothing from its old policy.
func (g *Gateway) Ready() bool {
	if g == nil {
		return false
	}
	after := g.cfg.StaleAfter
	if after <= 0 {
		after = defaultStaleAfter
	}
	return watchFresh(g.cfg.Registry.Ready(), g.cfg.Registry.StaleSeconds(), after) &&
		watchFresh(g.cfg.Controls.Ready(), g.cfg.Controls.StaleSeconds(), after) &&
		watchFresh(g.providers.Ready(), g.providers.StaleSeconds(), after)
}

// watchFresh reports whether one watch has loaded its initial snapshot and has
// not been disconnected for longer than after. A nil ready channel means the
// watch was never started, which is not ready.
func watchFresh(ready <-chan struct{}, staleSeconds float64, after time.Duration) bool {
	if ready == nil {
		return false
	}
	select {
	case <-ready:
	default:
		return false
	}
	return staleSeconds <= after.Seconds()
}

// HealthHandler answers /healthz and /readyz: 200 while ready, 503 otherwise,
// with no detail about which watch is stale.
func (g *Gateway) HealthHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !g.Ready() {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
}
