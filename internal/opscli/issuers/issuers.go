// Package issuers implements the operator command behind `artctl issuers
// apply`: it loads one operator issuer file, validates it, prints the diff and
// writes the issuers bucket in NATS KV.
//
// It lives outside internal/cli on purpose. internal/cli is artctl's app side,
// the Go SDK reference app, which may not import internal/appauth; the issuer
// registry is the runtime's own server-side state, so the operator command that
// writes it uses the runtime's code for it.
//
// Invariant: removing an entry or a capability writes nothing without
// confirm, and the diff names issuers, capabilities and endpoints only.
package issuers

import (
	"context"
	"fmt"
	"io"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/appauth"
)

// ApplyFile loads the issuer file at path, validates it for production or
// development, prints the diff to out and applies it to the issuers bucket.
// A removal needs confirm.
func ApplyFile(ctx context.Context, js jetstream.JetStream, path string, production, confirm bool, out io.Writer) error {
	desired, err := appauth.LoadIssuers(path, production)
	if err != nil {
		return fmt.Errorf("artctl: %w", err)
	}
	return appauth.ApplyIssuers(ctx, js, desired, confirm, out)
}
