// Package control is the operator client behind artctl's control stop, resume
// and list commands. It parses the command line, builds the
// laenenai.agentruntime.ops.v1.SwitchService request and, for a stop, warns
// when the reason looks like it contains a secret before anything is sent.
//
// The package exists separately from cmd/artctl so the commands are testable
// without a gateway: the caller supplies a Dial function and an io.Writer.
//
// Invariants. A kind, name and tenant are validated locally with the same
// controls.Key the server uses, so a malformed request never leaves the CLI.
// The reason is never printed back, not even in the secret warning: it is
// echoed to the model and the user by design, so the warning must not repeat a
// value that may be the secret it is warning about. The operator's identity
// and scope are never request fields: the gateway takes them from its pinned
// operator registry (design D10), so the CLI sends no identity headers at all.
package control

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"text/tabwriter"
	"time"

	"connectrpc.com/connect"

	opsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/ops/v1"
	opsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/ops/v1/opsv1connect"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// DefaultAPI is the gateway a command talks to when --api names none.
const DefaultAPI = "http://localhost:8088"

// maxStopDuration mirrors the server's thirty-day cap.
const maxStopDuration = 30 * 24 * time.Hour

// Config carries the defaults one command starts from; flags override them.
type Config struct {
	API    string
	Issuer string
	Tenant string
}

// Client is the subset of the ops SwitchService the CLI uses.
type Client = opsv1connect.SwitchServiceClient

// Dial builds a client for one API base URL. cmd/artctl supplies the real one.
type Dial func(baseURL string) Client

// NewDial returns a Dial that talks to the ops endpoints over hc. The
// generated client is the operator surface's and deliberately has no place in
// the app SDK (design D3/D10), so the CLI wraps it here: artctl's app side
// stays on sdk/go alone. The client speaks the Connect protocol's JSON codec:
// an operator's requests are tiny, and a standard tool can read the wire when
// an operator is debugging.
func NewDial(hc *http.Client) Dial {
	return func(base string) Client {
		return opsv1connect.NewSwitchServiceClient(hc, base, connect.WithProtoJSON())
	}
}

// operatorCredentialHint names the fix when the gateway refuses the operator
// credential: where the identity comes from in each environment. It never
// repeats any credential or configuration value.
const operatorCredentialHint = "the gateway did not accept the operator credential: in development run artctl on the same machine as the gateway (the loopback rule needs no certificate); in production present the pinned client certificate (set ARTCTL_CLIENT_CERT and ARTCTL_CLIENT_CERT_KEY, and pin its sha-256 in the gateway's OPERATORS_FILE)"

// callError wraps one refused switch call. An unauthenticated answer keeps
// the gateway's error and appends the one-line fix, so the operator sees
// what to do instead of a bare refusal.
func callError(command string, err error) error {
	if connect.CodeOf(err) == connect.CodeUnauthenticated {
		return fmt.Errorf("%s: %w\n%s", command, err, operatorCredentialHint)
	}
	return fmt.Errorf("%s: %w", command, err)
}

// Stop implements `artctl control stop <kind> [name]`.
func Stop(ctx context.Context, cfg Config, args []string, out io.Writer, dial Dial) error {
	positional, flags := splitArgs(args)
	fs := newFlagSet("artctl control stop", out)
	common := registerCommon(fs, cfg)
	reason := fs.String("reason", "", "why the switch is being set (required)")
	ttl := fs.Duration("for", 0, "how long the switch lasts, e.g. 2h (default: no expiry)")
	if err := fs.Parse(flags); err != nil {
		return err
	}

	kind, name, err := parseTarget("control stop", positional)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*reason) == "" {
		return errors.New("control stop: --reason is required")
	}
	if *ttl < 0 || *ttl > maxStopDuration {
		return errors.New("control stop: --for must be between 0 and 30 days")
	}

	base, tenant, issuer := common.values()
	if err := validateTarget(kind, name, tenant, issuer); err != nil {
		return fmt.Errorf("control stop: %w", err)
	}
	if warning := SecretWarning(*reason); warning != "" {
		_, _ = fmt.Fprintf(out, "warning: %s\n", warning)
	}

	client := dial(base)
	req := connect.NewRequest(&opsv1.StopRequest{
		Kind:        string(kind),
		Name:        name,
		Tenant:      tenant,
		Issuer:      issuer,
		Reason:      *reason,
		DurationSec: int64(*ttl / time.Second),
	})
	if _, err := client.Stop(ctx, req); err != nil {
		return callError("control stop", err)
	}
	_, _ = fmt.Fprintf(out, "stopped %s\n", describe(kind, name, tenant))
	return nil
}

// Resume implements `artctl control resume <kind> [name]`.
func Resume(ctx context.Context, cfg Config, args []string, out io.Writer, dial Dial) error {
	positional, flags := splitArgs(args)
	fs := newFlagSet("artctl control resume", out)
	common := registerCommon(fs, cfg)
	if err := fs.Parse(flags); err != nil {
		return err
	}

	kind, name, err := parseTarget("control resume", positional)
	if err != nil {
		return err
	}

	base, tenant, issuer := common.values()
	if err := validateTarget(kind, name, tenant, issuer); err != nil {
		return fmt.Errorf("control resume: %w", err)
	}

	client := dial(base)
	req := connect.NewRequest(&opsv1.ResumeRequest{
		Kind:   string(kind),
		Name:   name,
		Tenant: tenant,
		Issuer: issuer,
	})
	if _, err := client.Resume(ctx, req); err != nil {
		return callError("control resume", err)
	}
	_, _ = fmt.Fprintf(out, "resumed %s\n", describe(kind, name, tenant))
	return nil
}

// List implements `artctl control list`.
func List(ctx context.Context, cfg Config, args []string, out io.Writer, dial Dial) error {
	positional, flags := splitArgs(args)
	if len(positional) > 0 {
		return fmt.Errorf("control list: unexpected argument %q", positional[0])
	}
	fs := newFlagSet("artctl control list", out)
	common := registerCommon(fs, cfg)
	if err := fs.Parse(flags); err != nil {
		return err
	}

	base, tenant, issuer := common.values()
	if tenant != "" {
		if !natsx.ValidID(tenant) {
			return fmt.Errorf("control list: tenant: %w", natsx.ErrInvalidID)
		}
		if strings.TrimSpace(issuer) == "" {
			return errors.New("control list: tenant requires --issuer (the app's verified issuer)")
		}
	}
	client := dial(base)
	req := connect.NewRequest(&opsv1.ListRequest{Tenant: tenant, Issuer: issuer})
	res, err := client.List(ctx, req)
	if err != nil {
		return callError("control list", err)
	}

	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "KIND\tNAME\tSCOPE\tREASON\tBY\tSINCE\tUNTIL")
	for _, sw := range res.Msg.GetSwitches() {
		scope := sw.GetTenant()
		if scope == "" {
			scope = "global"
		}
		since, until := "-", "-"
		if at := sw.GetAt(); at != nil {
			since = at.AsTime().UTC().Format(time.RFC3339)
		}
		if end := sw.GetUntil(); end != nil {
			until = end.AsTime().UTC().Format(time.RFC3339)
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			sw.GetKind(), sw.GetName(), scope, sw.GetReason(), sw.GetBy(), since, until)
	}
	return w.Flush()
}

// commonFlags holds the flags every control command shares.
type commonFlags struct {
	api    *string
	issuer *string
	tenant *string
}

func registerCommon(fs *flag.FlagSet, cfg Config) commonFlags {
	return commonFlags{
		api:    fs.String("api", orDefault(cfg.API, DefaultAPI), "API gateway base URL"),
		issuer: fs.String("issuer", cfg.Issuer, "verified issuer the tenant key is derived from (required with --tenant)"),
		tenant: fs.String("tenant", cfg.Tenant, "tenant scope (empty means global)"),
	}
}

func (f commonFlags) values() (base, tenant, issuer string) {
	return *f.api, *f.tenant, *f.issuer
}

// parseTarget validates the positional kind and name. Runs has no name; every
// other kind requires one.
func parseTarget(command string, positional []string) (controls.Kind, string, error) {
	if len(positional) == 0 {
		return "", "", fmt.Errorf("%s: kind is required (tool, skill, model or runs)", command)
	}
	kind := controls.Kind(positional[0])
	switch kind {
	case controls.KindTool, controls.KindSkill, controls.KindModel, controls.KindRuns:
	default:
		return "", "", fmt.Errorf("%s: unknown kind %q (tool, skill, model or runs)", command, positional[0])
	}
	if kind == controls.KindRuns {
		if len(positional) > 1 {
			return "", "", fmt.Errorf("%s: runs has no name", command)
		}
		return kind, "", nil
	}
	if len(positional) < 2 || positional[1] == "" {
		return "", "", fmt.Errorf("%s: %s needs a name", command, kind)
	}
	if len(positional) > 2 {
		return "", "", fmt.Errorf("%s: unexpected argument %q", command, positional[2])
	}
	return kind, positional[1], nil
}

// validateTarget applies the server's own key rules before anything is sent:
// the tenant passes natsx.ValidID, the kind/name pair builds a controls.Key, and
// a tenant scope resolves to the tenant key with tenancy.KeyFor. A tenant key
// exists only for an issuer, so --tenant requires --issuer.
func validateTarget(kind controls.Kind, name, tenant, issuer string) error {
	k := tenancy.Key{}
	if tenant != "" {
		if !natsx.ValidID(tenant) {
			return fmt.Errorf("tenant: %w", natsx.ErrInvalidID)
		}
		if strings.TrimSpace(issuer) == "" {
			return errors.New("tenant requires --issuer (the app's verified issuer)")
		}
		k = tenancy.KeyFor(issuer, tenant)
	}
	if _, err := controls.Key(kind, name, k); err != nil {
		return err
	}
	return nil
}

// describe names the switch in a confirmation line, without its reason.
func describe(kind controls.Kind, name, tenant string) string {
	scope := "globally"
	if tenant != "" {
		scope = "for tenant " + tenant
	}
	if kind == controls.KindRuns {
		return fmt.Sprintf("all runs %s", scope)
	}
	return fmt.Sprintf("%s %s %s", kind, name, scope)
}

// newFlagSet returns a FlagSet whose diagnostics go to out rather than the
// process's stderr, so a test sees exactly what a user would.
func newFlagSet(name string, out io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(out)
	return fs
}

func orDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

// splitArgs separates positionals from flags so that flags may follow the
// positional kind and name, as the documented syntax has them. Every flag this
// package defines takes a value, so a flag without "=" consumes the next
// argument.
func splitArgs(args []string) (positional, flags []string) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flags = append(flags, arg)
			if !strings.Contains(arg, "=") && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		positional = append(positional, arg)
	}
	return positional, flags
}

// secretWarning is the one message a suspicious reason gets. It names the
// categories and never repeats the reason.
const secretWarning = "the reason looks like it contains a secret (token, password, key=, or a long encoded value); it is shown to the model and the user"

// encodedRun matches a candidate base64- or hex-like value.
var encodedRun = regexp.MustCompile(`[A-Za-z0-9+/=]{24,}`)

// SecretWarning returns a warning when reason looks like it may contain a
// secret, and "" otherwise. It never includes any part of reason in its answer.
func SecretWarning(reason string) string {
	lower := strings.ToLower(reason)
	for _, cue := range []string{"token", "password", "key="} {
		if strings.Contains(lower, cue) {
			return secretWarning
		}
	}
	for _, run := range encodedRun.FindAllString(reason, -1) {
		hasDigit := strings.ContainsAny(run, "0123456789")
		hasUpper := strings.ContainsAny(run, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
		hasLower := strings.ContainsAny(run, "abcdefghijklmnopqrstuvwxyz")
		if hasDigit || (hasUpper && hasLower) {
			return secretWarning
		}
	}
	return ""
}
