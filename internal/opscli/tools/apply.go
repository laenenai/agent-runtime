// Package tools implements the operator commands behind `artctl tools`.
//
// Invariant: applying a provider file prints a diff and writes nothing unless
// every provider removal, endpoint change, auth-mode change and widened grant
// is confirmed with --confirm. Secret values never appear in a provider file,
// a KV record, a diff line or an error: only OpenBao references do.
package tools

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/toolgw"
)

// Run implements `artctl tools apply -f FILE [--confirm]`. It parses the
// flags, connects to NATS from the environment, loads the provider file and
// calls Apply. It is the command entry point cmd/artctl calls.
func Run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "apply" {
		return errors.New("tools: usage: artctl tools apply -f FILE [--confirm]")
	}
	fs := flag.NewFlagSet("artctl tools apply", flag.ContinueOnError)
	if out != nil {
		fs.SetOutput(out)
	} else {
		fs.SetOutput(io.Discard)
	}
	file := fs.String("f", "", "tool-providers file")
	confirm := fs.Bool("confirm", false, "confirm removals, endpoint/auth-mode changes and widened grants")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("tools: unexpected argument %q", fs.Arg(0))
	}
	if *file == "" {
		return errors.New("tools: -f FILE is required")
	}
	production, err := productionEnv()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	nc, err := natsx.Connect(natsx.Options{
		URL:       envOr("NATS_URL", nats.DefaultURL),
		Name:      "artctl",
		CAFile:    os.Getenv("NATS_CA"),
		User:      os.Getenv("NATS_USER"),
		Password:  os.Getenv("NATS_PASSWORD"),
		CredsFile: os.Getenv("NATS_CREDS"),
	})
	if err != nil {
		return fmt.Errorf("tools: %w", err)
	}
	defer nc.Close()
	coreJS, err := jetstream.New(nc)
	if err != nil {
		return fmt.Errorf("tools: %w", err)
	}
	keysNC, err := natsx.ConnectKeys(natsx.Options{
		URL:       envOr("NATS_URL", nats.DefaultURL),
		Name:      "artctl-keys",
		CAFile:    os.Getenv("NATS_CA"),
		User:      os.Getenv("KEYS_NATS_USER"),
		Password:  os.Getenv("KEYS_NATS_PASSWORD"),
		CredsFile: os.Getenv("KEYS_NATS_CREDS"),
	})
	if err != nil {
		return fmt.Errorf("tools: KEYS connection: %w", err)
	}
	defer keysNC.Close()
	keysJS, err := jetstream.New(keysNC)
	if err != nil {
		return fmt.Errorf("tools: KEYS jetstream: %w", err)
	}
	js := natsx.RouteAccounts(coreJS, keysJS)
	desired, err := toolgw.LoadProvidersFile(*file, production)
	if err != nil {
		return err
	}
	return Apply(ctx, js, desired, production, *confirm, out)
}

func productionEnv() (bool, error) {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("RUNTIME_ENV"))) {
	case "", "dev", "development":
		return false, nil
	case "production":
		return true, nil
	default:
		return false, errors.New("tools: RUNTIME_ENV must be development or production")
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// Change is one line of an apply diff.
type Change struct {
	Action          string // "+", "-" or "~"
	Name            string
	Field           string
	Old, New        string
	RequiresConfirm bool
}

// String renders one diff line.
func (c Change) String() string {
	switch c.Action {
	case "+":
		return "+ provider " + c.Name
	case "-":
		return "- provider " + c.Name
	default:
		if c.Old == "" && c.New == "" {
			return fmt.Sprintf("~ provider %s %s changed", c.Name, c.Field)
		}
		return fmt.Sprintf("~ provider %s %s %s -> %s", c.Name, c.Field, c.Old, c.New)
	}
}

// Diff is the ordered list of changes between the current provider records
// and the desired file.
type Diff []Change

// NeedsConfirm reports whether the diff contains a change that needs --confirm.
func (d Diff) NeedsConfirm() bool {
	for _, c := range d {
		if c.RequiresConfirm {
			return true
		}
	}
	return false
}

// String renders every change one per line in deterministic order.
func (d Diff) String() string {
	var b strings.Builder
	for _, c := range d {
		b.WriteString(c.String())
		b.WriteByte('\n')
	}
	return b.String()
}

// Apply loads the provider file's desired state, prints the diff and writes it
// to the tool_providers KV bucket. It refuses a removal, endpoint change,
// auth-mode change or widened grant unless confirm is true, writing nothing on
// refusal. Each changed record's generation is incremented. Grants are checked
// against the current issuer registry names first.
func Apply(ctx context.Context, js jetstream.JetStream, desired []toolgw.Provider, production, confirm bool, out io.Writer) error {
	if js == nil {
		return errors.New("tools: nil JetStream")
	}
	if err := toolgw.ValidateProviders(desired, production); err != nil {
		return err
	}
	regCtx, stopReg := context.WithCancel(ctx)
	defer stopReg()
	reg, err := appauth.LoadIssuersFromKV(regCtx, js, production)
	if err != nil {
		return fmt.Errorf("tools: load issuer registry: %w", err)
	}
	knownApps := make(map[string]bool)
	for _, iss := range reg.Issuers() {
		knownApps[iss.Name] = true
	}
	if err := toolgw.ValidateGrants(desired, knownApps); err != nil {
		return err
	}

	kv, err := js.KeyValue(ctx, toolgw.KVProviders)
	if err != nil {
		return fmt.Errorf("tools: open kv %s: %w", toolgw.KVProviders, err)
	}
	current, err := readProviders(ctx, kv)
	if err != nil {
		return err
	}
	diff := DiffProviders(current, desired)
	if out == nil {
		out = io.Discard
	}
	if _, err := io.WriteString(out, diff.String()); err != nil {
		return fmt.Errorf("tools: write diff: %w", err)
	}
	if diff.NeedsConfirm() && !confirm {
		return errors.New("tools: removal, endpoint change, auth-mode change or widened grant requires --confirm; nothing was written")
	}

	want := make(map[string]toolgw.Provider, len(desired))
	for _, p := range desired {
		want[p.Name] = p
	}
	names := make([]string, 0, len(want))
	for name := range want {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		p := want[name]
		old, existed := current[name]
		if existed && sameProvider(old, p) {
			continue
		}
		gen := uint64(1)
		if existed && old.Generation > 0 {
			gen = old.Generation + 1
		}
		p.Generation = gen
		data, err := toolgw.EncodeProviderRecord(p)
		if err != nil {
			return err
		}
		if _, err := kv.Put(ctx, p.Name, data); err != nil {
			return fmt.Errorf("tools: write provider %s: %w", p.Name, err)
		}
	}
	remove := make([]string, 0)
	for name := range current {
		if _, ok := want[name]; !ok {
			remove = append(remove, name)
		}
	}
	sort.Strings(remove)
	for _, name := range remove {
		if err := kv.Delete(ctx, name); err != nil && !errors.Is(err, jetstream.ErrKeyNotFound) {
			return fmt.Errorf("tools: remove provider %s: %w", name, err)
		}
	}
	return nil
}

func readProviders(ctx context.Context, kv jetstream.KeyValue) (map[string]toolgw.Provider, error) {
	keys, err := kv.Keys(ctx)
	if errors.Is(err, jetstream.ErrNoKeysFound) {
		return map[string]toolgw.Provider{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("tools: list providers: %w", err)
	}
	out := make(map[string]toolgw.Provider, len(keys))
	for _, key := range keys {
		if !natsx.ValidID(key) {
			return nil, fmt.Errorf("tools: provider key %q is invalid", key)
		}
		entry, err := kv.Get(ctx, key)
		if err != nil {
			if errors.Is(err, jetstream.ErrKeyNotFound) {
				continue
			}
			return nil, fmt.Errorf("tools: read provider %s: %w", key, err)
		}
		p, err := toolgw.DecodeProviderRecord(entry.Value())
		if err != nil {
			return nil, fmt.Errorf("tools: provider %s: %w", key, err)
		}
		if p.Name != key {
			return nil, fmt.Errorf("tools: provider key %s does not match its record name", key)
		}
		out[key] = p
	}
	return out, nil
}

// DiffProviders compares the current KV records with desired. Generation is
// ignored. Providers are ordered by name and fields in a fixed order.
func DiffProviders(current map[string]toolgw.Provider, desired []toolgw.Provider) Diff {
	want := make(map[string]toolgw.Provider, len(desired))
	for _, p := range desired {
		want[p.Name] = p
	}
	names := make([]string, 0, len(current)+len(want))
	seen := make(map[string]bool, len(current)+len(want))
	for name := range current {
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	for name := range want {
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	sort.Strings(names)

	var diff Diff
	for _, name := range names {
		old, hadOld := current[name]
		next, hasNew := want[name]
		switch {
		case !hadOld && hasNew:
			diff = append(diff, Change{Action: "+", Name: name})
		case hadOld && !hasNew:
			diff = append(diff, Change{Action: "-", Name: name, RequiresConfirm: true})
		case hadOld && hasNew:
			diff = append(diff, providerDiff(old, next)...)
		}
	}
	return diff
}

func providerDiff(old, next toolgw.Provider) []Change {
	old = normalizeProvider(old)
	next = normalizeProvider(next)
	var out []Change
	add := func(field, oldValue, newValue string, confirm bool) {
		if oldValue == newValue {
			return
		}
		out = append(out, Change{
			Action:          "~",
			Name:            next.Name,
			Field:           field,
			Old:             oldValue,
			New:             newValue,
			RequiresConfirm: confirm,
		})
	}
	add("endpoint", old.Endpoint, next.Endpoint, true)
	add("auth.mode", string(old.Auth.Mode), string(next.Auth.Mode), true)
	oldAuth, nextAuth := old.Auth, next.Auth
	oldAuth.Mode, nextAuth.Mode = "", ""
	if !reflect.DeepEqual(oldAuth, nextAuth) {
		add("auth", "", "", false)
	}
	add("dev", fmt.Sprint(old.Dev), fmt.Sprint(next.Dev), false)
	add("allow", formatList(old.Allow), formatList(next.Allow), false)
	add("deny", formatList(old.Deny), formatList(next.Deny), false)
	add("tools", formatTools(old.Tools), formatTools(next.Tools), false)
	add("default_policy", formatPolicy(old.DefaultPolicy), formatPolicy(next.DefaultPolicy), false)
	add("timeout", formatDuration(old.Timeout), formatDuration(next.Timeout), false)
	add("max_response_bytes", formatInt(old.MaxResponseBytes), formatInt(next.MaxResponseBytes), false)
	add("rate_limit", formatRateLimit(old.RateLimit), formatRateLimit(next.RateLimit), false)
	add("per_app_rate_limit", formatRateLimit(old.PerAppRateLimit), formatRateLimit(next.PerAppRateLimit), false)
	add("grants", formatGrants(old.Grants), formatGrants(next.Grants), grantsWidened(old.Grants, next.Grants))
	return out
}

func grantsWidened(old, next []toolgw.Grant) bool {
	type pair struct{ app, tenant string }
	oldPairs := make(map[pair]bool)
	oldAll := make(map[string]bool)
	for _, g := range old {
		for _, t := range g.Tenants {
			if t == "*" {
				oldAll[g.App] = true
			}
			oldPairs[pair{g.App, t}] = true
		}
	}
	for _, g := range next {
		for _, t := range g.Tenants {
			if oldAll[g.App] || oldPairs[pair{g.App, t}] {
				continue
			}
			return true
		}
	}
	return false
}

func sameProvider(a, b toolgw.Provider) bool {
	return reflect.DeepEqual(normalizeProvider(a), normalizeProvider(b))
}

func normalizeProvider(p toolgw.Provider) toolgw.Provider {
	p.Generation = 0
	data, err := json.Marshal(p)
	if err != nil {
		return p
	}
	var out toolgw.Provider
	if err := json.Unmarshal(data, &out); err != nil {
		return p
	}
	sort.Strings(out.Allow)
	sort.Strings(out.Deny)
	sort.Strings(out.Auth.Scopes)
	for i := range out.Grants {
		sort.Strings(out.Grants[i].Tenants)
	}
	sort.Slice(out.Grants, func(i, j int) bool {
		if out.Grants[i].App != out.Grants[j].App {
			return out.Grants[i].App < out.Grants[j].App
		}
		return strings.Join(out.Grants[i].Tenants, ",") < strings.Join(out.Grants[j].Tenants, ",")
	})
	return out
}

func formatList(s []string) string {
	if len(s) == 0 {
		return ""
	}
	cp := append([]string(nil), s...)
	sort.Strings(cp)
	return strings.Join(cp, ",")
}

func formatTools(tools map[string]toolgw.ToolPolicy) string {
	if len(tools) == 0 {
		return ""
	}
	names := make([]string, 0, len(tools))
	for name := range tools {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		tp := tools[name]
		parts = append(parts, fmt.Sprintf("%s=%s/%s", name, tp.Risk, tp.Approval))
	}
	return strings.Join(parts, ";")
}

func formatPolicy(p *toolgw.ToolPolicy) string {
	if p == nil {
		return ""
	}
	return fmt.Sprintf("%s/%s", p.Risk, p.Approval)
}

func formatDuration(d toolgw.Duration) string {
	if d == 0 {
		return ""
	}
	return time.Duration(d).String()
}

func formatInt(n int64) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprint(n)
}

func formatRateLimit(rl *toolgw.RateLimit) string {
	if rl == nil {
		return ""
	}
	return fmt.Sprintf("%g/%d", rl.PerSecond, rl.Burst)
}

func formatGrants(grants []toolgw.Grant) string {
	if len(grants) == 0 {
		return ""
	}
	cp := make([]toolgw.Grant, len(grants))
	for i, g := range grants {
		cp[i] = g
		cp[i].Tenants = append([]string(nil), g.Tenants...)
		sort.Strings(cp[i].Tenants)
	}
	sort.Slice(cp, func(i, j int) bool {
		if cp[i].App != cp[j].App {
			return cp[i].App < cp[j].App
		}
		return strings.Join(cp[i].Tenants, ",") < strings.Join(cp[j].Tenants, ",")
	})
	parts := make([]string, 0, len(cp))
	for _, g := range cp {
		parts = append(parts, g.App+":"+strings.Join(g.Tenants, ","))
	}
	return strings.Join(parts, ";")
}
