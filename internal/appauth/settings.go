package appauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"time"

	"github.com/laenenai/agent-runtime/internal/labels"
)

// maxSafeInteger is the largest JSON integer the contract accepts: 2^53 - 1.
// Larger values do not survive a float64 round trip, so a decoder elsewhere
// could disagree about the number it read.
const maxSafeInteger = uint64(1)<<53 - 1

// Context bounds of README §12e.
const (
	maxCtxKeys  = 16
	maxCtxBytes = 768
)

// Settings is the verified payload of a thread-settings document (README
// §2.3). Raw is the payload exactly as App signed it, so the runtime stores
// the newest verified copy without re-encoding it.
type Settings struct {
	Iss                 string            `json:"iss"`
	Aud                 string            `json:"aud"`
	Thread              string            `json:"thread"`
	Tenant              string            `json:"tenant"`
	Space               string            `json:"space"`
	Owner               string            `json:"owner"`
	IAT                 int64             `json:"iat"`
	Version             uint64            `json:"settings_version"`
	Ceiling             labels.Label      `json:"ceiling"`
	Limits              Limits            `json:"limits"`
	ApprovalWaitSeconds uint32            `json:"approval_wait_seconds"`
	ApprovalHoldSeconds uint32            `json:"approval_hold_seconds"`
	Ctx                 map[string]string `json:"ctx"`
	ModelPolicy         ModelPolicy       `json:"model_policy"`
	Raw                 string            `json:"-"`
}

// Limits bound one run in the thread (README §2.3).
type Limits struct {
	ModelCalls         uint32 `json:"model_calls"`
	Seconds            uint32 `json:"seconds"`
	MaxApprovalsPerRun uint32 `json:"max_approvals_per_run"`
	MaxRunSeconds      uint32 `json:"max_run_seconds"`
}

// ModelPolicy narrows the runtime's model routing for the thread.
type ModelPolicy struct {
	AllowedClasses []string `json:"allowed_classes"`
	AllowedModels  []string `json:"allowed_models"`
}

// settingsWire is the strict wire view of ThreadSettings. Every member is a
// pointer so a missing required one is detectable.
type settingsWire struct {
	Iss                 *string           `json:"iss"`
	Aud                 *string           `json:"aud"`
	IAT                 *jsonInt          `json:"iat"`
	Thread              *string           `json:"thread"`
	Tenant              *string           `json:"tenant"`
	Space               *string           `json:"space"`
	Owner               *string           `json:"owner"`
	SettingsVersion     *jsonInt          `json:"settings_version"`
	Ceiling             *labelWire        `json:"ceiling"`
	Limits              *limitsWire       `json:"limits"`
	ApprovalWaitSeconds *jsonInt          `json:"approval_wait_seconds"`
	ModelPolicy         *modelPolicyWire  `json:"model_policy"`
	ApprovalHoldSeconds *jsonInt          `json:"approval_hold_seconds"`
	Ctx                 map[string]string `json:"ctx"`
}

// labelWire is the JSON form of SensitivityLabel.
type labelWire struct {
	Level        *string  `json:"level"`
	Compartments []string `json:"compartments"`
}

// limitsWire is the strict wire view of RunLimits.
type limitsWire struct {
	ModelCalls         *jsonInt `json:"model_calls"`
	Seconds            *jsonInt `json:"seconds"`
	MaxApprovalsPerRun *jsonInt `json:"max_approvals_per_run"`
	MaxRunSeconds      *jsonInt `json:"max_run_seconds"`
}

// modelPolicyWire is the strict wire view of ModelPolicy.
type modelPolicyWire struct {
	AllowedClasses []string `json:"allowed_classes"`
	AllowedModels  []string `json:"allowed_models"`
}

// jsonInt is a JSON number kept raw until it is validated. Decoding into
// json.Number alone would also accept a JSON string with the same digits, so
// the first byte is checked before the value is kept.
type jsonInt json.Number

// errNotJSONInteger is returned when a numeric claim is not a JSON number.
var errNotJSONInteger = errors.New("appauth: not a JSON integer")

// UnmarshalJSON refuses every JSON value that is not a number literal.
func (n *jsonInt) UnmarshalJSON(data []byte) error {
	if len(data) == 0 {
		return errNotJSONInteger
	}
	if c := data[0]; c != '-' && (c < '0' || c > '9') {
		return errNotJSONInteger
	}
	*n = jsonInt(data)
	return nil
}

// uintIn reports whether the number is an integer literal in [min, max]. A
// fraction, an exponent, a sign or a string is not.
func (n *jsonInt) uintIn(lo, hi uint64) (uint64, bool) {
	if n == nil {
		return 0, false
	}
	v, err := strconv.ParseUint(string(*n), 10, 64)
	if err != nil || v < lo || v > hi {
		return 0, false
	}
	return v, true
}

// intIn reports whether the number is an integer literal in [min, max].
func (n *jsonInt) intIn(lo, hi int64) (int64, bool) {
	if n == nil {
		return 0, false
	}
	v, err := strconv.ParseInt(string(*n), 10, 64)
	if err != nil || v < lo || v > hi {
		return 0, false
	}
	return v, true
}

// contractIDRE is the shape of every opaque id a signed object carries
// (README §2.3, §2.4).
var contractIDRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// validContractID reports whether s is an opaque contract id.
func validContractID(s string) bool { return contractIDRE.MatchString(s) }

var (
	ctxKeyRE     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	ctxValueRE   = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	modelAliasRE = regexp.MustCompile(`^[A-Za-z0-9._:/-]+$`)
)

// reservedCtxKeys are the claim names ctx may never shadow (README §12e).
var reservedCtxKeys = map[string]struct{}{
	"tenant": {},
	"space":  {},
	"thread": {},
	"mjti":   {},
	"agent":  {},
	"grant":  {},
}

// validCtx applies the §12e bounds: at most 16 keys, the key and value
// patterns, no reserved key, and at most 768 bytes as compact JSON.
func validCtx(ctx map[string]string) bool {
	if ctx == nil {
		return true
	}
	if len(ctx) > maxCtxKeys {
		return false
	}
	for key, value := range ctx {
		if !ctxKeyRE.MatchString(key) || !ctxValueRE.MatchString(value) {
			return false
		}
		if _, reserved := reservedCtxKeys[key]; reserved {
			return false
		}
	}
	compact, err := json.Marshal(ctx)
	if err != nil || len(compact) > maxCtxBytes {
		return false
	}
	return true
}

// strictDecode decodes one JSON value and refuses unknown members at every
// depth and trailing data.
func strictDecode(payload []byte, out any) bool {
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(out); err != nil {
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return false
	}
	return true
}

// VerifySettings checks raw as a App-signed thread-settings document and
// returns its validated members. The document has no exp, so the common checks
// are run with maxLife 0. Every refusal is ErrRefused.
func (r *Registry) VerifySettings(ctx context.Context, raw string, now time.Time) (Settings, error) {
	payload, _, err := r.Verify(ctx, raw, typThreadSettings, 0, now)
	if err != nil {
		return Settings{}, ErrRefused
	}
	var wire settingsWire
	if !strictDecode(payload, &wire) {
		return Settings{}, ErrRefused
	}
	settings, ok := wire.settings()
	if !ok {
		return Settings{}, ErrRefused
	}
	settings.Raw = string(payload)
	return settings, nil
}

// settings validates the wire view against the proto's rules. It reports false
// for every reason, without naming which.
func (w settingsWire) settings() (Settings, bool) {
	if w.Iss == nil || *w.Iss == "" || w.Aud == nil || *w.Aud == "" {
		return Settings{}, false
	}
	for _, id := range []*string{w.Thread, w.Tenant, w.Owner} {
		if id == nil || !validContractID(*id) {
			return Settings{}, false
		}
	}
	// space is optional (erratum E-4): absent or empty means the thread has no
	// space; a non-empty value must still be a well-formed id.
	space := ""
	if w.Space != nil && *w.Space != "" {
		if !validContractID(*w.Space) {
			return Settings{}, false
		}
		space = *w.Space
	}

	iat, ok := w.IAT.intIn(1, int64(maxSafeInteger))
	if !ok {
		return Settings{}, false
	}
	version, ok := w.SettingsVersion.uintIn(1, maxSafeInteger)
	if !ok {
		return Settings{}, false
	}

	if w.Ceiling == nil || w.Ceiling.Level == nil {
		return Settings{}, false
	}
	ceiling, err := labels.Parse(*w.Ceiling.Level, w.Ceiling.Compartments)
	if err != nil || len(ceiling.Compartments) != len(w.Ceiling.Compartments) {
		return Settings{}, false
	}

	if w.Limits == nil {
		return Settings{}, false
	}
	limits, ok := w.Limits.limits()
	if !ok {
		return Settings{}, false
	}

	wait := uint64(0)
	if w.ApprovalWaitSeconds != nil {
		wait, ok = w.ApprovalWaitSeconds.uintIn(0, 86400)
		if !ok {
			return Settings{}, false
		}
	}
	hold, ok := w.ApprovalHoldSeconds.uintIn(0, 604800)
	if !ok {
		return Settings{}, false
	}

	if w.ModelPolicy == nil {
		return Settings{}, false
	}
	policy, ok := w.ModelPolicy.policy()
	if !ok {
		return Settings{}, false
	}
	if !validCtx(w.Ctx) {
		return Settings{}, false
	}

	return Settings{
		Iss:                 *w.Iss,
		Aud:                 *w.Aud,
		Thread:              *w.Thread,
		Tenant:              *w.Tenant,
		Space:               space,
		Owner:               *w.Owner,
		IAT:                 iat,
		Version:             version,
		Ceiling:             ceiling,
		Limits:              limits,
		ApprovalWaitSeconds: uint32(wait), // #nosec G115 -- bounded by uintIn(0, 86400).
		ApprovalHoldSeconds: uint32(hold), // #nosec G115 -- bounded by uintIn(0, 604800).
		Ctx:                 w.Ctx,
		ModelPolicy:         policy,
	}, true
}

// limits validates RunLimits. All four members are required and max_run_seconds
// may not be shorter than seconds.
func (w limitsWire) limits() (Limits, bool) {
	modelCalls, ok := w.ModelCalls.uintIn(1, 1000)
	if !ok {
		return Limits{}, false
	}
	seconds, ok := w.Seconds.uintIn(1, 7200)
	if !ok {
		return Limits{}, false
	}
	maxApprovals, ok := w.MaxApprovalsPerRun.uintIn(0, 100)
	if !ok {
		return Limits{}, false
	}
	maxRun, ok := w.MaxRunSeconds.uintIn(60, 604800)
	if !ok || maxRun < seconds {
		return Limits{}, false
	}
	return Limits{
		ModelCalls:         uint32(modelCalls),   // #nosec G115 -- bounded by uintIn(1, 1000).
		Seconds:            uint32(seconds),      // #nosec G115 -- bounded by uintIn(1, 7200).
		MaxApprovalsPerRun: uint32(maxApprovals), // #nosec G115 -- bounded by uintIn(0, 100).
		MaxRunSeconds:      uint32(maxRun),       // #nosec G115 -- bounded by uintIn(60, 604800).
	}, true
}

// policy validates ModelPolicy: at least one known class (UNSPECIFIED is
// refused), at most two, unique; and up to 32 unique model aliases.
func (w modelPolicyWire) policy() (ModelPolicy, bool) {
	if len(w.AllowedClasses) == 0 || len(w.AllowedClasses) > 2 {
		return ModelPolicy{}, false
	}
	classes := make([]string, 0, len(w.AllowedClasses))
	seen := make(map[string]struct{}, len(w.AllowedClasses))
	for _, class := range w.AllowedClasses {
		switch class {
		case "MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC":
		default:
			return ModelPolicy{}, false
		}
		if _, dup := seen[class]; dup {
			return ModelPolicy{}, false
		}
		seen[class] = struct{}{}
		classes = append(classes, class)
	}

	if len(w.AllowedModels) > 32 {
		return ModelPolicy{}, false
	}
	models := make([]string, 0, len(w.AllowedModels))
	seenModels := make(map[string]struct{}, len(w.AllowedModels))
	for _, model := range w.AllowedModels {
		if len(model) > 128 || !modelAliasRE.MatchString(model) {
			return ModelPolicy{}, false
		}
		if _, dup := seenModels[model]; dup {
			return ModelPolicy{}, false
		}
		seenModels[model] = struct{}{}
		models = append(models, model)
	}
	return ModelPolicy{AllowedClasses: classes, AllowedModels: models}, true
}
