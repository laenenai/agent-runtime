package appauth

import (
	"context"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/laenenai/agent-runtime/internal/authn"
)

// commandMaxLife is the longest an approval or control command may live,
// measured from iat (README §2.7).
const commandMaxLife = 300 * time.Second

// maxControlDurationSeconds is the contract's 30-day cap on a timed stop.
const maxControlDurationSeconds = 2592000

// maxReasonRunes is the contract's bound on reason text.
const maxReasonRunes = 200

// ApprovalCommand is the verified payload of an app-approval+jwt command
// (README §9). It carries one person's decision on one pending approval.
type ApprovalCommand struct {
	Iss, Tenant, Thread, MJTI, Run, Approval, ActionHash, Approver, Decision, Confirmation, JTI string
	IAT, EXP                                                                                    int64
}

// ControlTarget is what a control command names, always inside the command's
// tenant (README §10).
type ControlTarget struct {
	Kind, ID, Name, Hash, Space, MJTI, Person, ConnectionID string
}

// ControlCommand is the verified payload of an app-control+jwt command
// (README §10, §10a).
type ControlCommand struct {
	Iss, Tenant, Action, Reason, JTI string
	Target                           ControlTarget
	Seq                              uint64
	Decided, DurationSeconds         int64
	IAT, EXP                         int64
}

// approvalWire is the strict wire view of ApprovalCommand. Required members
// are pointers so a missing one is detectable.
type approvalWire struct {
	Iss          *string  `json:"iss"`
	Aud          *string  `json:"aud"`
	Tenant       *string  `json:"tenant"`
	Thread       *string  `json:"thread"`
	MJTI         *string  `json:"mjti"`
	Run          *string  `json:"run"`
	Approval     *string  `json:"approval"`
	ActionHash   *string  `json:"action_hash"`
	Approver     *string  `json:"approver"`
	Decision     *string  `json:"decision"`
	Confirmation *string  `json:"confirmation"`
	JTI          *string  `json:"jti"`
	IAT          *jsonInt `json:"iat"`
	EXP          *jsonInt `json:"exp"`
}

// controlWire is the strict wire view of ControlCommand.
type controlWire struct {
	Iss             *string     `json:"iss"`
	Aud             *string     `json:"aud"`
	Tenant          *string     `json:"tenant"`
	Action          *string     `json:"action"`
	Target          *targetWire `json:"target"`
	Reason          *string     `json:"reason"`
	Seq             *jsonInt    `json:"seq"`
	Decided         *jsonInt    `json:"decided"`
	DurationSeconds *jsonInt    `json:"duration_seconds"`
	JTI             *string     `json:"jti"`
	IAT             *jsonInt    `json:"iat"`
	EXP             *jsonInt    `json:"exp"`
}

// targetWire is the strict wire view of ControlTarget.
type targetWire struct {
	Kind         *string `json:"kind"`
	ID           *string `json:"id"`
	Name         *string `json:"name"`
	Hash         *string `json:"hash"`
	Space        *string `json:"space"`
	MJTI         *string `json:"mjti"`
	Person       *string `json:"person"`
	ConnectionID *string `json:"connection_id"`
}

var (
	sha256HashRE   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	connectionIDRE = regexp.MustCompile(`^con_[0-9A-HJKMNP-TV-Z]{26}$`)
	skillNameRE    = regexp.MustCompile(`^(platform|org|space/spc_[0-9A-HJKMNP-TV-Z]{26}|personal/idn_[0-9A-HJKMNP-TV-Z]{26})/[a-z0-9][a-z0-9._-]{0,62}$`)
	toolNameRE     = regexp.MustCompile(`^(builtin|app|mcp/con_[0-9A-HJKMNP-TV-Z]{26})/[a-z0-9][a-z0-9._-]{0,62}$`)
)

// VerifyApproval checks raw as an app-signed approval command, validates every
// claim, and records its jti in the shared replay store until exp plus the
// leeway. Every refusal wraps ErrRefused.
func (r *Registry) VerifyApproval(ctx context.Context, raw string, now time.Time, replay authn.ReplayCache) (ApprovalCommand, error) {
	if replay == nil {
		return ApprovalCommand{}, ErrRefused
	}
	payload, _, err := r.Verify(ctx, raw, typApproval, commandMaxLife, now)
	if err != nil {
		return ApprovalCommand{}, err
	}
	var wire approvalWire
	if !strictDecode(payload, &wire) {
		return ApprovalCommand{}, ErrRefused
	}
	cmd, ok := wire.command()
	if !ok {
		return ApprovalCommand{}, ErrRefused
	}
	if !consumeReplay(ctx, replay, cmd.Iss, cmd.JTI, cmd.EXP) {
		return ApprovalCommand{}, ErrRefused
	}
	return cmd, nil
}

// VerifyControl checks raw as an app-signed control command, validates every
// claim and target shape, and records its jti in the shared replay store until
// exp plus the leeway. Every refusal wraps ErrRefused.
func (r *Registry) VerifyControl(ctx context.Context, raw string, now time.Time, replay authn.ReplayCache) (ControlCommand, error) {
	if replay == nil {
		return ControlCommand{}, ErrRefused
	}
	payload, _, err := r.Verify(ctx, raw, typControl, commandMaxLife, now)
	if err != nil {
		return ControlCommand{}, err
	}
	var wire controlWire
	if !strictDecode(payload, &wire) {
		return ControlCommand{}, ErrRefused
	}
	cmd, ok := wire.command(now)
	if !ok {
		return ControlCommand{}, ErrRefused
	}
	if !consumeReplay(ctx, replay, cmd.Iss, cmd.JTI, cmd.EXP) {
		return ControlCommand{}, ErrRefused
	}
	return cmd, nil
}

// consumeReplay records one command jti in the shared replay store. A store
// failure is a refusal: without it a replayed command would look fresh.
func consumeReplay(ctx context.Context, replay authn.ReplayCache, iss, jti string, exp int64) bool {
	seen, err := replay.Seen(ctx, replayKey(iss, jti), time.Unix(exp, 0).Add(Leeway))
	return err == nil && !seen
}

// command validates the approval wire view against README §9 and the proto.
func (w approvalWire) command() (ApprovalCommand, bool) {
	if w.Iss == nil || *w.Iss == "" || w.Aud == nil || *w.Aud == "" {
		return ApprovalCommand{}, false
	}
	for _, p := range []*string{w.Tenant, w.Thread, w.MJTI, w.Run, w.Approval, w.Approver, w.JTI} {
		if p == nil || !validContractID(*p) {
			return ApprovalCommand{}, false
		}
	}
	if w.ActionHash == nil || !sha256HashRE.MatchString(*w.ActionHash) {
		return ApprovalCommand{}, false
	}
	if w.Decision == nil || (*w.Decision != "approve" && *w.Decision != "reject") {
		return ApprovalCommand{}, false
	}
	confirmation := ""
	if w.Confirmation != nil {
		confirmation = *w.Confirmation
	}
	if !validConfirmation(confirmation) {
		return ApprovalCommand{}, false
	}
	iat, ok := w.IAT.intIn(1, int64(maxSafeInteger))
	if !ok {
		return ApprovalCommand{}, false
	}
	exp, ok := w.EXP.intIn(1, int64(maxSafeInteger))
	if !ok {
		return ApprovalCommand{}, false
	}
	return ApprovalCommand{
		Iss:          *w.Iss,
		Tenant:       *w.Tenant,
		Thread:       *w.Thread,
		MJTI:         *w.MJTI,
		Run:          *w.Run,
		Approval:     *w.Approval,
		ActionHash:   *w.ActionHash,
		Approver:     *w.Approver,
		Decision:     *w.Decision,
		Confirmation: confirmation,
		JTI:          *w.JTI,
		IAT:          iat,
		EXP:          exp,
	}, true
}

// command validates the control wire view against README §10, §10a and the
// proto, including the clock skew bound on decided.
func (w controlWire) command(now time.Time) (ControlCommand, bool) {
	if w.Iss == nil || *w.Iss == "" || w.Aud == nil || *w.Aud == "" {
		return ControlCommand{}, false
	}
	if w.Tenant == nil || !validContractID(*w.Tenant) || w.JTI == nil || !validContractID(*w.JTI) {
		return ControlCommand{}, false
	}
	if w.Action == nil || !knownControlAction(*w.Action) {
		return ControlCommand{}, false
	}
	target, ok := w.Target.target(*w.Action)
	if !ok {
		return ControlCommand{}, false
	}
	reason := ""
	if w.Reason != nil {
		reason = *w.Reason
	}
	if !utf8.ValidString(reason) || utf8.RuneCountInString(reason) > maxReasonRunes {
		return ControlCommand{}, false
	}
	if *w.Action == "stop" && reason == "" {
		return ControlCommand{}, false
	}

	seq, ok := w.Seq.uintIn(1, maxSafeInteger)
	if !ok {
		return ControlCommand{}, false
	}
	decided, ok := w.Decided.intIn(1, int64(maxSafeInteger))
	if !ok {
		return ControlCommand{}, false
	}
	// decided is a NumericDate like iat: more than the leeway in the future is
	// refused (review focus 4).
	if time.Unix(decided, 0).After(now.Add(Leeway)) {
		return ControlCommand{}, false
	}
	duration := uint64(0)
	if w.DurationSeconds != nil {
		duration, ok = w.DurationSeconds.uintIn(0, maxControlDurationSeconds)
		if !ok {
			return ControlCommand{}, false
		}
	}
	iat, ok := w.IAT.intIn(1, int64(maxSafeInteger))
	if !ok {
		return ControlCommand{}, false
	}
	exp, ok := w.EXP.intIn(1, int64(maxSafeInteger))
	if !ok {
		return ControlCommand{}, false
	}
	return ControlCommand{
		Iss:             *w.Iss,
		Tenant:          *w.Tenant,
		Action:          *w.Action,
		Reason:          reason,
		JTI:             *w.JTI,
		Target:          target,
		Seq:             seq,
		Decided:         decided,
		DurationSeconds: int64(duration), // #nosec G115 -- bounded by uintIn(0, 2592000).
		IAT:             iat,
		EXP:             exp,
	}, true
}

// knownControlAction reports whether a is one of the contract's control
// actions (README §10, §10a, §12.6, §12.7, §12d.5).
func knownControlAction(a string) bool {
	switch a {
	case "stop", "resume", "cancel_run", "end_thread", "shred",
		"erase_subject", "disconnect", "offboard_tenant":
		return true
	default:
		return false
	}
}

// target validates a control target's fields per kind and per action (finding
// 12). Each field belongs to the target shapes the contract defines and no
// other.
func (w *targetWire) target(action string) (ControlTarget, bool) {
	if w == nil || w.Kind == nil {
		return ControlTarget{}, false
	}
	value := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	t := ControlTarget{
		Kind:         *w.Kind,
		ID:           value(w.ID),
		Name:         value(w.Name),
		Hash:         value(w.Hash),
		Space:        value(w.Space),
		MJTI:         value(w.MJTI),
		Person:       value(w.Person),
		ConnectionID: value(w.ConnectionID),
	}
	for _, id := range []string{t.ID, t.Space, t.MJTI, t.Person} {
		if id != "" && !validContractID(id) {
			return ControlTarget{}, false
		}
	}
	if t.ConnectionID != "" && !connectionIDRE.MatchString(t.ConnectionID) {
		return ControlTarget{}, false
	}
	if t.Hash != "" && !sha256HashRE.MatchString(t.Hash) {
		return ControlTarget{}, false
	}

	switch t.Kind {
	case "thread", "run":
		if t.ID == "" || t.Name != "" || t.Hash != "" || t.Person != "" || t.ConnectionID != "" {
			return ControlTarget{}, false
		}
	case "space":
		if t.ID == "" || t.Name != "" || t.Hash != "" || t.Space != "" ||
			t.MJTI != "" || t.Person != "" || t.ConnectionID != "" {
			return ControlTarget{}, false
		}
	case "skill":
		if t.ID != "" || !skillNameRE.MatchString(t.Name) || t.MJTI != "" ||
			t.Person != "" || t.ConnectionID != "" {
			return ControlTarget{}, false
		}
	case "tool":
		if t.ID != "" || !toolNameRE.MatchString(t.Name) || t.Hash != "" || t.MJTI != "" ||
			t.Person != "" || t.ConnectionID != "" {
			return ControlTarget{}, false
		}
	case "tenant":
		if t.ID != "" || t.Name != "" || t.Hash != "" || t.Space != "" ||
			t.MJTI != "" || t.Person != "" || t.ConnectionID != "" {
			return ControlTarget{}, false
		}
	case "person":
		if t.Person == "" || t.ID != "" || t.Name != "" || t.Hash != "" ||
			t.Space != "" || t.MJTI != "" {
			return ControlTarget{}, false
		}
	default:
		return ControlTarget{}, false
	}

	switch action {
	case "stop", "resume":
		switch t.Kind {
		case "thread", "run", "skill", "tool", "space", "tenant":
		default:
			return ControlTarget{}, false
		}
		if t.MJTI != "" {
			return ControlTarget{}, false
		}
	case "cancel_run":
		if t.Kind != "thread" || t.ID == "" || t.MJTI == "" {
			return ControlTarget{}, false
		}
	case "end_thread":
		if t.Kind != "thread" || t.ID == "" || t.MJTI != "" {
			return ControlTarget{}, false
		}
	case "shred":
		if (t.Kind != "thread" && t.Kind != "run") || t.ID == "" || t.MJTI != "" {
			return ControlTarget{}, false
		}
	case "erase_subject":
		if t.Kind != "person" || t.ConnectionID != "" {
			return ControlTarget{}, false
		}
	case "disconnect":
		if t.Kind != "person" || t.ConnectionID == "" {
			return ControlTarget{}, false
		}
	case "offboard_tenant":
		if t.Kind != "tenant" {
			return ControlTarget{}, false
		}
	default:
		return ControlTarget{}, false
	}
	return t, true
}

// maxConfirmationChars bounds the confirmation claim (README §9).
const maxConfirmationChars = 200

// validConfirmation reports whether a confirmation phrase is printable ASCII
// of at most 200 characters, ^[\x20-\x7E]{0,200}$ (README §9, change P-1):
// a person reads and types it, and a bidi or zero-width character could make
// it read as something else.
func validConfirmation(s string) bool {
	if len(s) > maxConfirmationChars {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
