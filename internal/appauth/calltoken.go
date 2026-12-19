package appauth

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/toolauth"
)

// typCall is the protected typ of a runtime call token (README §2.5).
const typCall = "runtime-call+jwt"

// callLifetime is how long a call token lives, measured from iat. MintCall
// mints at exactly this lifetime (README §2.5, §2.7).
const callLifetime = 60 * time.Second

// Act is the acting party a call token names (README §2.6): the runtime, a
// skill or a tool. Name is a qualified name; Hash is the skill hash v1 for a
// skill and empty otherwise.
type Act struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	Hash string `json:"hash"`
}

// RunBinding is the run context a call token copies from the message token and
// the verified thread settings. App is the issuer's app key ap_… (§12d.2),
// carried as the call token's `app` claim.
type RunBinding struct {
	App    string
	Sub    string
	Tenant string
	Thread string
	Space  string
	MJTI   string
	Agent  string
	Grant  string
}

// scopeActKinds is the §2.6 table keyed by scope: which actor kinds a scope
// accepts. Audiences are per-app configuration, so they do not pick the actor;
// a scope outside this table is refused before any token is built.
var scopeActKinds = map[string]map[string]bool{
	"skills.fetch":         {"runtime": true},
	"skills.status":        {"runtime": true},
	"skills.search":        {"runtime": true},
	"threads.settings":     {"runtime": true},
	"run.context":          {"runtime": true},
	"run.land":             {"runtime": true},
	"run.transcript_grant": {"runtime": true},
	"run.signal":           {"runtime": true},
	"memory.search":        {"skill": true, "tool": true},
	"memory.write":         {"skill": true, "tool": true},
	"memory.forget":        {"skill": true, "tool": true},
	"data.document_search": {"skill": true, "tool": true},
	"data.document_read":   {"skill": true, "tool": true},
	"data.space_search":    {"skill": true, "tool": true},
	"files.read":           {"skill": true, "tool": true},
	"files.write":          {"skill": true, "tool": true},
	"jobs.report":          {"runtime": true},
	"connect.report":       {"runtime": true},
	"commands.sync":        {"runtime": true},
	"connections.report":   {"runtime": true},
}

// qualifiedNameRE is the Actor.name shape from CallTokenClaims.
var qualifiedNameRE = regexp.MustCompile(`^(agent-runtime|(platform|org|space/spc_[0-9A-HJKMNP-TV-Z]{26}|personal/idn_[0-9A-HJKMNP-TV-Z]{26}|builtin|app|mcp/con_[0-9A-HJKMNP-TV-Z]{26})/[a-z0-9][a-z0-9._-]{0,62})$`)

// skillHashRE is the Actor.hash shape for a skill.
var skillHashRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// callClaims is the wire form of a call token. Agent and Grant are omitted
// when the message token had none.
type callClaims struct {
	Iss    string    `json:"iss"`
	Aud    string    `json:"aud"`
	App    string    `json:"app"`
	Sub    string    `json:"sub"`
	Tenant string    `json:"tenant"`
	Space  string    `json:"space"`
	Thread string    `json:"thread"`
	MJTI   string    `json:"mjti"`
	Act    callActor `json:"act"`
	Scope  string    `json:"scope"`
	JTI    string    `json:"jti"`
	IAT    int64     `json:"iat"`
	EXP    int64     `json:"exp"`
	Agent  string    `json:"agent,omitempty"`
	Grant  string    `json:"grant,omitempty"`
	// Sig and SSeq bind a run.signal token to the one ReportRunSignal request
	// it is minted for (change P-1); every other scope carries neither.
	Sig  string `json:"sig,omitempty"`
	SSeq uint64 `json:"sseq,omitempty"`
}

// scopeRunSignal is the scope of a ReportRunSignal call token (§17).
const scopeRunSignal = "run.signal"

// MaxSignalSeq is the largest signal seq: 2^53 - 1, because seq also travels
// as the token's sseq, a JWT number, and the §9.1 profile refuses larger
// integers (change P-1).
const MaxSignalSeq uint64 = 1<<53 - 1

// signalIDRE is the signal_id shape: "sg_" and 32 lowercase hex (§17).
var signalIDRE = regexp.MustCompile(`^sg_[0-9a-f]{32}$`)

type callActor struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	Hash string `json:"hash"`
}

// MintCall mints one EdDSA call token for a App call (README §2.5). The token
// is signed with the signer's current key only and lives exactly 60 seconds
// from now. It refuses an audience outside the contract's four, a scope the
// audience and actor kind do not allow, an incomplete binding, a malformed
// actor and any token over the 2,048-byte limit.
func MintCall(s *toolauth.Signer, deploymentID string, b RunBinding, aud, scope string, act Act, now time.Time) (string, error) {
	if scope == scopeRunSignal {
		// sig and sseq are required on run.signal; only MintSignalCall sets them.
		return "", fmt.Errorf("appauth: run.signal needs a signal binding: %w", ErrRefused)
	}
	return mintCall(s, deploymentID, b, aud, scope, act, now, "", 0)
}

// MintSignalCall mints the call token of one ReportRunSignal attempt (§17):
// scope run.signal, act runtime, and the claims sig = signalID and sseq = seq
// that bind the token to that request's body (change P-1). seq must be in
// 1..MaxSignalSeq. The token is minted fresh for every attempt.
func MintSignalCall(s *toolauth.Signer, deploymentID string, b RunBinding, aud, signalID string, seq uint64, now time.Time) (string, error) {
	if !signalIDRE.MatchString(signalID) {
		return "", fmt.Errorf("appauth: signal id is invalid: %w", ErrRefused)
	}
	if seq == 0 || seq > MaxSignalSeq {
		return "", fmt.Errorf("appauth: signal seq is out of range: %w", ErrRefused)
	}
	return mintCall(s, deploymentID, b, aud, scopeRunSignal, Act{Kind: "runtime", Name: "agent-runtime"}, now, signalID, seq)
}

func mintCall(s *toolauth.Signer, deploymentID string, b RunBinding, aud, scope string, act Act, now time.Time, sig string, sseq uint64) (string, error) {
	if !deploymentPattern.MatchString(deploymentID) {
		return "", fmt.Errorf("appauth: deployment id is invalid: %w", ErrRefused)
	}
	if !validContractID(aud) {
		return "", fmt.Errorf("appauth: call audience is invalid: %w", ErrRefused)
	}
	if !scopeActKinds[scope][act.Kind] {
		return "", fmt.Errorf("appauth: scope is not allowed through %s: %w", act.Kind, ErrRefused)
	}
	if err := b.validate(); err != nil {
		return "", err
	}
	if err := act.validate(); err != nil {
		return "", err
	}

	jti, err := newCallJTI()
	if err != nil {
		return "", err
	}
	issuedAt := now.UTC().Unix()
	claims := callClaims{
		Iss:    deploymentID,
		Aud:    aud,
		App:    b.App,
		Sub:    b.Sub,
		Tenant: b.Tenant,
		Space:  b.Space,
		Thread: b.Thread,
		MJTI:   b.MJTI,
		Act:    callActor(act),
		Scope:  scope,
		JTI:    jti,
		IAT:    issuedAt,
		EXP:    issuedAt + int64(callLifetime/time.Second),
		Agent:  b.Agent,
		Grant:  b.Grant,
		Sig:    sig,
		SSeq:   sseq,
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("appauth: marshal call claims: %w", err)
	}
	raw, err := s.SignCompact(typCall, payload)
	if err != nil {
		return "", fmt.Errorf("appauth: sign call token: %w", err)
	}
	if len(raw) > MaxTokenBytes {
		return "", fmt.Errorf("appauth: call token exceeds %d bytes: %w", MaxTokenBytes, ErrRefused)
	}
	return raw, nil
}

// validate checks every identifier the token carries. The values are opaque
// ids in a signed object, not NATS subjects, so the contract's own shape is
// the right bound.
func (b RunBinding) validate() error {
	if _, err := tenancy.ParseIssuerKey(b.App); err != nil {
		return fmt.Errorf("appauth: call binding app: %w", ErrRefused)
	}
	for _, id := range []struct{ name, value string }{
		{"sub", b.Sub},
		{"tenant", b.Tenant},
		{"thread", b.Thread},
		{"mjti", b.MJTI},
	} {
		if !validContractID(id.value) {
			return fmt.Errorf("appauth: call binding %s: %w", id.name, ErrRefused)
		}
	}
	// space is copied as given, empty included (erratum E-4); a non-empty value
	// must still be well-formed.
	if b.Space != "" && !validContractID(b.Space) {
		return fmt.Errorf("appauth: call binding space: %w", ErrRefused)
	}
	if b.Agent != "" && !agentIDRE.MatchString(b.Agent) {
		return fmt.Errorf("appauth: call binding agent: %w", ErrRefused)
	}
	if b.Grant != "" && (!agentIDRE.MatchString(b.Grant) || b.Agent == "") {
		return fmt.Errorf("appauth: call binding grant: %w", ErrRefused)
	}
	return nil
}

// validate checks the actor against the claims' rules before it is signed.
func (a Act) validate() error {
	if !qualifiedNameRE.MatchString(a.Name) {
		return fmt.Errorf("appauth: call actor name: %w", ErrRefused)
	}
	switch a.Kind {
	case "runtime":
		if a.Name != "agent-runtime" || a.Hash != "" {
			return fmt.Errorf("appauth: runtime actor: %w", ErrRefused)
		}
	case "skill":
		if !skillHashRE.MatchString(a.Hash) {
			return fmt.Errorf("appauth: skill actor hash: %w", ErrRefused)
		}
	case "tool":
		if a.Hash != "" {
			return fmt.Errorf("appauth: tool actor hash: %w", ErrRefused)
		}
	default:
		return fmt.Errorf("appauth: call actor kind: %w", ErrRefused)
	}
	return nil
}

// newCallJTI returns a random audit id. It is unique per token and is not
// checked for replay (README §2.5).
func newCallJTI() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("appauth: call jti: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}
