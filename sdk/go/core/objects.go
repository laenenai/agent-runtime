package core

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"time"
)

// Limits bound one run in a thread (contract §2.3).
type Limits struct {
	ModelCalls         uint32 `json:"model_calls"`
	Seconds            uint32 `json:"seconds"`
	MaxApprovalsPerRun uint32 `json:"max_approvals_per_run"`
	MaxRunSeconds      uint32 `json:"max_run_seconds"`
}

// ModelPolicy narrows the runtime's model routing for a thread (contract §2.3).
type ModelPolicy struct {
	AllowedClasses []string `json:"allowed_classes"`
	AllowedModels  []string `json:"allowed_models,omitempty"`
}

// Settings is the payload of an app-thread-settings+jwt document (contract
// §2.3). It has no exp.
type Settings struct {
	Iss                 string            `json:"iss"`
	Aud                 string            `json:"aud"`
	IAT                 int64             `json:"iat"`
	Thread              string            `json:"thread"`
	Tenant              string            `json:"tenant"`
	Space               string            `json:"space,omitempty"`
	Owner               string            `json:"owner"`
	Version             uint64            `json:"settings_version"`
	Ceiling             Label             `json:"ceiling"`
	Limits              Limits            `json:"limits"`
	ApprovalWaitSeconds uint32            `json:"approval_wait_seconds"`
	ApprovalHoldSeconds uint32            `json:"approval_hold_seconds"`
	Ctx                 map[string]string `json:"ctx,omitempty"`
	ModelPolicy         ModelPolicy       `json:"model_policy"`
}

// MessageToken is the payload of an app-message+jwt token (contract §2.4). It
// carries context only: who, where, which run, and the request's digests.
type MessageToken struct {
	Iss             string            `json:"iss"`
	Aud             string            `json:"aud"`
	Sub             string            `json:"sub"`
	Tenant          string            `json:"tenant"`
	Thread          string            `json:"thread"`
	SettingsVersion uint64            `json:"settings_version"`
	Inputs          string            `json:"inputs,omitempty"`
	Messages        string            `json:"messages"`
	Outputs         string            `json:"outputs,omitempty"`
	JTI             string            `json:"jti"`
	IAT             int64             `json:"iat"`
	EXP             int64             `json:"exp"`
	Agent           string            `json:"agent,omitempty"`
	Grant           string            `json:"grant,omitempty"`
	Ctx             map[string]string `json:"ctx,omitempty"`
}

// MessageTokenRequest is what NewMessageToken derives a message token from: the
// request's messages, inputs and optional output grant, plus the thread context.
type MessageTokenRequest struct {
	Iss             string
	Aud             string
	Sub             string
	Tenant          string
	Thread          string
	SettingsVersion uint64
	Agent           string
	Grant           string
	Ctx             map[string]string
	Messages        []DigestMessage
	Inputs          []InputEntry
	OutputGrant     *OutputGrant
	Lifetime        time.Duration
	JTI             string
}

// NewMessageToken builds an app-message+jwt payload. It sets a fresh jti, iat
// and exp (at most 15 minutes) and the messages, inputs and outputs digests
// from the request.
func NewMessageToken(req MessageTokenRequest, now time.Time) (MessageToken, error) {
	if req.Iss == "" || req.Aud == "" || req.Sub == "" ||
		req.Tenant == "" || req.Thread == "" || req.SettingsVersion == 0 {
		return MessageToken{}, fmt.Errorf("core: message token request: %w", ErrSign)
	}
	lifetime := req.Lifetime
	if lifetime == 0 {
		lifetime = MaxMessageLifetime
	}
	if lifetime < time.Second || lifetime > MaxMessageLifetime || lifetime%time.Second != 0 {
		return MessageToken{}, fmt.Errorf("core: exp: %w", ErrSign)
	}
	if req.Grant != "" && req.Agent == "" {
		return MessageToken{}, fmt.Errorf("core: grant: %w", ErrSign)
	}
	jti := req.JTI
	if jti == "" {
		var buf [16]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return MessageToken{}, fmt.Errorf("core: jti: %w", ErrSign)
		}
		jti = hex.EncodeToString(buf[:])
	}
	if !contractIDRE.MatchString(jti) {
		return MessageToken{}, fmt.Errorf("core: jti: %w", ErrSign)
	}

	messages, err := MessagesDigest(req.Messages)
	if err != nil {
		return MessageToken{}, fmt.Errorf("core: messages digest: %w", err)
	}
	var inputs string
	if len(req.Inputs) > 0 {
		inputs, err = InputsDigest(req.Inputs)
		if err != nil {
			return MessageToken{}, fmt.Errorf("core: inputs digest: %w", err)
		}
	}
	var outputs string
	if req.OutputGrant != nil {
		outputs, err = OutputsDigest(*req.OutputGrant)
		if err != nil {
			return MessageToken{}, fmt.Errorf("core: outputs digest: %w", err)
		}
	}

	iat := now.UTC().Unix()
	return MessageToken{
		Iss:             req.Iss,
		Aud:             req.Aud,
		Sub:             req.Sub,
		Tenant:          req.Tenant,
		Thread:          req.Thread,
		SettingsVersion: req.SettingsVersion,
		Inputs:          inputs,
		Messages:        messages,
		Outputs:         outputs,
		JTI:             jti,
		IAT:             iat,
		EXP:             iat + int64(lifetime/time.Second),
		Agent:           req.Agent,
		Grant:           req.Grant,
		Ctx:             req.Ctx,
	}, nil
}

// Approval is the payload of an app-approval+jwt command (contract §9).
type Approval struct {
	Iss          string `json:"iss"`
	Aud          string `json:"aud"`
	Tenant       string `json:"tenant"`
	Thread       string `json:"thread"`
	MJTI         string `json:"mjti"`
	Run          string `json:"run"`
	Approval     string `json:"approval"`
	ActionHash   string `json:"action_hash"`
	Approver     string `json:"approver"`
	Decision     string `json:"decision"`
	Confirmation string `json:"confirmation"`
	JTI          string `json:"jti"`
	IAT          int64  `json:"iat"`
	EXP          int64  `json:"exp"`
}

// ControlTarget is what a control command applies to (contract §10).
type ControlTarget struct {
	Kind         string `json:"kind"`
	ID           string `json:"id,omitempty"`
	Name         string `json:"name,omitempty"`
	Hash         string `json:"hash,omitempty"`
	Space        string `json:"space,omitempty"`
	MJTI         string `json:"mjti,omitempty"`
	Person       string `json:"person,omitempty"`
	ConnectionID string `json:"connection_id,omitempty"`
}

// Control is the payload of an app-control+jwt command (contract §10, §10a).
type Control struct {
	Iss             string        `json:"iss"`
	Aud             string        `json:"aud"`
	Tenant          string        `json:"tenant"`
	Action          string        `json:"action"`
	Target          ControlTarget `json:"target"`
	Reason          string        `json:"reason,omitempty"`
	Seq             uint64        `json:"seq"`
	Decided         int64         `json:"decided"`
	DurationSeconds int64         `json:"duration_seconds"`
	JTI             string        `json:"jti"`
	IAT             int64         `json:"iat"`
	EXP             int64         `json:"exp"`
}

// WatchToken is the payload of an app-watch+jwt token (contract §2.2).
type WatchToken struct {
	Iss    string `json:"iss"`
	Aud    string `json:"aud"`
	Tenant string `json:"tenant"`
	Run    string `json:"run"`
	JTI    string `json:"jti"`
	IAT    int64  `json:"iat"`
	EXP    int64  `json:"exp"`
}

// Actor is the acting party a runtime call or tool token names (contract §2.6).
type Actor struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	Hash string `json:"hash"`
}

// CallTokenClaims is the payload of a runtime-call+jwt token (contract §2.5).
type CallTokenClaims struct {
	Iss    string `json:"iss"`
	Aud    string `json:"aud"`
	App    string `json:"app"`
	Sub    string `json:"sub"`
	Tenant string `json:"tenant"`
	Space  string `json:"space"`
	Thread string `json:"thread"`
	MJTI   string `json:"mjti"`
	Act    Actor  `json:"act"`
	Scope  string `json:"scope"`
	JTI    string `json:"jti"`
	IAT    int64  `json:"iat"`
	EXP    int64  `json:"exp"`
	Agent  string `json:"agent,omitempty"`
	Grant  string `json:"grant,omitempty"`
	// Sig and SSeq bind a run.signal token to one ReportRunSignal request:
	// its signal_id and its seq (contract §2.5, §17). Present exactly when
	// Scope is ScopeRunSignal.
	Sig  string `json:"sig,omitempty"`
	SSeq int64  `json:"sseq,omitempty"`
}

// JobCallTokenClaims is the payload of a runtime-job-call+jwt token (contract
// §2.5, §12b): a job has no person, thread or run, so it names the job.
type JobCallTokenClaims struct {
	Iss    string `json:"iss"`
	Aud    string `json:"aud"`
	App    string `json:"app"`
	Tenant string `json:"tenant"`
	Job    string `json:"job"`
	Act    Actor  `json:"act"`
	Scope  string `json:"scope"`
	JTI    string `json:"jti"`
	IAT    int64  `json:"iat"`
	EXP    int64  `json:"exp"`
}

// ConnectCallTokenClaims is the payload of a runtime-connect-call+jwt token
// (contract §2.5, §12d.4): it names the connect intent.
type ConnectCallTokenClaims struct {
	Iss    string `json:"iss"`
	Aud    string `json:"aud"`
	App    string `json:"app"`
	Tenant string `json:"tenant"`
	Intent string `json:"intent"`
	Act    Actor  `json:"act"`
	Scope  string `json:"scope"`
	JTI    string `json:"jti"`
	IAT    int64  `json:"iat"`
	EXP    int64  `json:"exp"`
}

// SyncCallTokenClaims is the payload of a runtime-sync-call+jwt token
// (contract §2.5, §12d.6): it names no tenant, thread or run.
type SyncCallTokenClaims struct {
	Iss   string `json:"iss"`
	Aud   string `json:"aud"`
	App   string `json:"app"`
	Act   Actor  `json:"act"`
	Scope string `json:"scope"`
	JTI   string `json:"jti"`
	IAT   int64  `json:"iat"`
	EXP   int64  `json:"exp"`
}

// ToolCallTokenClaims is the payload of a runtime-tool+jwt token (contract
// §12f.1).
type ToolCallTokenClaims struct {
	Iss      string `json:"iss"`
	Aud      string `json:"aud"`
	App      string `json:"app"`
	Sub      string `json:"sub"`
	Tenant   string `json:"tenant"`
	Space    string `json:"space"`
	Thread   string `json:"thread"`
	MJTI     string `json:"mjti"`
	Agent    string `json:"agent,omitempty"`
	Grant    string `json:"grant,omitempty"`
	Act      Actor  `json:"act"`
	Scope    string `json:"scope"`
	Args     string `json:"args"`
	Approval string `json:"approval,omitempty"`
	Label    Label  `json:"label"`
	JTI      string `json:"jti"`
	IAT      int64  `json:"iat"`
	EXP      int64  `json:"exp"`
}

// ToolListTokenClaims is the payload of a runtime-tool-list+jwt token
// (contract §12f.2).
type ToolListTokenClaims struct {
	Iss    string `json:"iss"`
	Aud    string `json:"aud"`
	App    string `json:"app"`
	Tenant string `json:"tenant"`
	Act    Actor  `json:"act"`
	Scope  string `json:"scope"`
	JTI    string `json:"jti"`
	IAT    int64  `json:"iat"`
	EXP    int64  `json:"exp"`
}

var (
	agentIDRE       = regexp.MustCompile(`^[a-z]{2,4}_[0-9A-HJKMNP-TV-Z]{26}$`)
	actionHashRE    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	issuerKeyRE     = regexp.MustCompile(`^ap_[0-9a-f]{32}$`)
	qualifiedNameRE = regexp.MustCompile(`^(agent-runtime|(platform|org|space/spc_[0-9A-HJKMNP-TV-Z]{26}|personal/idn_[0-9A-HJKMNP-TV-Z]{26}|builtin|app|mcp/con_[0-9A-HJKMNP-TV-Z]{26})/[a-z0-9][a-z0-9._-]{0,62})$`)
	bareToolNameRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)
