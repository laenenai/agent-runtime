package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"time"
)

// CallExpect is what a receiving app expects of a runtime-call+jwt token: the
// runtime deployment id, the capability audience, the endpoint scope, the actor
// kind and the app's own ap_ key (§2.5, change A-1). The app key is derived
// from the app's issuer with AppKey and is never an iss URL.
type CallExpect struct {
	Issuer   string // expected token iss: the runtime's deployment id
	Audience string
	Scope    string
	ActKind  string

	app string
}

// NewCallExpect builds the expectation for an app with issuer iss. The
// deploymentID is the runtime's deployment id (the token's iss), and the
// expected app claim is derived from iss with AppKey (§12d.2, change A-1).
func NewCallExpect(iss, deploymentID, audience, scope, actKind string) CallExpect {
	return CallExpect{
		Issuer:   deploymentID,
		Audience: audience,
		Scope:    scope,
		ActKind:  actKind,
		app:      AppKey(iss),
	}
}

// ToolExpect is what an app expects of a runtime-tool+jwt or
// runtime-tool-list+jwt token: its deployment issuer, tools audience and own
// app key (contract §12f).
type ToolExpect struct {
	Issuer   string
	Audience string
	App      string
	Scope    string
}

// scopeActKinds is the §2.6 table keyed by scope: which actor kinds a scope
// accepts. Audiences are per-app configuration, so they do not pick the actor.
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

// VerifyCallToken verifies a runtime-call+jwt token against an already-fetched
// key set. It checks the header rules, the EdDSA signature, iss, aud, app,
// scope, the actor rules and the §2.7 lifetime and leeway rules. It is pure: no
// I/O and no clock.
func VerifyCallToken(raw string, keys JWKSet, want CallExpect, now time.Time) (CallTokenClaims, error) {
	if want.Issuer == "" || want.Audience == "" || want.app == "" || want.Scope == "" {
		return CallTokenClaims{}, verifyErr("expect")
	}
	payload, err := verifyCompact(raw, keys, "EdDSA", TypCall, MaxTokenBytes)
	if err != nil {
		return CallTokenClaims{}, err
	}
	if !hasMembers(payload, "app") {
		return CallTokenClaims{}, verifyErr("app")
	}
	if !hasMembers(payload, "iss", "aud", "sub", "tenant", "space", "thread", "mjti", "act", "scope", "jti", "iat", "exp") {
		return CallTokenClaims{}, verifyErr("claims")
	}
	var claims CallTokenClaims
	if err := decodeStrict(payload, &claims); err != nil {
		return CallTokenClaims{}, verifyErr("claims")
	}
	if claims.Iss != want.Issuer {
		return CallTokenClaims{}, verifyErr("iss")
	}
	if claims.Aud != want.Audience {
		return CallTokenClaims{}, verifyErr("aud")
	}
	if claims.App != want.app || !issuerKeyRE.MatchString(claims.App) {
		return CallTokenClaims{}, verifyErr("app")
	}
	if claims.Scope != want.Scope {
		return CallTokenClaims{}, verifyErr("scope")
	}
	for _, id := range []string{claims.Sub, claims.Tenant, claims.Thread, claims.MJTI, claims.JTI} {
		if !contractIDRE.MatchString(id) {
			return CallTokenClaims{}, verifyErr("claims")
		}
	}
	if claims.Space != "" && !contractIDRE.MatchString(claims.Space) {
		return CallTokenClaims{}, verifyErr("claims")
	}
	if want.ActKind != "" && claims.Act.Kind != want.ActKind {
		return CallTokenClaims{}, verifyErr("act")
	}
	if !validCallActor(claims.Act, claims.Scope) {
		return CallTokenClaims{}, verifyErr("act")
	}
	if !validAgentGrant(claims.Agent, claims.Grant) {
		return CallTokenClaims{}, verifyErr("claims")
	}
	if !validSignalBinding(payload, claims) {
		return CallTokenClaims{}, verifyErr("claims")
	}
	if err := checkLifetime(claims.IAT, claims.EXP, MaxCallLifetime, now); err != nil {
		return CallTokenClaims{}, err
	}
	return claims, nil
}

// ScopeRunSignal is the call-token scope of ReportRunSignal (contract §17).
const ScopeRunSignal = "run.signal"

// MaxSignalSeq is the largest signal seq, 2^53 - 1: seq travels as the sseq
// JWT number, and the contract's JSON profile refuses larger integers.
const MaxSignalSeq = 1<<53 - 1

var signalIDRE = regexp.MustCompile(`^sg_[0-9a-f]{32}$`)

// validSignalBinding enforces that sig and sseq are present, well formed and in
// range on a run.signal token, and absent on every other scope.
func validSignalBinding(payload []byte, claims CallTokenClaims) bool {
	if claims.Scope != ScopeRunSignal {
		return !hasMembers(payload, "sig") && !hasMembers(payload, "sseq")
	}
	return hasMembers(payload, "sig", "sseq") &&
		signalIDRE.MatchString(claims.Sig) &&
		claims.SSeq >= 1 && claims.SSeq <= MaxSignalSeq
}

// VerifyJobCallToken verifies a runtime-job-call+jwt token (contract §2.5,
// §12b) against an already-fetched key set. It is pure: no I/O and no clock.
func VerifyJobCallToken(raw string, keys JWKSet, want CallExpect, now time.Time) (JobCallTokenClaims, error) {
	if want.Issuer == "" || want.Audience == "" || want.Scope == "" || want.app == "" {
		return JobCallTokenClaims{}, verifyErr("expect")
	}
	payload, err := verifyCompact(raw, keys, "EdDSA", TypJobCall, MaxTokenBytes)
	if err != nil {
		return JobCallTokenClaims{}, err
	}
	if !hasMembers(payload, "app") {
		return JobCallTokenClaims{}, verifyErr("app")
	}
	if !hasMembers(payload, "iss", "aud", "tenant", "job", "act", "scope", "jti", "iat", "exp") {
		return JobCallTokenClaims{}, verifyErr("claims")
	}
	var claims JobCallTokenClaims
	if err := decodeStrict(payload, &claims); err != nil {
		return JobCallTokenClaims{}, verifyErr("claims")
	}
	if claims.Iss != want.Issuer {
		return JobCallTokenClaims{}, verifyErr("iss")
	}
	if claims.Aud != want.Audience {
		return JobCallTokenClaims{}, verifyErr("aud")
	}
	if claims.App != want.app || !issuerKeyRE.MatchString(claims.App) {
		return JobCallTokenClaims{}, verifyErr("app")
	}
	if claims.Scope != want.Scope {
		return JobCallTokenClaims{}, verifyErr("scope")
	}
	if !contractIDRE.MatchString(claims.Tenant) || !contractIDRE.MatchString(claims.Job) || !contractIDRE.MatchString(claims.JTI) {
		return JobCallTokenClaims{}, verifyErr("claims")
	}
	if claims.Act != (Actor{Kind: "runtime", Name: "agent-runtime"}) {
		return JobCallTokenClaims{}, verifyErr("act")
	}
	if want.ActKind != "" && claims.Act.Kind != want.ActKind {
		return JobCallTokenClaims{}, verifyErr("act")
	}
	if err := checkLifetime(claims.IAT, claims.EXP, MaxCallLifetime, now); err != nil {
		return JobCallTokenClaims{}, err
	}
	return claims, nil
}

// VerifyConnectCallToken verifies a runtime-connect-call+jwt token (contract
// §2.5, §12d.4) against an already-fetched key set.
func VerifyConnectCallToken(raw string, keys JWKSet, want CallExpect, now time.Time) (ConnectCallTokenClaims, error) {
	if want.Issuer == "" || want.Audience == "" || want.Scope == "" || want.app == "" {
		return ConnectCallTokenClaims{}, verifyErr("expect")
	}
	payload, err := verifyCompact(raw, keys, "EdDSA", TypConnectCall, MaxTokenBytes)
	if err != nil {
		return ConnectCallTokenClaims{}, err
	}
	if !hasMembers(payload, "app") {
		return ConnectCallTokenClaims{}, verifyErr("app")
	}
	if !hasMembers(payload, "iss", "aud", "tenant", "intent", "act", "scope", "jti", "iat", "exp") {
		return ConnectCallTokenClaims{}, verifyErr("claims")
	}
	var claims ConnectCallTokenClaims
	if err := decodeStrict(payload, &claims); err != nil {
		return ConnectCallTokenClaims{}, verifyErr("claims")
	}
	if claims.Iss != want.Issuer {
		return ConnectCallTokenClaims{}, verifyErr("iss")
	}
	if claims.Aud != want.Audience {
		return ConnectCallTokenClaims{}, verifyErr("aud")
	}
	if claims.App != want.app || !issuerKeyRE.MatchString(claims.App) {
		return ConnectCallTokenClaims{}, verifyErr("app")
	}
	if claims.Scope != want.Scope {
		return ConnectCallTokenClaims{}, verifyErr("scope")
	}
	if !contractIDRE.MatchString(claims.Tenant) || !contractIDRE.MatchString(claims.Intent) || !contractIDRE.MatchString(claims.JTI) {
		return ConnectCallTokenClaims{}, verifyErr("claims")
	}
	if claims.Act != (Actor{Kind: "runtime", Name: "agent-runtime"}) {
		return ConnectCallTokenClaims{}, verifyErr("act")
	}
	if want.ActKind != "" && claims.Act.Kind != want.ActKind {
		return ConnectCallTokenClaims{}, verifyErr("act")
	}
	if err := checkLifetime(claims.IAT, claims.EXP, MaxCallLifetime, now); err != nil {
		return ConnectCallTokenClaims{}, err
	}
	return claims, nil
}

// VerifySyncCallToken verifies a runtime-sync-call+jwt token (contract §2.5,
// §12d.6) against an already-fetched key set.
func VerifySyncCallToken(raw string, keys JWKSet, want CallExpect, now time.Time) (SyncCallTokenClaims, error) {
	if want.Issuer == "" || want.Audience == "" || want.Scope == "" || want.app == "" {
		return SyncCallTokenClaims{}, verifyErr("expect")
	}
	payload, err := verifyCompact(raw, keys, "EdDSA", TypSyncCall, MaxTokenBytes)
	if err != nil {
		return SyncCallTokenClaims{}, err
	}
	if !hasMembers(payload, "app") {
		return SyncCallTokenClaims{}, verifyErr("app")
	}
	if !hasMembers(payload, "iss", "aud", "act", "scope", "jti", "iat", "exp") {
		return SyncCallTokenClaims{}, verifyErr("claims")
	}
	var claims SyncCallTokenClaims
	if err := decodeStrict(payload, &claims); err != nil {
		return SyncCallTokenClaims{}, verifyErr("claims")
	}
	if claims.Iss != want.Issuer {
		return SyncCallTokenClaims{}, verifyErr("iss")
	}
	if claims.Aud != want.Audience {
		return SyncCallTokenClaims{}, verifyErr("aud")
	}
	if claims.App != want.app || !issuerKeyRE.MatchString(claims.App) {
		return SyncCallTokenClaims{}, verifyErr("app")
	}
	if claims.Scope != want.Scope {
		return SyncCallTokenClaims{}, verifyErr("scope")
	}
	if !contractIDRE.MatchString(claims.JTI) {
		return SyncCallTokenClaims{}, verifyErr("claims")
	}
	if claims.Act != (Actor{Kind: "runtime", Name: "agent-runtime"}) {
		return SyncCallTokenClaims{}, verifyErr("act")
	}
	if want.ActKind != "" && claims.Act.Kind != want.ActKind {
		return SyncCallTokenClaims{}, verifyErr("act")
	}
	if err := checkLifetime(claims.IAT, claims.EXP, MaxCallLifetime, now); err != nil {
		return SyncCallTokenClaims{}, err
	}
	return claims, nil
}

// VerifyToolCallToken verifies a runtime-tool+jwt token (contract §12f.1) and
// returns its claims. The app checks the rest of §12f.3 live.
func VerifyToolCallToken(raw string, keys JWKSet, want ToolExpect, now time.Time) (ToolCallTokenClaims, error) {
	if want.Issuer == "" || want.Audience == "" || want.App == "" || want.Scope == "" {
		return ToolCallTokenClaims{}, verifyErr("expect")
	}
	payload, err := verifyCompact(raw, keys, "EdDSA", TypToolCall, MaxTokenBytes)
	if err != nil {
		return ToolCallTokenClaims{}, err
	}
	if !hasMembers(payload, "app") {
		return ToolCallTokenClaims{}, verifyErr("app")
	}
	if !hasMembers(payload, "iss", "aud", "sub", "tenant", "space", "thread", "mjti", "act", "scope", "args", "label", "jti", "iat", "exp") {
		return ToolCallTokenClaims{}, verifyErr("claims")
	}
	var claims ToolCallTokenClaims
	if err := decodeStrict(payload, &claims); err != nil {
		return ToolCallTokenClaims{}, verifyErr("claims")
	}
	if claims.Iss != want.Issuer {
		return ToolCallTokenClaims{}, verifyErr("iss")
	}
	if claims.Aud != want.Audience {
		return ToolCallTokenClaims{}, verifyErr("aud")
	}
	if claims.App != want.App || !issuerKeyRE.MatchString(claims.App) {
		return ToolCallTokenClaims{}, verifyErr("app")
	}
	if claims.Scope != want.Scope {
		return ToolCallTokenClaims{}, verifyErr("scope")
	}
	if !bareToolNameRE.MatchString(claims.Scope) {
		return ToolCallTokenClaims{}, verifyErr("scope")
	}
	for _, id := range []string{claims.Sub, claims.Tenant, claims.Thread, claims.MJTI, claims.JTI} {
		if !contractIDRE.MatchString(id) {
			return ToolCallTokenClaims{}, verifyErr("claims")
		}
	}
	if claims.Space != "" && !contractIDRE.MatchString(claims.Space) {
		return ToolCallTokenClaims{}, verifyErr("claims")
	}
	if claims.Act.Kind != "tool" || !qualifiedNameRE.MatchString(claims.Act.Name) || claims.Act.Hash != "" {
		return ToolCallTokenClaims{}, verifyErr("act")
	}
	if !actionHashRE.MatchString(claims.Args) {
		return ToolCallTokenClaims{}, verifyErr("claims")
	}
	if claims.Approval != "" && !contractIDRE.MatchString(claims.Approval) {
		return ToolCallTokenClaims{}, verifyErr("claims")
	}
	if !validLabel(claims.Label) {
		return ToolCallTokenClaims{}, verifyErr("claims")
	}
	if !validAgentGrant(claims.Agent, claims.Grant) {
		return ToolCallTokenClaims{}, verifyErr("claims")
	}
	if err := checkLifetime(claims.IAT, claims.EXP, MaxCallLifetime, now); err != nil {
		return ToolCallTokenClaims{}, err
	}
	return claims, nil
}

// VerifyToolListToken verifies a runtime-tool-list+jwt token (contract §12f.2).
func VerifyToolListToken(raw string, keys JWKSet, want ToolExpect, now time.Time) (ToolListTokenClaims, error) {
	if want.Issuer == "" || want.Audience == "" || want.App == "" || want.Scope == "" {
		return ToolListTokenClaims{}, verifyErr("expect")
	}
	payload, err := verifyCompact(raw, keys, "EdDSA", TypToolList, MaxTokenBytes)
	if err != nil {
		return ToolListTokenClaims{}, err
	}
	if !hasMembers(payload, "app") {
		return ToolListTokenClaims{}, verifyErr("app")
	}
	if !hasMembers(payload, "iss", "aud", "tenant", "act", "scope", "jti", "iat", "exp") {
		return ToolListTokenClaims{}, verifyErr("claims")
	}
	var claims ToolListTokenClaims
	if err := decodeStrict(payload, &claims); err != nil {
		return ToolListTokenClaims{}, verifyErr("claims")
	}
	if claims.Iss != want.Issuer {
		return ToolListTokenClaims{}, verifyErr("iss")
	}
	if claims.Aud != want.Audience {
		return ToolListTokenClaims{}, verifyErr("aud")
	}
	if claims.App != want.App || !issuerKeyRE.MatchString(claims.App) {
		return ToolListTokenClaims{}, verifyErr("app")
	}
	if claims.Scope != want.Scope {
		return ToolListTokenClaims{}, verifyErr("scope")
	}
	if !contractIDRE.MatchString(claims.Tenant) || !contractIDRE.MatchString(claims.JTI) {
		return ToolListTokenClaims{}, verifyErr("claims")
	}
	if claims.Act.Kind != "runtime" || claims.Act.Name != "toolgw" || claims.Act.Hash != "" ||
		claims.Scope != "tools/list" {
		return ToolListTokenClaims{}, verifyErr("act")
	}
	if err := checkLifetime(claims.IAT, claims.EXP, MaxCallLifetime, now); err != nil {
		return ToolListTokenClaims{}, err
	}
	return claims, nil
}

// hasMembers reports whether every listed top-level member is present in the
// payload object. It catches absent required claims that a zero Go value would
// otherwise hide.
func hasMembers(payload []byte, names ...string) bool {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(payload, &obj); err != nil || obj == nil {
		return false
	}
	for _, name := range names {
		if _, ok := obj[name]; !ok {
			return false
		}
	}
	return true
}

func decodeStrict(payload []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("core: trailing value")
		}
		return err
	}
	return nil
}

func checkLifetime(iat, exp int64, maxLife time.Duration, now time.Time) error {
	if iat <= 0 {
		return verifyErr("iat")
	}
	issued := time.Unix(iat, 0)
	if issued.After(now.Add(Leeway)) {
		return verifyErr("iat")
	}
	if exp <= 0 {
		return verifyErr("exp")
	}
	expires := time.Unix(exp, 0)
	life := expires.Sub(issued)
	if life <= 0 || life > maxLife {
		return verifyErr("exp")
	}
	if expires.After(now.Add(maxLife + Leeway)) {
		return verifyErr("exp")
	}
	if now.After(expires.Add(Leeway)) {
		return verifyErr("exp")
	}
	return nil
}

func validCallActor(act Actor, scope string) bool {
	if !qualifiedNameRE.MatchString(act.Name) {
		return false
	}
	switch act.Kind {
	case "runtime":
		if act.Name != "agent-runtime" || act.Hash != "" {
			return false
		}
	case "skill":
		if !actionHashRE.MatchString(act.Hash) {
			return false
		}
	case "tool":
		if act.Hash != "" {
			return false
		}
	default:
		return false
	}
	return scopeActKinds[scope][act.Kind]
}

func validAgentGrant(agent, grant string) bool {
	if agent != "" && !agentIDRE.MatchString(agent) {
		return false
	}
	if grant != "" && (!agentIDRE.MatchString(grant) || agent == "") {
		return false
	}
	return true
}

func validLabel(label Label) bool {
	if _, ok := labelLevels[label.Level]; !ok {
		return false
	}
	if len(label.Compartments) > maxCompartments {
		return false
	}
	for i, c := range label.Compartments {
		if len(c) > maxCompartmentLen || !compartmentRE.MatchString(c) {
			return false
		}
		if i > 0 && c <= label.Compartments[i-1] {
			return false
		}
	}
	return true
}
