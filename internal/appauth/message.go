package appauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"time"

	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/sdk/go/core"
)

// messageMaxLife is the longest a message token may live, measured from iat
// (README §2.7).
const messageMaxLife = 900 * time.Second

// MessageToken is the verified payload of a App message token (README §2.4).
// It carries context only: who, where, which run and through what.
type MessageToken struct {
	Iss             string            `json:"iss"`
	Sub             string            `json:"sub"`
	Tenant          string            `json:"tenant"`
	Thread          string            `json:"thread"`
	JTI             string            `json:"jti"`
	Inputs          string            `json:"inputs"`
	Messages        string            `json:"messages"`
	Outputs         string            `json:"outputs"`
	Agent           string            `json:"agent"`
	Grant           string            `json:"grant"`
	SettingsVersion uint64            `json:"settings_version"`
	IAT             int64             `json:"iat"`
	EXP             int64             `json:"exp"`
	Ctx             map[string]string `json:"ctx"`
}

// messageWire is the strict wire view of MessageTokenClaims.
type messageWire struct {
	Iss             *string           `json:"iss"`
	Aud             *string           `json:"aud"`
	Sub             *string           `json:"sub"`
	Tenant          *string           `json:"tenant"`
	Thread          *string           `json:"thread"`
	SettingsVersion *jsonInt          `json:"settings_version"`
	Inputs          *string           `json:"inputs"`
	Messages        *string           `json:"messages"`
	Outputs         *string           `json:"outputs"`
	JTI             *string           `json:"jti"`
	IAT             *jsonInt          `json:"iat"`
	EXP             *jsonInt          `json:"exp"`
	Agent           *string           `json:"agent"`
	Grant           *string           `json:"grant"`
	Ctx             map[string]string `json:"ctx"`
}

var (
	inputsSHA256RE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	agentIDRE      = regexp.MustCompile(`^[a-z]{2,4}_[0-9A-HJKMNP-TV-Z]{26}$`)
)

// VerifyMessage checks raw as a App-signed message token, validates every
// claim, and records its jti until exp plus the leeway so the same token is
// refused at every node. Every refusal is ErrRefused.
func (r *Registry) VerifyMessage(ctx context.Context, raw string, now time.Time, replay authn.ReplayCache) (MessageToken, error) {
	if replay == nil {
		return MessageToken{}, ErrRefused
	}
	payload, _, err := r.Verify(ctx, raw, typMessage, messageMaxLife, now)
	if err != nil {
		return MessageToken{}, ErrRefused
	}
	var wire messageWire
	if !strictDecode(payload, &wire) {
		return MessageToken{}, ErrRefused
	}
	token, ok := wire.message()
	if !ok {
		return MessageToken{}, ErrRefused
	}

	// The replay store records the jti until it can no longer be presented:
	// exp plus the contract's leeway. A store failure is a refusal: without it
	// a replayed token would look fresh.
	until := time.Unix(token.EXP, 0).Add(Leeway)
	seen, err := replay.Seen(ctx, replayKey(token.Iss, token.JTI), until)
	if err != nil || seen {
		return MessageToken{}, ErrRefused
	}
	return token, nil
}

// message validates the wire view against the proto's rules.
func (w messageWire) message() (MessageToken, bool) {
	if w.Iss == nil || *w.Iss == "" || w.Aud == nil || *w.Aud == "" {
		return MessageToken{}, false
	}
	if w.Sub == nil || !validContractID(*w.Sub) ||
		w.Tenant == nil || !validContractID(*w.Tenant) ||
		w.Thread == nil || !validContractID(*w.Thread) ||
		w.JTI == nil || !validContractID(*w.JTI) {
		return MessageToken{}, false
	}

	version, ok := w.SettingsVersion.uintIn(1, maxSafeInteger)
	if !ok {
		return MessageToken{}, false
	}
	iat, ok := w.IAT.intIn(1, int64(maxSafeInteger))
	if !ok {
		return MessageToken{}, false
	}
	exp, ok := w.EXP.intIn(1, int64(maxSafeInteger))
	if !ok {
		return MessageToken{}, false
	}

	inputs := ""
	if w.Inputs != nil {
		// The member is absent or a full digest; an explicit empty string is
		// refused (README §2.4).
		if !inputsSHA256RE.MatchString(*w.Inputs) {
			return MessageToken{}, false
		}
		inputs = *w.Inputs
	}
	if w.Messages == nil || !inputsSHA256RE.MatchString(*w.Messages) {
		return MessageToken{}, false
	}
	messages := *w.Messages
	outputs := ""
	if w.Outputs != nil {
		if !inputsSHA256RE.MatchString(*w.Outputs) {
			return MessageToken{}, false
		}
		outputs = *w.Outputs
	}

	agent, grant := "", ""
	if w.Agent != nil {
		agent = *w.Agent
	}
	if w.Grant != nil {
		grant = *w.Grant
	}
	if agent != "" && !agentIDRE.MatchString(agent) {
		return MessageToken{}, false
	}
	if grant != "" && (!agentIDRE.MatchString(grant) || agent == "") {
		return MessageToken{}, false
	}
	if !validCtx(w.Ctx) {
		return MessageToken{}, false
	}

	return MessageToken{
		Iss:             *w.Iss,
		Sub:             *w.Sub,
		Tenant:          *w.Tenant,
		Thread:          *w.Thread,
		JTI:             *w.JTI,
		Inputs:          inputs,
		Messages:        messages,
		Outputs:         outputs,
		Agent:           agent,
		Grant:           grant,
		SettingsVersion: version,
		IAT:             iat,
		EXP:             exp,
		Ctx:             w.Ctx,
	}, true
}

// replayKey namespaces one issuer's jti space as the contract requires:
// app:<iss>:<jti> (erratum E-2). The composite contains colons and slashes and
// may exceed the 64-byte identifier bound the replay store enforces, so it is
// hashed to a fixed identifier; the digest keeps the same one-key-per-issuer
// semantics and never puts an issuer URL into a bucket key.
func replayKey(iss, jti string) string {
	sum := sha256.Sum256([]byte("app:" + iss + ":" + jti))
	return hex.EncodeToString(sum[:])
}

// DigestToolCall is one tool invocation in a caller-sent message, in the
// canonical messages form of design §12.8.
type DigestToolCall = core.ToolCall

// DigestMessage is one caller-sent message in the canonical messages form of
// design §12.8. Every field is encoded, including empty values and labels
// exactly as sent.
type DigestMessage = core.DigestMessage

// DigestFormField is one form field of an output grant, in request order.
type DigestFormField = core.FormField

// DigestOutputGrant is the output grant in the canonical form of README §2.4:
// the grant's URL, ordered form fields, size bound, whole-second expiry and
// recipient, with every member present.
type DigestOutputGrant = core.OutputGrant

// MessagesDigest returns "sha256:" + lowercase hex of SHA-256 over the JCS form
// of {"v":1,"messages":[...]} (design §12.8). Empty tool_calls and an empty
// conversation are written as [] and never as null.
func MessagesDigest(messages []DigestMessage) (string, error) {
	return core.MessagesDigest(messages)
}

// OutputsDigest returns "sha256:" + lowercase hex of SHA-256 over the JCS form
// of {"v":1,"url":...,"fields":[...],"max_bytes":...,"expires_unix":...,
// "recipient":...} (README §2.4). The fields stay in request order and an
// empty list is written as [] and never as null.
func OutputsDigest(grant DigestOutputGrant) (string, error) {
	return core.OutputsDigest(grant)
}
