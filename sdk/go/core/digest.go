package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"unicode/utf8"
)

// ToolCall is one tool invocation in a caller-sent message, in the canonical
// messages form of design §12.8.
type ToolCall struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	ArgumentsJSON string `json:"arguments_json"`
}

// DigestMessage is one caller-sent message in the canonical messages form of
// design §12.8. Every field is encoded, including empty values and labels
// exactly as sent.
type DigestMessage struct {
	ID         string     `json:"id"`
	Role       string     `json:"role"`
	Content    string     `json:"content"`
	ToolCalls  []ToolCall `json:"tool_calls"`
	ToolCallID string     `json:"tool_call_id"`
	Label      string     `json:"label"`
}

// FormField is one form field of an output grant, in request order.
type FormField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// OutputGrant is the output grant in the canonical form of README §2.4: the
// grant's URL, ordered form fields, size bound, whole-second expiry and
// recipient, with every member present.
type OutputGrant struct {
	URL         string      `json:"url"`
	Fields      []FormField `json:"fields"`
	MaxBytes    int64       `json:"max_bytes"`
	ExpiresUnix int64       `json:"expires_unix"`
	Recipient   string      `json:"recipient"`
}

// Label is the sensitivity label of an input entry (README §3.1, §11.1).
type Label struct {
	Level        string   `json:"level"`
	Compartments []string `json:"compartments"`
}

// InputEntry is one SendMessage input or dev file, as it enters the input
// manifest digest of README §11.1.
type InputEntry struct {
	Set    string `json:"set"`
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Label  Label  `json:"label"`
}

// MaxArgumentsChars bounds the JCS form of an action's arguments, in
// characters (contract §9.1): an approval request carries the arguments as
// arguments_json up to this length, and an action whose arguments are longer
// cannot be approved (arguments_too_large).
const MaxArgumentsChars = 65536

// ActionHash returns action hash v1 (README §9.1):
//
//	"sha256:" + hex(sha256(JCS({"v":1,"tool":<tool>,"arguments":<args>})))
//
// The arguments must be a JSON object; any refusal of the contract's JCS
// profile (invalid JSON, duplicate key, lone surrogate, unsafe number) is
// returned as that profile's sentinel error.
func ActionHash(tool string, args json.RawMessage) (string, error) {
	if !utf8.ValidString(tool) {
		return "", ErrInvalidJSON
	}
	canonicalArgs, err := Canonicalize(args)
	if err != nil {
		return "", err
	}
	if len(canonicalArgs) == 0 || canonicalArgs[0] != '{' {
		return "", ErrInvalidJSON
	}

	toolJSON, err := json.Marshal(tool)
	if err != nil {
		return "", ErrInvalidJSON
	}
	manifest := make([]byte, 0, len(toolJSON)+len(canonicalArgs)+32)
	manifest = append(manifest, `{"v":1,"tool":`...)
	manifest = append(manifest, toolJSON...)
	manifest = append(manifest, `,"arguments":`...)
	manifest = append(manifest, canonicalArgs...)
	manifest = append(manifest, '}')

	// The arguments' depth was checked above; the wrapper's own level is not
	// counted (README §9.1).
	canonical, err := canonicalizeChecked(manifest)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

type messagesManifest struct {
	V        int                       `json:"v"`
	Messages []messagesManifestMessage `json:"messages"`
}

type messagesManifestMessage struct {
	ID         string                 `json:"id"`
	Role       string                 `json:"role"`
	Content    string                 `json:"content"`
	ToolCalls  []messagesManifestTool `json:"tool_calls"`
	ToolCallID string                 `json:"tool_call_id"`
	Label      string                 `json:"label"`
}

type messagesManifestTool struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	ArgumentsJSON string `json:"arguments_json"`
}

// MessagesDigest returns "sha256:" + lowercase hex of SHA-256 over the JCS form
// of {"v":1,"messages":[...]} (design §12.8). Empty tool_calls and an empty
// conversation are written as [] and never as null.
func MessagesDigest(messages []DigestMessage) (string, error) {
	manifest := messagesManifest{V: 1, Messages: make([]messagesManifestMessage, 0, len(messages))}
	for i, m := range messages {
		if !utf8.ValidString(m.ID) || !utf8.ValidString(m.Role) || !utf8.ValidString(m.Content) ||
			!utf8.ValidString(m.ToolCallID) || !utf8.ValidString(m.Label) {
			return "", fmt.Errorf("core: messages message %d is not valid UTF-8", i)
		}
		calls := make([]messagesManifestTool, 0, len(m.ToolCalls))
		for j, c := range m.ToolCalls {
			if !utf8.ValidString(c.ID) || !utf8.ValidString(c.Name) || !utf8.ValidString(c.ArgumentsJSON) {
				return "", fmt.Errorf("core: messages message %d tool call %d is not valid UTF-8", i, j)
			}
			calls = append(calls, messagesManifestTool(c))
		}
		manifest.Messages = append(manifest.Messages, messagesManifestMessage{
			ID:         m.ID,
			Role:       m.Role,
			Content:    m.Content,
			ToolCalls:  calls,
			ToolCallID: m.ToolCallID,
			Label:      m.Label,
		})
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		return "", fmt.Errorf("core: marshal messages: %w", err)
	}
	canonical, err := Canonicalize(raw)
	if err != nil {
		return "", fmt.Errorf("core: canonicalize messages: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

type outputsManifest struct {
	V           int         `json:"v"`
	URL         string      `json:"url"`
	Fields      []FormField `json:"fields"`
	MaxBytes    int64       `json:"max_bytes"`
	ExpiresUnix int64       `json:"expires_unix"`
	Recipient   string      `json:"recipient"`
}

// OutputsDigest returns "sha256:" + lowercase hex of SHA-256 over the JCS form
// of {"v":1,"url":...,"fields":[...],"max_bytes":...,"expires_unix":...,
// "recipient":...} (README §2.4). The fields stay in request order and an
// empty list is written as [] and never as null.
func OutputsDigest(grant OutputGrant) (string, error) {
	if !utf8.ValidString(grant.URL) || !utf8.ValidString(grant.Recipient) {
		return "", fmt.Errorf("core: output grant is not valid UTF-8")
	}
	fields := make([]FormField, 0, len(grant.Fields))
	for i, f := range grant.Fields {
		if !utf8.ValidString(f.Name) || !utf8.ValidString(f.Value) {
			return "", fmt.Errorf("core: output grant field %d is not valid UTF-8", i)
		}
		fields = append(fields, FormField{Name: f.Name, Value: f.Value})
	}
	manifest := outputsManifest{
		V:           1,
		URL:         grant.URL,
		Fields:      fields,
		MaxBytes:    grant.MaxBytes,
		ExpiresUnix: grant.ExpiresUnix,
		Recipient:   grant.Recipient,
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		return "", fmt.Errorf("core: marshal outputs: %w", err)
	}
	canonical, err := Canonicalize(raw)
	if err != nil {
		return "", fmt.Errorf("core: canonicalize outputs: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

const (
	maxCompartments   = 32
	maxCompartmentLen = 64
)

var compartmentRE = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

var labelLevels = map[string]struct{}{
	"public":       {},
	"internal":     {},
	"confidential": {},
	"restricted":   {},
}

type inputManifest struct {
	V      int             `json:"v"`
	Inputs []manifestInput `json:"inputs"`
}

type manifestInput struct {
	Set    string        `json:"set"`
	Name   string        `json:"name"`
	SHA256 string        `json:"sha256"`
	Label  manifestLabel `json:"label"`
}

type manifestLabel struct {
	Level        string   `json:"level"`
	Compartments []string `json:"compartments"`
}

// InputsDigest returns "sha256:" + lowercase hex of the canonical input
// manifest. Entries are sorted by set, then by name bytes; compartments must
// already be sorted and unique.
func InputsDigest(entries []InputEntry) (string, error) {
	sorted := make([]InputEntry, len(entries))
	copy(sorted, entries)
	for _, e := range sorted {
		if err := validateInputEntry(e); err != nil {
			return "", err
		}
	}
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Set != sorted[j].Set {
			return sorted[i].Set < sorted[j].Set
		}
		return sorted[i].Name < sorted[j].Name
	})
	for i := 1; i < len(sorted); i++ {
		if sorted[i].Set == sorted[i-1].Set && sorted[i].Name == sorted[i-1].Name {
			return "", fmt.Errorf("core: duplicate input name in set %q", sorted[i].Set)
		}
	}

	m := inputManifest{V: 1, Inputs: make([]manifestInput, 0, len(sorted))}
	for _, e := range sorted {
		compartments := e.Label.Compartments
		if compartments == nil {
			compartments = []string{}
		}
		m.Inputs = append(m.Inputs, manifestInput{
			Set:    e.Set,
			Name:   e.Name,
			SHA256: e.SHA256,
			Label:  manifestLabel{Level: e.Label.Level, Compartments: compartments},
		})
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("core: marshal input manifest: %w", err)
	}
	canonical, err := Canonicalize(raw)
	if err != nil {
		return "", fmt.Errorf("core: canonicalize input manifest: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func validateInputEntry(e InputEntry) error {
	if e.Set != "input" && e.Set != "dev" {
		return fmt.Errorf("core: input set %q is neither input nor dev", e.Set)
	}
	if e.Name == "" {
		return fmt.Errorf("core: input name is empty")
	}
	if !utf8.ValidString(e.Name) {
		return fmt.Errorf("core: input name is not valid UTF-8")
	}
	if !isLowerHex(e.SHA256, 64) {
		return fmt.Errorf("core: input sha256 must be 64 lowercase hex characters")
	}
	if err := validateInputLabel(e.Label); err != nil {
		return err
	}
	return nil
}

func validateInputLabel(label Label) error {
	if _, ok := labelLevels[label.Level]; !ok {
		return fmt.Errorf("core: unknown label level %q", label.Level)
	}
	if len(label.Compartments) > maxCompartments {
		return fmt.Errorf("core: %d compartments, maximum is %d", len(label.Compartments), maxCompartments)
	}
	for i, c := range label.Compartments {
		if len(c) > maxCompartmentLen || !compartmentRE.MatchString(c) {
			return fmt.Errorf("core: invalid compartment %q", c)
		}
		if i > 0 && c <= label.Compartments[i-1] {
			return fmt.Errorf("core: input compartments are not sorted and unique")
		}
	}
	return nil
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
