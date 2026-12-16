package proto

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"

	"github.com/laenenai/agent-runtime/internal/keyring"
)

// ThreadKey is one thread's workspace data-encryption key, delivered to the
// sandbox node that has been assigned that thread.
//
// It crosses one boundary and no other: the runtime core unwraps the thread's
// DEK from the tenant's key manager and puts it in the CreateMsg that asks any
// node for a sandbox, and in the commands that may read or write the
// workspace. A node keeps it in memory for the session's lifetime and destroys
// it when the sandbox is destroyed. Neither the wrapped record nor the DEK is
// ever rendered into a log line, an event or an audit record: every accidental
// rendering of this type is the fixed placeholder, and the wire encoding is a
// separate, explicit path (EncodeCreateMsg, EncodeCommand).
//
// The wrapped record travels with the plaintext one because the node has to
// attach it to every object it writes: the core must be able to read those
// objects later, and only the core can unwrap.
type ThreadKey struct {
	dek     keyring.DEK
	wrapped keyring.WrappedDEK
}

// NewThreadKey pairs a thread DEK with the wrapped record it came from.
func NewThreadKey(dek keyring.DEK, wrapped keyring.WrappedDEK) *ThreadKey {
	return &ThreadKey{dek: dek, wrapped: wrapped}
}

// DEK returns the plaintext key and whether this value carries one.
func (k ThreadKey) DEK() (keyring.DEK, bool) {
	return k.dek, !k.dek.IsZero()
}

// Wrapped returns the wrapped record and whether this value carries one.
func (k ThreadKey) Wrapped() (keyring.WrappedDEK, bool) {
	if k.wrapped.Validate() != nil {
		return keyring.WrappedDEK{}, false
	}
	return k.wrapped, true
}

// threadKeyRedacted is what every rendering of a ThreadKey yields. The
// placeholder names the type so a log line stays diagnosable and carries
// nothing else.
const threadKeyRedacted = "proto.ThreadKey(redacted)"

func (k ThreadKey) String() string { return threadKeyRedacted }

// Format covers every fmt verb, including the ones Stringer is not consulted
// for.
func (k ThreadKey) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, k.String()) }

// MarshalJSON deliberately redacts. The key travels in EncodeCreateMsg and
// EncodeCommand, never through an ordinary marshal, so a struct logged with
// slog's JSON handler or encoded for an event cannot carry it.
func (k ThreadKey) MarshalJSON() ([]byte, error) { return json.Marshal(k.String()) }

// LogValue redacts the key for every slog handler.
func (k ThreadKey) LogValue() slog.Value { return slog.StringValue(k.String()) }

// threadKeyWire is the only representation that carries key material. It is
// produced and consumed by the message encoders below, never by json.Marshal of
// a message struct.
type threadKeyWire struct {
	DEK     string `json:"dek"`
	Wrapped string `json:"wrapped"`
}

// wire renders the key for the NATS message that delivers it.
func (k ThreadKey) wire() (*threadKeyWire, error) {
	if k.dek.IsZero() {
		return nil, keyring.ErrInvalidKeyMaterial
	}
	raw, err := k.wrapped.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("proto: workspace key record: %w", err)
	}
	return &threadKeyWire{
		DEK:     base64.RawURLEncoding.EncodeToString(k.dek.Bytes()),
		Wrapped: base64.RawURLEncoding.EncodeToString(raw),
	}, nil
}

// threadKeyFromWire reconstructs a delivered key, refusing anything malformed.
// The error never contains the material.
func threadKeyFromWire(w *threadKeyWire) (*ThreadKey, error) {
	if w == nil {
		return nil, nil
	}
	dekBytes, err := base64.RawURLEncoding.DecodeString(w.DEK)
	if err != nil {
		return nil, keyring.ErrInvalidKeyMaterial
	}
	dek, err := keyring.DEKFrom(dekBytes)
	if err != nil {
		return nil, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(w.Wrapped)
	if err != nil {
		return nil, keyring.ErrInvalidWrappedDEK
	}
	var wrapped keyring.WrappedDEK
	if err := wrapped.UnmarshalBinary(raw); err != nil {
		return nil, err
	}
	return &ThreadKey{dek: dek, wrapped: wrapped}, nil
}

// createMsgWire and commandWire add the workspace key to a message's ordinary
// JSON without making it part of the message struct's MarshalJSON.
type createMsgWire struct {
	CreateMsg
	WorkspaceKey *threadKeyWire `json:"workspace_key,omitempty"`
}

type commandWire struct {
	Command
	WorkspaceKey *threadKeyWire `json:"workspace_key,omitempty"`
}

// EncodeCreateMsg renders a create message for the sandbox work queue,
// including the thread's workspace key when it carries one.
func EncodeCreateMsg(cm CreateMsg) ([]byte, error) {
	wire := createMsgWire{CreateMsg: cm}
	if cm.WorkspaceKey != nil {
		key, err := cm.WorkspaceKey.wire()
		if err != nil {
			return nil, fmt.Errorf("proto: encode create message key: %w", err)
		}
		wire.WorkspaceKey = key
	}
	return json.Marshal(wire)
}

// DecodeCreateMsg is the receiving half of EncodeCreateMsg.
func DecodeCreateMsg(data []byte) (CreateMsg, error) {
	var wire createMsgWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return CreateMsg{}, err
	}
	cm := wire.CreateMsg
	key, err := threadKeyFromWire(wire.WorkspaceKey)
	if err != nil {
		return CreateMsg{}, fmt.Errorf("proto: decode create message key: %w", err)
	}
	cm.WorkspaceKey = key
	return cm, nil
}

// EncodeCommand renders a command for a session's command subject, including
// the thread's workspace key when it carries one.
func EncodeCommand(cmd Command) ([]byte, error) {
	wire := commandWire{Command: cmd}
	if cmd.WorkspaceKey != nil {
		key, err := cmd.WorkspaceKey.wire()
		if err != nil {
			return nil, fmt.Errorf("proto: encode command key: %w", err)
		}
		wire.WorkspaceKey = key
	}
	return json.Marshal(wire)
}

// DecodeCommand is the receiving half of EncodeCommand.
func DecodeCommand(data []byte) (Command, error) {
	var wire commandWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return Command{}, err
	}
	cmd := wire.Command
	key, err := threadKeyFromWire(wire.WorkspaceKey)
	if err != nil {
		return Command{}, fmt.Errorf("proto: decode command key: %w", err)
	}
	cmd.WorkspaceKey = key
	return cmd, nil
}
