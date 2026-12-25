// Package proto is the wire vocabulary shared by the sandbox node daemon
// (sandboxd), the in-VM agent (envd) and the trusted bridge.
//
// It exists so that the HTTP frames envd emits, the NATS commands sandboxd
// consumes and the results the bridge verifies cannot drift apart, and so that
// the subjects built from session and node IDs have one definition. There is no
// unchecked subject builder: each one returns "" for an ID that fails
// natsx.ValidID, because a malformed ID must never address another node's or
// tenant's stream.
//
// The frames and limits envd needs live in internal/sandbox/wire, which has no
// key-handling or NATS dependencies, and are re-exported here as aliases so
// node and bridge code keeps one vocabulary.
package proto

import (
	"strings"
	"time"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/wire"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

const (
	// EnvdVsockPort is the vsock port envd listens on inside a sandbox VM.
	EnvdVsockPort = wire.EnvdVsockPort

	// MaxStreamBytes caps what the LLM sees of one output stream. Anything
	// longer stays in the object store and is referenced by key.
	MaxStreamBytes = wire.MaxStreamBytes

	// DefaultExecTimeout applies when a request asks for none.
	DefaultExecTimeout = wire.DefaultExecTimeout
	// MaxExecTimeout is the hard ceiling; longer requests are clamped.
	MaxExecTimeout = wire.MaxExecTimeout
)

// ProtocolVersion is the node protocol version: the "v" of every CreateMsg,
// Command and Result. A node and the bridge refuse a message of any other
// version; the session stamps this one. Version 1 is the first versioned
// protocol (R3 Task 16c): command ids instead of awakeable ids.
const ProtocolVersion = 1

// SubjCreate is the work-queue subject a SandboxSession uses to ask any node
// with free capacity for a VM.
const SubjCreate = "sandbox.sessions.create"

// ExecRequest asks envd to run code in the sandbox. Lang is "bash" (a fresh
// process per call) or "python" (the session's persistent kernel).
type ExecRequest = wire.ExecRequest

// OutputFrame is one NDJSON line of an exec response: a chunk of stdout or
// stderr, or the final frame carrying Exit.
type OutputFrame = wire.OutputFrame

// ExitInfo is how an exec finished.
type ExitInfo = wire.ExitInfo

// FileInfo describes one entry under the workspace root. Path is relative to
// the root and slash-separated. ModTime is the file's modification time, which
// the runtime uses to report files a run changed but did not export.
type FileInfo = wire.FileInfo

// CreateMsg asks a node to create one sandbox session. SessionID, TenantKey
// and Image are validated by the receiving node: the session ID names a VM, a
// directory and a NATS subject, and the tenant key names an object-store
// bucket. The raw tenant id never travels here. Thread names the archive
// prefix and RunID names the artifact prefix; both are validated where they
// reach an object key.
type CreateMsg struct {
	V         int         `json:"v"`
	SessionID string      `json:"session_id"`
	TenantKey tenancy.Key `json:"tenant_key"`
	Thread    string      `json:"thread"`
	Image     string      `json:"image"`
	// AppName is the app label for the sandbox start metric (TEL-1).
	AppName telemetry.AppName `json:"app_name,omitempty"`
	// CommandID is the opaque, random id of this claim request. The node
	// echoes it in its ResultAssigned; it is not an awakeable id, and no
	// Restate id ever reaches a node.
	CommandID   string        `json:"command_id"`
	IdleTimeout time.Duration `json:"idle_timeout,omitempty"`
	MaxLifetime time.Duration `json:"max_lifetime,omitempty"`
	ExpiresAt   time.Time     `json:"expires_at,omitempty"`
	Files       []StageFile   `json:"files,omitempty"`

	// WorkspaceKey is the thread's DEK for the workspace objects this node
	// will stage, write and read. It is never part of the message struct's
	// JSON; EncodeCreateMsg carries it explicitly.
	WorkspaceKey *ThreadKey `json:"-"`
}

// StageFile asks the node to copy an object from the tenant's workspace
// bucket ("ws-<tenant key>") into the session's workspace before it is
// assigned.
// Unpack restores a workspace archive instead of writing one file.
type StageFile struct {
	ObjectKey string `json:"object_key"`
	Path      string `json:"path"`
	Unpack    bool   `json:"unpack,omitempty"`
}

// Op is the operation a Command asks the node to perform.
type Op string

// The operations a sandbox node accepts.
const (
	OpExec      Op = "exec"
	OpWriteFile Op = "write_file"
	OpReadFile  Op = "read_file"
	OpList      Op = "list"
	OpExport    Op = "export"
	OpArchive   Op = "archive"
	OpInterrupt Op = "interrupt"
	OpDestroy   Op = "destroy"
)

// Command is one request on a session's command subject. JobID is the
// idempotency key: a node executes a JobID once and re-publishes the cached
// result for every repeat. Thread and RunID are the archive and artifact
// prefixes; the node validates both before either names an object key.
// CommandID is the opaque, random id the session stored for this command; the
// node echoes it in the result, and the session accepts only a result that
// names its current command.
type Command struct {
	V         int          `json:"v"`
	JobID     string       `json:"job_id"`
	SessionID string       `json:"session_id"`
	Thread    string       `json:"thread,omitempty"`
	RunID     string       `json:"run_id,omitempty"`
	CommandID string       `json:"command_id"`
	Op        Op           `json:"op"`
	Exec      *ExecRequest `json:"exec,omitempty"`
	Path      string       `json:"path,omitempty"`
	Data      []byte       `json:"data,omitempty"`

	// WorkspaceKey is the thread's DEK, present on the operations that may
	// read or write the workspace. EncodeCommand carries it explicitly.
	WorkspaceKey *ThreadKey `json:"-"`
}

// Ack is the immediate reply to a Command, sent before the operation runs. A
// caller may retry a command that was not accepted; it must not retry one that
// was.
type Ack struct {
	Accepted bool   `json:"accepted"`
	Error    string `json:"error,omitempty"`
}

// ResultKind distinguishes a node's claim of a session from the completion of
// one command.
type ResultKind string

// The kinds of Result.
const (
	ResultAssigned ResultKind = "assigned"
	ResultCommand  ResultKind = "command"
	// ResultExpired is a sandboxd backstop expiry: the node archived and
	// destroyed the sandbox because its idle or maximum lifetime passed before
	// Restate's own timer did.
	ResultExpired ResultKind = "expired"
)

// Result is what a node publishes to a session's result subject: either the
// assignment of a newly claimed session, or one command's outcome. Stdout and
// Stderr are capped at MaxStreamBytes each; when Truncated is set the full
// output is stored in the tenant's workspace bucket under FullOutputKey.
type Result struct {
	V               int        `json:"v"`
	Kind            ResultKind `json:"kind"`
	NodeID          string     `json:"node_id,omitempty"`
	JobID           string     `json:"job_id,omitempty"`
	SessionID       string     `json:"session_id"`
	CommandID       string     `json:"command_id,omitempty"`
	Exit            *ExitInfo  `json:"exit,omitempty"`
	Stdout          string     `json:"stdout,omitempty"`
	Stderr          string     `json:"stderr,omitempty"`
	Truncated       bool       `json:"truncated,omitempty"`
	FullOutputKey   string     `json:"full_output_key,omitempty"`
	Data            []byte     `json:"data,omitempty"`
	Files           []FileInfo `json:"files,omitempty"`
	ExportKey       string     `json:"export_key,omitempty"`
	ArchiveKey      string     `json:"archive_key,omitempty"`
	ArchiveTooLarge bool       `json:"archive_too_large,omitempty"`
	// Staged identifies the immutable chunks backing the one output key in
	// this result. The runtime verifies and links it before delivery.
	Staged *natsx.StagedObject `json:"staged,omitempty"`
	Error  string              `json:"error,omitempty"`
}

// BackstopArchiveKey is where sandboxd's backstop writes a thread's
// workspace archive: under the claim that created the sandbox, never over the
// thread's workspace archive, so an orphaned sandbox of an earlier claim
// cannot overwrite a newer workspace. The session restores it only when the
// expiry that names it is the current claim's. It is "" for an invalid thread
// or claim id.
func BackstopArchiveKey(thread, claimID string) string {
	if !natsx.ValidID(thread) || !natsx.ValidID(claimID) {
		return ""
	}
	return "threads/" + thread + "/backstop/" + claimID + ".tar.gz"
}

// SubjCmd is the request-reply subject for one session's commands.
func SubjCmd(nodeID, sid string) string { return nodeSubject(nodeID, sid, "cmd") }

// SubjOut is the core NATS subject on which one session's output frames are
// streamed. Frames are ephemeral: losing one only costs UI smoothness.
func SubjOut(nodeID, sid string) string { return nodeSubject(nodeID, sid, "out") }

// SubjArchived is the subject the runtime confirms a backstop expiry's
// archive on: the node that reported the expiry subscribes to it before
// publishing the result and keeps the sandbox's VM alive until the
// confirmation (or its retry window) arrives, so the workspace archive is
// durably finalized before the only other copy — the VM — is destroyed.
// The payload is the claim the expiry named, so a stale confirmation cannot
// release a sandbox it does not belong to.
func SubjArchived(nodeID, sid string) string { return nodeSubject(nodeID, sid, "archived") }

// SubjResult is the JetStream subject a node publishes one session's results
// to. The node is part of the subject so the trusted bridge can tell which
// node claimed the session.
func SubjResult(nodeID, sid string) string {
	if !natsx.ValidID(nodeID) || !natsx.ValidID(sid) {
		return ""
	}
	return "sandbox.results." + nodeID + "." + sid
}

// nodeSubject builds "sandbox.node.<node>.<sid>.<suffix>", returning "" when
// either ID is invalid. An empty subject must never be used: publishing to it
// would fail, but subscribing to it would silently accept nothing. Callers
// check the result.
func nodeSubject(nodeID, sid, suffix string) string {
	if !natsx.ValidID(nodeID) || !natsx.ValidID(sid) {
		return ""
	}
	return "sandbox.node." + nodeID + "." + sid + "." + suffix
}

// ParseResultSubject splits "sandbox.results.<node>.<sid>" into its IDs. It
// returns ok false for any other shape and for IDs that would not pass
// natsx.ValidID, so a consumer never acts on a subject it could not have
// produced.
func ParseResultSubject(subj string) (nodeID, sid string, ok bool) {
	rest, found := strings.CutPrefix(subj, "sandbox.results.")
	if !found {
		return "", "", false
	}
	parts := strings.Split(rest, ".")
	if len(parts) != 2 || !natsx.ValidID(parts[0]) || !natsx.ValidID(parts[1]) {
		return "", "", false
	}
	return parts[0], parts[1], true
}
