// Package proto is the wire vocabulary shared by the sandbox node daemon
// (sandboxd), the in-VM agent (envd) and the trusted bridge.
//
// It exists so that the HTTP frames envd emits, the NATS commands sandboxd
// consumes and the results the bridge verifies cannot drift apart, and so that
// the subjects built from session and node IDs have one definition. Any ID used
// in a subject is validated by the publisher; nothing here trusts a caller.
package proto

import "time"

const (
	// EnvdVsockPort is the vsock port envd listens on inside a sandbox VM.
	EnvdVsockPort = 5000

	// MaxStreamBytes caps what the LLM sees of one output stream. Anything
	// longer stays in the object store and is referenced by key.
	MaxStreamBytes = 32768

	// DefaultExecTimeout applies when a request asks for none.
	DefaultExecTimeout = 120 * time.Second
	// MaxExecTimeout is the hard ceiling; longer requests are clamped.
	MaxExecTimeout = 600 * time.Second
)

// ExecRequest asks envd to run code in the sandbox. Lang is "bash" (a fresh
// process per call) or "python" (the session's persistent kernel).
type ExecRequest struct {
	Lang       string `json:"lang"`
	Code       string `json:"code"`
	TimeoutSec int    `json:"timeout_sec,omitempty"`
}

// OutputFrame is one NDJSON line of an exec response: a chunk of stdout or
// stderr, or the final frame carrying Exit.
type OutputFrame struct {
	Stream string    `json:"stream,omitempty"`
	Data   string    `json:"data,omitempty"`
	Exit   *ExitInfo `json:"exit,omitempty"`
}

// ExitInfo is how an exec finished.
type ExitInfo struct {
	Code            int  `json:"code"`
	TimedOut        bool `json:"timed_out,omitempty"`
	KernelRestarted bool `json:"kernel_restarted,omitempty"`
}

// FileInfo describes one entry under the workspace root. Path is relative to
// the root and slash-separated.
type FileInfo struct {
	Path  string `json:"path"`
	Size  int64  `json:"size"`
	IsDir bool   `json:"is_dir,omitempty"`
}
