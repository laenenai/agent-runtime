// Package wire is the part of the sandbox wire vocabulary that the in-VM
// agent (envd) needs: the HTTP request and response frames it speaks and the
// constants that bound them.
//
// It exists as its own package so envd can describe what it exchanges with
// the sandbox node without linking the node-side protocol package, which
// carries thread keys, NATS subject helpers and tenancy. This package imports
// only the standard library; anything added here lands in every sandbox
// microVM.
package wire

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
// the root and slash-separated. ModTime is the file's modification time, which
// the runtime uses to report files a run changed but did not export.
type FileInfo struct {
	Path    string    `json:"path"`
	Size    int64     `json:"size"`
	IsDir   bool      `json:"is_dir,omitempty"`
	ModTime time.Time `json:"mod_time,omitempty"`
}
