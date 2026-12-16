package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
)

// maxReadBytes caps what read_file returns to the model. It is the protocol's
// per-stream limit rather than a second constant, so a file and a command's
// stdout cannot disagree about how much of the sandbox the prompt holds.
const maxReadBytes = proto.MaxStreamBytes

// errNoSandbox is an infrastructure fault: a tool that needs a sandbox was
// invoked by a run that has none.
var errNoSandbox = errors.New("tools: no sandbox configured")

// SandboxTools returns the tools that run code and move files in a sandbox
// session.
func SandboxTools() []Tool {
	return []Tool{
		newTool(
			"bash",
			"Run a bash script in the sandbox. Each call is a fresh process; the working directory is the workspace root.",
			`{
  "type": "object",
  "properties": {
    "code": {"type": "string", "description": "Bash script to run."},
    "timeout_sec": {"type": "integer", "minimum": 1, "maximum": 600, "description": "Timeout in seconds; defaults to 120 and is clamped to 600."}
  },
  "required": ["code"],
  "additionalProperties": false
}`,
			KindSandbox,
			execBash,
		),
		newTool(
			"python",
			"Run Python in the sandbox's persistent interpreter. Variables survive between calls unless the interpreter had to restart.",
			`{
  "type": "object",
  "properties": {
    "code": {"type": "string", "description": "Python code to run."},
    "timeout_sec": {"type": "integer", "minimum": 1, "maximum": 600, "description": "Timeout in seconds; defaults to 120 and is clamped to 600."}
  },
  "required": ["code"],
  "additionalProperties": false
}`,
			KindSandbox,
			execPython,
		),
		newTool(
			"read_file",
			"Read a text file from the sandbox workspace. Output longer than 32768 bytes is truncated.",
			`{
  "type": "object",
  "properties": {
    "path": {"type": "string", "description": "File path relative to the workspace root."}
  },
  "required": ["path"],
  "additionalProperties": false
}`,
			KindSandbox,
			readFile,
		),
		newTool(
			"write_file",
			"Write a text file into the sandbox workspace, creating parent directories.",
			`{
  "type": "object",
  "properties": {
    "path": {"type": "string", "description": "File path relative to the workspace root."},
    "content": {"type": "string", "description": "File contents."}
  },
  "required": ["path", "content"],
  "additionalProperties": false
}`,
			KindSandbox,
			writeFile,
		),
		newTool(
			"list_files",
			"List the files below a sandbox workspace directory, recursively. A trailing slash marks a directory.",
			`{
  "type": "object",
  "properties": {
    "path": {"type": "string", "description": "Directory path relative to the workspace root; defaults to the root."}
  },
  "additionalProperties": false
}`,
			KindSandbox,
			listFiles,
		),
		newTool(
			"export_artifact",
			"Copy a workspace file to the run's artifact store and return the key the user can download it by.",
			`{
  "type": "object",
  "properties": {
    "path": {"type": "string", "description": "File path relative to the workspace root."}
  },
  "required": ["path"],
  "additionalProperties": false
}`,
			KindSandbox,
			exportArtifact,
		),
	}
}

func execBash(ctx context.Context, env Env, args json.RawMessage) (Result, error) {
	return runExec(ctx, env, args, "bash")
}

func execPython(ctx context.Context, env Env, args json.RawMessage) (Result, error) {
	return runExec(ctx, env, args, "python")
}

// sandboxFailure maps a Sandbox error onto what the tool should return. A
// refusal is the model's mistake, so it becomes an error result and the run
// continues; every other error is infrastructure and stays a Go error.
func sandboxFailure(tool string, err error) (Result, error) {
	var refusal *SandboxRefusal
	if errors.As(err, &refusal) {
		return Result{IsError: true, Content: refusal.Msg}, nil
	}
	return Result{}, fmt.Errorf("tools: %s: %w", tool, err)
}

// runExec runs one bash or python call and formats the result the way the
// model learned to read: the exit code, then both streams, then the markers
// that say what the sandbox did to them.
func runExec(ctx context.Context, env Env, args json.RawMessage, lang string) (Result, error) {
	var in struct {
		Code       string `json:"code"`
		TimeoutSec int    `json:"timeout_sec"`
	}
	if res, ok := decode(args, &in); !ok {
		return res, nil
	}
	if strings.TrimSpace(in.Code) == "" {
		return invalidArguments(errors.New(`"code" is required: the script to run`)), nil
	}
	if env.Sandbox == nil {
		return Result{}, fmt.Errorf("tools: %s: %w", lang, errNoSandbox)
	}
	res, err := env.Sandbox.Exec(ctx, lang, in.Code, clampTimeout(in.TimeoutSec))
	if err != nil {
		return sandboxFailure(lang, err)
	}
	if res.Exit == nil {
		if res.Error != "" {
			// The node refused the command, and said why in a message meant
			// for the model; there is no exit status because nothing ran.
			return Result{IsError: true, Content: res.Error}, nil
		}
		// Every completed exec carries the frame that ended it. Without one
		// the result is a protocol violation, not a successful empty run.
		return Result{}, fmt.Errorf("tools: %s: sandbox returned no exit status", lang)
	}
	return execResult(res, lang == "python"), nil
}

// execResult renders a completed exec. The streams are already capped by the
// sandbox; the marker names where the rest was stored, so the model can ask
// for a slice of it rather than the whole thing being replayed into a prompt.
func execResult(res proto.Result, python bool) Result {
	var b strings.Builder
	fmt.Fprintf(&b, "exit_code: %d\n--- stdout ---\n%s\n--- stderr ---\n%s", res.Exit.Code, res.Stdout, res.Stderr)
	if res.Truncated {
		fmt.Fprintf(&b, "\n[output truncated; full output saved as %s]", res.FullOutputKey)
	}
	if res.Exit.TimedOut {
		b.WriteString("\n[timed out]")
	}
	if python && res.Exit.KernelRestarted {
		b.WriteString("\n[python interpreter restarted; variables lost]")
	}

	return Result{Content: b.String(), IsError: res.Exit.Code != 0 || res.Exit.TimedOut}
}

// clampTimeout applies the protocol's default and ceiling to a model-supplied
// timeout. A non-positive value means "use the default", not "no deadline".
func clampTimeout(sec int) int {
	maxSec := int(proto.MaxExecTimeout.Seconds())
	if sec <= 0 {
		return int(proto.DefaultExecTimeout.Seconds())
	}
	if sec > maxSec {
		return maxSec
	}
	return sec
}

func readFile(ctx context.Context, env Env, args json.RawMessage) (Result, error) {
	var in struct {
		Path string `json:"path"`
	}
	if res, ok := decode(args, &in); !ok {
		return res, nil
	}
	if env.Sandbox == nil {
		return Result{}, fmt.Errorf("tools: read_file: %w", errNoSandbox)
	}
	data, err := env.Sandbox.ReadFile(ctx, in.Path)
	if err != nil {
		return sandboxFailure("read_file", err)
	}
	if len(data) <= maxReadBytes {
		return Result{Content: string(data)}, nil
	}

	// Back off to a rune boundary so the result stays valid UTF-8; a prompt
	// holding half a rune is a decode error for the model, not a truncation.
	cut := maxReadBytes
	for cut > 0 && !utf8.RuneStart(data[cut]) {
		cut--
	}
	return Result{Content: string(data[:cut]) + "\n[truncated]"}, nil
}

func writeFile(ctx context.Context, env Env, args json.RawMessage) (Result, error) {
	var in struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if res, ok := decode(args, &in); !ok {
		return res, nil
	}
	if env.Sandbox == nil {
		return Result{}, fmt.Errorf("tools: write_file: %w", errNoSandbox)
	}
	data := []byte(in.Content)
	if err := env.Sandbox.WriteFile(ctx, in.Path, data); err != nil {
		return sandboxFailure("write_file", err)
	}
	return Result{Content: fmt.Sprintf("wrote %d bytes to %s", len(data), in.Path)}, nil
}

func listFiles(ctx context.Context, env Env, args json.RawMessage) (Result, error) {
	var in struct {
		Path string `json:"path"`
	}
	if res, ok := decode(args, &in); !ok {
		return res, nil
	}
	if env.Sandbox == nil {
		return Result{}, fmt.Errorf("tools: list_files: %w", errNoSandbox)
	}
	files, err := env.Sandbox.List(ctx, in.Path)
	if err != nil {
		return sandboxFailure("list_files", err)
	}

	lines := make([]string, 0, len(files))
	for _, file := range files {
		name := file.Path
		if file.IsDir {
			name += "/"
		}
		lines = append(lines, fmt.Sprintf("%s\t%d", name, file.Size))
	}
	return Result{Content: strings.Join(lines, "\n")}, nil
}

func exportArtifact(ctx context.Context, env Env, args json.RawMessage) (Result, error) {
	var in struct {
		Path string `json:"path"`
	}
	if res, ok := decode(args, &in); !ok {
		return res, nil
	}
	if env.Sandbox == nil {
		return Result{}, fmt.Errorf("tools: export_artifact: %w", errNoSandbox)
	}
	key, err := env.Sandbox.Export(ctx, in.Path)
	if err != nil {
		return sandboxFailure("export_artifact", err)
	}
	return Result{Content: "exported as " + key + "\ndownload with: /get " + strings.TrimPrefix(in.Path, "/workspace/")}, nil
}
