package tools_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/tools"
)

func TestPythonFormatting(t *testing.T) {
	t.Parallel()

	sb := &fakeSandbox{exec: proto.Result{
		Exit:          &proto.ExitInfo{Code: 1, KernelRestarted: true, TimedOut: true},
		Stdout:        "a",
		Stderr:        "b",
		Truncated:     true,
		FullOutputKey: "outputs/s1/j1.log",
	}}
	res := invoke(t, "python", `{"code":"x","timeout_sec":9999}`, withSandbox(sb))
	if sb.lastTimeout != 600 {
		t.Errorf("timeout = %d, want 600", sb.lastTimeout)
	}
	if sb.lastLang != "python" || sb.lastCode != "x" {
		t.Errorf("exec = %q %q, want python %q", sb.lastLang, sb.lastCode, "x")
	}
	if !res.IsError {
		t.Error("python result with exit code 1 is not an error")
	}
	want := "exit_code: 1\n--- stdout ---\na\n--- stderr ---\nb\n" +
		"[output truncated; full output saved as outputs/s1/j1.log]\n" +
		"[timed out]\n" +
		"[python interpreter restarted; variables lost]"
	if res.Content != want {
		t.Errorf("Content =\n%q\nwant\n%q", res.Content, want)
	}
}

func TestBashDefaultTimeoutAndSuccess(t *testing.T) {
	t.Parallel()

	sb := &fakeSandbox{exec: proto.Result{Exit: &proto.ExitInfo{Code: 0}, Stdout: "hi\n"}}
	res := invoke(t, "bash", `{"code":"echo hi"}`, withSandbox(sb))
	if sb.lastTimeout != 120 {
		t.Errorf("timeout = %d, want 120", sb.lastTimeout)
	}
	if sb.lastLang != "bash" || sb.lastCode != "echo hi" {
		t.Errorf("exec = %q %q, want bash %q", sb.lastLang, sb.lastCode, "echo hi")
	}
	if res.IsError {
		t.Errorf("bash result with exit code 0 is an error: %q", res.Content)
	}
	want := "exit_code: 0\n--- stdout ---\nhi\n\n--- stderr ---\n"
	if res.Content != want {
		t.Errorf("Content = %q, want %q", res.Content, want)
	}
}

func TestBashTimeoutFloor(t *testing.T) {
	t.Parallel()

	sb := &fakeSandbox{exec: proto.Result{Exit: &proto.ExitInfo{Code: 0}}}
	invoke(t, "bash", `{"code":"true","timeout_sec":-5}`, withSandbox(sb))
	if sb.lastTimeout != 120 {
		t.Errorf("timeout = %d, want 120", sb.lastTimeout)
	}
}

func TestReadFile(t *testing.T) {
	t.Parallel()

	sb := &fakeSandbox{data: []byte("a,b\n")}
	res := invoke(t, "read_file", `{"path":"data/a.csv"}`, withSandbox(sb))
	if res.IsError {
		t.Fatalf("read_file: %s", res.Content)
	}
	if want := "a,b\n"; res.Content != want {
		t.Errorf("Content = %q, want %q", res.Content, want)
	}
	if sb.readPath != "data/a.csv" {
		t.Errorf("read path = %q, want %q", sb.readPath, "data/a.csv")
	}
}

func TestReadFileTruncates(t *testing.T) {
	t.Parallel()

	big := bytes.Repeat([]byte("a"), proto.MaxStreamBytes+10)
	sb := &fakeSandbox{data: big}
	res := invoke(t, "read_file", `{"path":"big.txt"}`, withSandbox(sb))
	if res.IsError {
		t.Fatalf("read_file: %s", res.Content)
	}
	if !strings.HasSuffix(res.Content, "[truncated]") {
		t.Fatalf("Content does not end with [truncated]: %q", res.Content)
	}
	body, _, _ := strings.Cut(res.Content, "\n[truncated]")
	if got, want := len(body), proto.MaxStreamBytes; got != want {
		t.Errorf("truncated body is %d bytes, want %d", got, want)
	}
	if body != string(big[:proto.MaxStreamBytes]) {
		t.Error("truncated body is not the first 32768 bytes")
	}
}

func TestReadFileTruncationKeepsUTF8(t *testing.T) {
	t.Parallel()

	// "é" is two bytes; a cut after its first byte must back off to the
	// preceding rune boundary rather than emit an invalid string.
	big := bytes.Repeat([]byte("é"), proto.MaxStreamBytes/2+1)
	sb := &fakeSandbox{data: big}
	res := invoke(t, "read_file", `{"path":"big.txt"}`, withSandbox(sb))
	body, _, _ := strings.Cut(res.Content, "\n[truncated]")
	if !utf8.ValidString(body) {
		t.Error("truncated body is not valid UTF-8")
	}
	if len(body) > proto.MaxStreamBytes {
		t.Errorf("truncated body is %d bytes, want at most %d", len(body), proto.MaxStreamBytes)
	}
}

func TestWriteFile(t *testing.T) {
	t.Parallel()

	sb := &fakeSandbox{}
	res := invoke(t, "write_file", `{"path":"notes/a.txt","content":"héllo"}`, withSandbox(sb))
	if res.IsError {
		t.Fatalf("write_file: %s", res.Content)
	}
	if want := "wrote 6 bytes to notes/a.txt"; res.Content != want {
		t.Errorf("Content = %q, want %q", res.Content, want)
	}
	if sb.writePath != "notes/a.txt" {
		t.Errorf("write path = %q, want %q", sb.writePath, "notes/a.txt")
	}
	if want := "héllo"; string(sb.writeData) != want {
		t.Errorf("written data = %q, want %q", sb.writeData, want)
	}
}

func TestListFiles(t *testing.T) {
	t.Parallel()

	sb := &fakeSandbox{files: []proto.FileInfo{
		{Path: "data", Size: 96, IsDir: true},
		{Path: "data/a.csv", Size: 4},
	}}
	res := invoke(t, "list_files", `{"path":"data"}`, withSandbox(sb))
	if res.IsError {
		t.Fatalf("list_files: %s", res.Content)
	}
	if want := "data/\t96\ndata/a.csv\t4"; res.Content != want {
		t.Errorf("Content = %q, want %q", res.Content, want)
	}
	if sb.listPath != "data" {
		t.Errorf("list path = %q, want %q", sb.listPath, "data")
	}

	root := invoke(t, "list_files", `{}`, withSandbox(sb))
	if root.IsError {
		t.Fatalf("list_files {}: %s", root.Content)
	}
	if sb.listPath != "" {
		t.Errorf("default list path = %q, want the workspace root (empty)", sb.listPath)
	}
}

func TestExportArtifact(t *testing.T) {
	t.Parallel()

	sb := &fakeSandbox{exportKey: "outputs/s1/chart.png"}
	res := invoke(t, "export_artifact", `{"path":"chart.png"}`, withSandbox(sb))
	if res.IsError {
		t.Fatalf("export_artifact: %s", res.Content)
	}
	if want := "exported as outputs/s1/chart.png\ndownload with: /get chart.png"; res.Content != want {
		t.Errorf("Content = %q, want %q", res.Content, want)
	}
	if sb.exportPath != "chart.png" {
		t.Errorf("export path = %q, want %q", sb.exportPath, "chart.png")
	}
}

func TestSandboxRefusalsAreErrorResults(t *testing.T) {
	t.Parallel()

	const refusalMsg = "sandboxd: path not allowed"
	tests := []struct {
		name   string
		args   string
		setErr func(*fakeSandbox, error)
	}{
		{"read_file", `{"path":"../x"}`, func(sb *fakeSandbox, err error) { sb.readErr = err }},
		{"write_file", `{"path":"../x","content":"x"}`, func(sb *fakeSandbox, err error) { sb.writeErr = err }},
		{"list_files", `{"path":"../x"}`, func(sb *fakeSandbox, err error) { sb.listErr = err }},
		{"export_artifact", `{"path":"../x"}`, func(sb *fakeSandbox, err error) { sb.exportErr = err }},
		{"bash", `{"code":"true"}`, func(sb *fakeSandbox, err error) { sb.execErr = err }},
		{"python", `{"code":"1"}`, func(sb *fakeSandbox, err error) { sb.execErr = err }},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := tools.NewRegistry(tools.SandboxTools()...)
			call := llm.ToolCall{ID: "c1", Name: tc.name, Arguments: json.RawMessage(tc.args)}

			// A refusal is the model's mistake: it must come back as a
			// result the model can read and correct, not as a Go error.
			sb := &fakeSandbox{}
			tc.setErr(sb, &tools.SandboxRefusal{Msg: refusalMsg})
			res, err := r.Invoke(context.Background(), testEnv(withSandbox(sb)), call)
			if err != nil {
				t.Fatalf("refusal returned a Go error: %v", err)
			}
			if !res.IsError {
				t.Errorf("refusal result IsError = false, want true (Content %q)", res.Content)
			}
			if res.Content != refusalMsg {
				t.Errorf("refusal Content = %q, want %q", res.Content, refusalMsg)
			}

			// Anything else is infrastructure and must abort the step.
			infra := errors.New("nats down")
			sb = &fakeSandbox{}
			tc.setErr(sb, infra)
			if _, err := r.Invoke(context.Background(), testEnv(withSandbox(sb)), call); !errors.Is(err, infra) {
				t.Fatalf("infrastructure error = %v, want %v", err, infra)
			}
		})
	}
}

func TestExecFailureResultIsErrorResult(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"bash", "python"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			sb := &fakeSandbox{exec: proto.Result{Error: "sandboxd: exec failed"}}
			res := invoke(t, name, `{"code":"true"}`, withSandbox(sb))
			if !res.IsError {
				t.Errorf("exec failure result IsError = false, want true")
			}
			if want := "sandboxd: exec failed"; res.Content != want {
				t.Errorf("Content = %q, want %q", res.Content, want)
			}
		})
	}
}

func TestSandboxErrorsPropagate(t *testing.T) {
	t.Parallel()

	wantErr := errors.New("node unavailable")
	sb := &fakeSandbox{execErr: wantErr}
	r := tools.NewRegistry(tools.SandboxTools()...)
	_, err := r.Invoke(context.Background(), testEnv(withSandbox(sb)), llm.ToolCall{
		ID:        "c1",
		Name:      "bash",
		Arguments: json.RawMessage(`{"code":"true"}`),
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("Invoke error = %v, want %v", err, wantErr)
	}
}

func TestExecWithoutExitStatusIsInfrastructureError(t *testing.T) {
	t.Parallel()

	sb := &fakeSandbox{}
	r := tools.NewRegistry(tools.SandboxTools()...)
	_, err := r.Invoke(context.Background(), testEnv(withSandbox(sb)), llm.ToolCall{
		ID:        "c1",
		Name:      "bash",
		Arguments: json.RawMessage(`{"code":"true"}`),
	})
	if err == nil {
		t.Fatal("Invoke error = nil, want a protocol error for a result without an exit status")
	}
}

// fakeSandbox is an in-memory tools.Sandbox that records what it was asked to
// do and returns canned results.
type fakeSandbox struct {
	exec        proto.Result
	execErr     error
	lastLang    string
	lastCode    string
	lastTimeout int

	data     []byte
	readPath string
	readErr  error

	files    []proto.FileInfo
	listPath string
	listErr  error

	writePath string
	writeData []byte
	writeErr  error
	writes    map[string][]byte

	exportPath string
	exportKey  string
	exportErr  error
}

func (s *fakeSandbox) Exec(_ context.Context, lang, code string, timeoutSec int) (proto.Result, error) {
	s.lastLang, s.lastCode, s.lastTimeout = lang, code, timeoutSec
	return s.exec, s.execErr
}

func (s *fakeSandbox) WriteFile(_ context.Context, path string, data []byte) error {
	s.writePath, s.writeData = path, data
	if s.writes == nil {
		s.writes = map[string][]byte{}
	}
	s.writes[path] = data
	return s.writeErr
}

func (s *fakeSandbox) ReadFile(_ context.Context, path string) ([]byte, error) {
	s.readPath = path
	return s.data, s.readErr
}

func (s *fakeSandbox) List(_ context.Context, path string) ([]proto.FileInfo, error) {
	s.listPath = path
	return s.files, s.listErr
}

func (s *fakeSandbox) Export(_ context.Context, path string) (string, error) {
	s.exportPath = path
	return s.exportKey, s.exportErr
}

// TestExecRejectsWrongArguments pins the live bug where a model sent
// {"command": ...} to bash: the unknown field was ignored, an empty script ran
// and "exit 0" with no output made the model believe output was suppressed.
// Unknown fields and a missing script are refused, naming the right field,
// and nothing runs.
func TestExecRejectsWrongArguments(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ tool, args, want string }{
		{"bash", `{"command":"echo hi"}`, `unknown field "command"`},
		{"bash", `{"command":"echo hi"}`, `"code"`},
		{"python", `{"script":"print(1)"}`, `unknown field "script"`},
		{"bash", `{}`, `"code" is required`},
		{"bash", `{"code":"   "}`, `"code" is required`},
	} {
		sb := &fakeSandbox{exec: proto.Result{Exit: &proto.ExitInfo{Code: 0}}}
		res := invoke(t, tc.tool, tc.args, withSandbox(sb))
		if !res.IsError || !strings.Contains(res.Content, tc.want) {
			t.Errorf("%s %s: result = %q (error %v), want an error containing %q", tc.tool, tc.args, res.Content, res.IsError, tc.want)
		}
		if sb.lastLang != "" {
			t.Errorf("%s %s: ran %q although the arguments were wrong", tc.tool, tc.args, sb.lastCode)
		}
	}
}
