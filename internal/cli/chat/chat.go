// Package chat is the interactive client behind `artctl chat`: it reads one
// user turn at a time, sends it through the public API, and streams the run's
// events through internal/cli/render while they arrive.
//
// The package exists separately from cmd/artctl so the REPL is testable without
// a terminal: input and output are io.Reader and io.Writer, and the two Connect
// clients are interfaces a test can fake over httptest.
//
// Invariants. A session and tenant ID that reach the API are validated with
// natsx.ValidID first, because both become Restate keys. Rendering is delegated
// to render, so no event payload is printed through an error. A cancelled
// context is a viewer leaving, not a failed run: the REPL prints that it stopped
// watching, offers to cancel the run, and returns to the prompt; the run
// continues on the server. The model a user chooses with /model is checked
// against the API's allowlist before it is sent, so a typo cannot start a run
// that the gateway then refuses.
package chat

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	v1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/cli/render"
	"github.com/laenenai/agent-runtime/internal/natsx"
)

const (
	// maxPendingBytes caps the total size of files attached to one message. It
	// matches the gateway's DefaultMaxDevFileBytes, so the CLI refuses locally
	// instead of uploading and being rejected after the fact.
	maxPendingBytes = 10 << 20
	// maxLineBytes bounds one pasted message.
	maxLineBytes = 1 << 20
	// prompt is written before every input line.
	prompt = "you> "
)

// Config configures one chat client.
type Config struct {
	// API is the gateway base URL, shown when it cannot be reached.
	API string
	// Tenant and User become the X-Tenant and X-User development headers.
	Tenant, User string
	// Session is the conversation to continue; empty starts a fresh one.
	Session string
	// Verbose shows tool arguments and live sandbox output.
	Verbose bool
	// Color adds ANSI attributes to rendered output.
	Color bool
}

// attachment is one file waiting for the next message.
type attachment struct {
	name    string
	content []byte
}

// repl holds the state one Run shares across turns.
type repl struct {
	cfg      Config
	sessions v1connect.SessionServiceClient
	runs     v1connect.RunServiceClient
	pending  []attachment
	bytes    int
	// sc is the same scanner the loop reads commands from, so the Ctrl+C
	// question and the next command cannot both claim a line.
	sc *bufio.Scanner
	// model is the choice for the following messages; empty means the API's
	// default.
	model string
	// runID and runActive name the run whose watch ended without a terminal
	// event, which is what /cancel can still stop.
	runID     string
	runActive bool
}

// Run is the chat REPL. It reads lines from in and writes the prompt, rendered
// events and diagnostics to out until /quit or EOF.
func Run(
	ctx context.Context,
	cfg Config,
	in io.Reader,
	out io.Writer,
	sessions v1connect.SessionServiceClient,
	runs v1connect.RunServiceClient,
) error {
	if sessions == nil || runs == nil {
		return errors.New("chat: missing API client")
	}
	if cfg.API == "" {
		cfg.API = "http://localhost:8088"
	}
	if !natsx.ValidID(cfg.Tenant) {
		return fmt.Errorf("chat: tenant: %w", natsx.ErrInvalidID)
	}

	if cfg.Session == "" {
		id, err := newSessionID()
		if err != nil {
			return err
		}
		cfg.Session = id
		writef(out, "session %s\n", cfg.Session)
	} else if !natsx.ValidID(cfg.Session) {
		return fmt.Errorf("chat: session id: %w", natsx.ErrInvalidID)
	}

	r := &repl{cfg: cfg, sessions: sessions, runs: runs}
	return r.loop(ctx, in, out)
}

// loop reads and dispatches one line at a time.
func (r *repl) loop(ctx context.Context, in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), maxLineBytes)
	r.sc = sc
	for {
		writef(out, "%s", prompt)
		if !sc.Scan() {
			// Leave the terminal on a fresh line after EOF.
			writef(out, "\n")
			if err := sc.Err(); err != nil {
				return fmt.Errorf("chat: read input: %w", err)
			}
			return nil
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "/") {
			quit, err := r.command(ctx, line, out)
			if err != nil {
				return err
			}
			if quit {
				return nil
			}
			continue
		}
		r.send(ctx, line, out)
	}
}

// command handles one slash command. It reports whether the REPL should exit.
func (r *repl) command(ctx context.Context, line string, out io.Writer) (bool, error) {
	cmd, arg, _ := strings.Cut(line, " ")
	arg = strings.TrimSpace(arg)
	switch cmd {
	case "/quit", "/exit":
		return true, nil
	case "/help":
		writef(out, "%s", help)
	case "/session":
		writef(out, "session %s\n", r.cfg.Session)
	case "/new":
		id, err := newSessionID()
		if err != nil {
			return false, err
		}
		r.cfg.Session = id
		r.pending = nil
		r.bytes = 0
		writef(out, "new session %s\n", id)
	case "/verbose":
		r.cfg.Verbose = !r.cfg.Verbose
		if r.cfg.Verbose {
			writef(out, "verbose on\n")
		} else {
			writef(out, "verbose off\n")
		}
	case "/models":
		r.printModels(ctx, out)
	case "/model":
		if arg == "" {
			writef(out, "usage: /model <name>\n")
			break
		}
		r.setModel(ctx, arg, out)
	case "/cancel":
		r.cancelCurrent(ctx, out)
	case "/attach":
		if arg == "" {
			writef(out, "usage: /attach <path>\n")
			break
		}
		r.attach(arg, out)
	default:
		writef(out, "unknown command %s — try /help\n", cmd)
	}
	return false, nil
}

// help lists the commands.
const help = `commands:
  /attach <path>  attach a local file to the next message
  /model <name>   choose the model for the following messages
  /models         list the allowed models
  /cancel         cancel the run whose watch you stopped
  /new            start a new session
  /session        print the current session
  /verbose        show tool arguments and live sandbox output
  /help           this list
  /quit           leave
`

// printModels lists the allowlist and marks the model the next message uses.
func (r *repl) printModels(ctx context.Context, out io.Writer) {
	models, err := r.listModels(ctx)
	if err != nil {
		writef(out, "  ✗ %s\n", r.errorLine(err))
		return
	}
	current := r.model
	if current == "" {
		current = models.GetDefaultModel()
	}
	writef(out, "models (current: %s):\n", current)
	if len(models.GetModels()) == 0 {
		writef(out, "  (none configured)\n")
		return
	}
	for _, m := range models.GetModels() {
		mark := "  "
		if m == current {
			mark = "* "
		}
		writef(out, "%s%s\n", mark, m)
	}
}

// setModel chooses the model for the following messages. The API's list is the
// authority, so a name it does not know is refused here rather than by a failed
// run.
func (r *repl) setModel(ctx context.Context, name string, out io.Writer) {
	models, err := r.listModels(ctx)
	if err != nil {
		writef(out, "  ✗ %s\n", r.errorLine(err))
		return
	}
	if !slices.Contains(models.GetModels(), name) {
		allowed := "(none configured)"
		if len(models.GetModels()) > 0 {
			allowed = strings.Join(models.GetModels(), ", ")
		}
		writef(out, "  ✗ unknown model %q; allowed: %s\n", name, allowed)
		return
	}
	r.model = name
	writef(out, "model %s\n", name)
}

// listModels asks the API for the allowlist. It is detached from a cancelled
// viewer context: the prompt still works after Ctrl+C.
func (r *repl) listModels(ctx context.Context) (*v1.ListModelsResponse, error) {
	req := connect.NewRequest(&v1.ListModelsRequest{})
	r.setHeaders(req)
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	res, err := r.sessions.ListModels(cctx, req)
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// cancelCurrent cancels the run whose watch ended without a terminal event.
func (r *repl) cancelCurrent(ctx context.Context, out io.Writer) {
	if !r.runActive || r.runID == "" {
		writef(out, "no run to cancel\n")
		return
	}
	r.cancelRun(ctx, r.runID, out)
}

// cancelRun asks the API to stop one run. It runs detached from the viewer's
// context: the point of cancelling is that the viewer already gave up.
func (r *repl) cancelRun(ctx context.Context, runID string, out io.Writer) {
	req := connect.NewRequest(&v1.CancelRunRequest{RunId: runID})
	r.setHeaders(req)
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if _, err := r.runs.CancelRun(cctx, req); err != nil {
		writef(out, "  ✗ %s\n", r.errorLine(err))
		return
	}
	r.runActive = false
	writef(out, "cancel requested for run %s\n", runID)
}

// attach reads one local file into the next message's upload set.
func (r *repl) attach(path string, out io.Writer) {
	// #nosec G304 -- the path is the local file the user asked to attach.
	data, err := os.ReadFile(path)
	if err != nil {
		writef(out, "  ✗ %v\n", err)
		return
	}
	name := filepath.Base(path)
	if name == "" || name == "." || name == string(filepath.Separator) {
		writef(out, "  ✗ cannot attach %q: not a file\n", path)
		return
	}
	if r.bytes+len(data) > maxPendingBytes {
		writef(out, "  ✗ attachments exceed %s\n", formatBytes(maxPendingBytes))
		return
	}
	r.pending = append(r.pending, attachment{name: name, content: data})
	r.bytes += len(data)
	writef(out, "attached %s (%s)\n", name, formatBytes(len(data)))
}

// send starts one run and streams it through the renderer.
func (r *repl) send(ctx context.Context, text string, out io.Writer) {
	req := connect.NewRequest(&v1.SendMessageRequest{
		SessionId: r.cfg.Session,
		Message:   text,
		Model:     r.model,
		DevFiles:  r.devFiles(),
	})
	r.setHeaders(req)

	runCtx, cancel := r.turnContext(ctx)
	defer cancel()

	res, err := r.sessions.SendMessage(runCtx, req)
	if err != nil {
		if runCtx.Err() != nil {
			stopped(out)
			return
		}
		writef(out, "  ✗ %s\n", r.errorLine(err))
		return
	}
	r.pending = nil
	r.bytes = 0

	runID := res.Msg.GetRunId()
	if !natsx.ValidID(runID) {
		writef(out, "  ✗ the API returned an invalid run ID\n")
		return
	}
	r.runID = runID
	r.runActive = true

	watch := connect.NewRequest(&v1.WatchRunRequest{RunId: runID})
	r.setHeaders(watch)
	stream, err := r.runs.WatchRun(runCtx, watch)
	if err != nil {
		if runCtx.Err() != nil {
			r.afterInterrupt(ctx, runID, out)
			return
		}
		writef(out, "  ✗ %s\n", r.errorLine(err))
		r.runActive = false
		return
	}
	defer func() { _ = stream.Close() }()

	rd := render.New(out, render.Options{Color: r.cfg.Color, Verbose: r.cfg.Verbose})
	for stream.Receive() {
		e := stream.Msg()
		rd.Event(e)
		if terminalEvent(e) {
			r.runActive = false
		}
	}
	if err := stream.Err(); err != nil {
		if runCtx.Err() != nil {
			r.afterInterrupt(ctx, runID, out)
			return
		}
		writef(out, "  ✗ %s\n", r.errorLine(err))
		r.runActive = false
	}
}

// afterInterrupt tells the user the watch ended but the run did not, then
// offers to cancel it. Answering no leaves the run watchable by its ID.
func (r *repl) afterInterrupt(ctx context.Context, runID string, out io.Writer) {
	stopped(out)
	if !r.runActive {
		return
	}
	if !r.confirm(out, "cancel the run? [y/N] ") {
		return
	}
	r.cancelRun(ctx, runID, out)
}

// confirm asks one yes/no question on the same input the commands come from.
// Anything that is not yes, including end of input, is no.
func (r *repl) confirm(out io.Writer, question string) bool {
	writef(out, "%s", question)
	if r.sc == nil || !r.sc.Scan() {
		writef(out, "\n")
		return false
	}
	answer := strings.ToLower(strings.TrimSpace(r.sc.Text()))
	return answer == "y" || answer == "yes"
}

// terminalEvent reports whether e ends a run's event stream, so there is
// nothing left to cancel.
func terminalEvent(e *v1.RunEvent) bool {
	return e.GetType() == "RUN_FINISHED" || e.GetType() == "RUN_ERROR"
}

// stopped tells the user the watch ended but the run did not: it is still
// executing on the server, and can be watched again by its run ID.
func stopped(out io.Writer) {
	writef(out, "\n  (stopped watching; the run continues on the server)\n")
}

// turnContext derives the context for one run.
//
// The first Ctrl+C cancels the process context. Later turns then run detached
// from it, because the signal has already been consumed and the run they start
// is still watchable; a second Ctrl+C terminates the process through the
// default handler. Without this a single interrupt would make the rest of the
// session unusable.
func (r *repl) turnContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx.Err() != nil {
		return context.WithCancel(context.WithoutCancel(ctx))
	}
	return context.WithCancel(ctx)
}

// setHeaders attaches the development identity to one request.
func (r *repl) setHeaders[T any](req *connect.Request[T]) {
	req.Header().Set("X-Tenant", r.cfg.Tenant)
	req.Header().Set("X-User", r.cfg.User)
}

// devFiles converts the pending attachments to the wire type.
func (r *repl) devFiles() []*v1.DevFile {
	if len(r.pending) == 0 {
		return nil
	}
	files := make([]*v1.DevFile, len(r.pending))
	for i, a := range r.pending {
		files[i] = &v1.DevFile{Name: a.name, Content: a.content}
	}
	return files
}

// errorLine maps an API failure onto what the user can act on. The gateway's
// error body is not forwarded for the mapped cases; for anything else the
// Connect message is already a safe description.
func (r *repl) errorLine(err error) string {
	switch connect.CodeOf(err) {
	case connect.CodeFailedPrecondition:
		return "a run is still in progress in this session — wait or /new"
	case connect.CodeUnauthenticated:
		return "the API rejected the dev headers — is apigw running with DEV_AUTH=true?"
	case connect.CodeUnavailable:
		return "cannot reach " + r.cfg.API + " — is mise run dev running?"
	default:
		return err.Error()
	}
}

// newSessionID returns a fresh session ID: "s-" and six random hex digits.
func newSessionID() (string, error) {
	var b [3]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("chat: session id: %w", err)
	}
	return "s-" + hex.EncodeToString(b[:]), nil
}

// writef writes to the terminal. A failed write has no recovery path here, and
// the error is not the message's content.
func writef(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...)
}

// formatBytes is a short human size for an attachment message.
func formatBytes(n int) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	}
}
