// Package chat is the interactive client behind `artctl chat`: it reads one
// user turn at a time, sends it through the public API, and streams the run's
// events through internal/cli/render while they arrive.
//
// artctl is the reference app of the Go SDK (sdk/go): the chat makes every
// gateway call through sdk/go/client and takes digests and action hashes from
// sdk/go/core. It has two layers. app.go is the client layer, the App
// interface and its dev-stack implementation; chat.go is the UI layer, a line
// REPL that reaches the gateway only through App, so another UI can replace it
// without touching an SDK call.
//
// The package exists separately from cmd/artctl so the REPL is testable without
// a terminal: input and output are io.Reader and io.Writer, and the SDK client
// can be pointed at a fake over httptest.
//
// Invariants. A thread and tenant ID that reach the API are validated with
// natsx.ValidID first, because both become Restate keys. The chat speaks the
// app protocol as the dev app: every call carries an object the dev issuer
// signed for that one call (a message token for SendMessage, a watch token for
// WatchRun, an approval command for Approve, a control command for cancel and
// end), fetched fresh because the gateway records each jti and refuses a
// replay. ListModels needs no signed object on loopback in development. Every
// message carries an output grant because the grant is the only way an app
// thread's exports leave the runtime: /get fetches an
// export from the dev app's storage and decrypts it with the grant's age
// identity, which lives only in this process. Tokens, links and identities are
// credentials and are never printed. Rendering is delegated to render, so no event
// payload is printed through an error. A cancelled context is a viewer leaving,
// not a failed run: the REPL prints that it stopped watching, offers to cancel
// the run, and returns to the prompt; the run continues on the server. The model
// a user chooses with /model is checked against the API's allowlist before it is
// sent, so a typo cannot start a run that the gateway then refuses.
package chat

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"filippo.io/age"

	"github.com/laenenai/agent-runtime/internal/cli/render"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/sdk/go/client"
	threadsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/threads/v1"
	runtimev1 "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/v1"
)

const (
	// maxPendingBytes caps the total size of files attached to one message. It
	// matches the gateway's DefaultMaxDevFileBytes, so the CLI refuses locally
	// instead of uploading and being rejected after the fact.
	maxPendingBytes = 200 << 20
	// maxLineBytes bounds one pasted message.
	maxLineBytes = 1 << 20
	// prompt is written before every input line.
	prompt = "you> "
)

// Config configures one chat client.
type Config struct {
	// API is the gateway base URL, shown when it cannot be reached.
	API string
	// Issuer is the dev issuer that signs this client's app objects; the
	// gateway verifies them against the same issuer's JWKS.
	Issuer string
	// Tenant, User and Space are the identity its signed objects carry. The
	// gateway takes every one of them from the token, never from a header.
	Tenant, User, Space string
	// Thread is the conversation to continue; empty starts a fresh one.
	Thread string
	// Verbose shows tool arguments and live sandbox output.
	Verbose bool
	// Color adds ANSI attributes to rendered output.
	Color bool
	// Yes approves every write tool without asking. It is for scripted runs,
	// where there is no person to answer. It does not approve a destructive
	// action unless YesDestructive is also set.
	Yes bool
	// YesDestructive lets a scripted run type the phrase for a destructive
	// action without a person.
	YesDestructive bool
	// InputURLs makes /attach upload the file to the dev issuer's storage and
	// send the presigned link it returns as an InputFile, instead of sending
	// the content inline as a DevFile.
	InputURLs bool
}

// attachment is one file waiting for the next message: inline content, or a
// link the gateway fetches. A link is a bearer credential and is never
// printed.
type attachment struct {
	name    string
	content []byte
	link    *runtimev1.InputFile
}

// storedMessage is one item of the caller-held conversation as it is saved on
// disk. The field names are the AG-UI ones the runtime answers with, so a
// message from RUN_FINISHED round-trips as the next request unchanged.
type storedMessage struct {
	ID         string           `json:"id"`
	Role       string           `json:"role"`
	Content    string           `json:"content,omitempty"`
	ToolCalls  []storedToolCall `json:"toolCalls,omitempty"`
	ToolCallID string           `json:"toolCallId,omitempty"`
	Label      string           `json:"label,omitempty"`
}

// storedToolCall is one tool invocation an assistant message requested.
// Arguments is the model's JSON text, kept opaque: it is untrusted and the
// runtime validates it.
type storedToolCall struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Arguments string `json:"arguments,omitempty"`
}

// repl holds the state one Run shares across turns.
type repl struct {
	cfg Config
	// app is the client layer: every gateway call goes through it.
	app App
	// settingsVersion is the version the thread's message tokens name. A new
	// thread gets it from CreateThread; an existing thread starts at 1.
	settingsVersion uint64
	pending         []attachment
	bytes           int
	// sc is the same scanner the loop reads commands from, so the Ctrl+C
	// question and the next command cannot both claim a line.
	sc *bufio.Scanner
	// model is the choice for the following messages; empty means the API's
	// default.
	model string
	// runID and runActive name the run whose watch ended without a terminal
	// event, which is what /cancel can still stop. runMJTI is the jti of the
	// message token that started it: approvals and cancels name the run by it.
	runID     string
	runMJTI   string
	runActive bool
	// timeout is the requester's sandbox idle timeout for the following
	// messages; zero means the server's default.
	timeout time.Duration
	// history is the conversation this thread owns. It is sent with every
	// message and saved on disk after each turn.
	history []storedMessage
	// exports are the files this session's runs delivered through their
	// output grants, oldest first. Each keeps the age identity of its grant,
	// which is never printed or saved.
	exports []export
}

// export is one file a run reported as delivered to the app's storage.
type export struct {
	thread, run string
	name, key   string
	size        int64
	sha256      string
	identity    string
}

// deliveredArtifact is one entry of the artifacts a run reports, in the
// artifact.exported event and in RUN_FINISHED.
type deliveredArtifact struct {
	Name   string `json:"name"`
	Key    string `json:"key"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// recordExports keeps the exports e reports for the run, with the identity of
// the grant the run's message carried. A key already known is not added
// twice: the live event and RUN_FINISHED report the same files.
func (r *repl) recordExports(runID, identity string, e *runtimev1.RunEvent) {
	if e.GetType() != string(events.Custom) && e.GetType() != string(events.RunFinished) {
		return
	}
	var p struct {
		Name      string              `json:"name"`
		Artifacts []deliveredArtifact `json:"artifacts"`
	}
	if json.Unmarshal([]byte(e.GetPayloadJson()), &p) != nil {
		return
	}
	if e.GetType() == string(events.Custom) && p.Name != "artifact.exported" {
		return
	}
	for _, a := range p.Artifacts {
		if a.Key == "" || !validInputName(a.Name) || slices.ContainsFunc(r.exports, func(x export) bool { return x.key == a.Key }) {
			continue
		}
		r.exports = append(r.exports, export{
			thread: r.cfg.Thread, run: runID,
			name: a.Name, key: a.Key, size: a.Size, sha256: a.SHA256,
			identity: identity,
		})
	}
}

// findExport returns the newest export of this thread named like remote,
// limited to runID when one is given.
func (r *repl) findExport(remote, runID string) (export, bool) {
	name := path.Base(remote)
	for i := len(r.exports) - 1; i >= 0; i-- {
		x := r.exports[i]
		if x.thread == r.cfg.Thread && x.name == name && (runID == "" || x.run == runID) {
			return x, true
		}
	}
	return export{}, false
}

// Run is the chat REPL. It reads lines from in and writes the prompt, rendered
// events and diagnostics to out until /quit or EOF.
func Run(
	ctx context.Context,
	cfg Config,
	in io.Reader,
	out io.Writer,
	clients Clients,
) error {
	if cfg.API == "" {
		cfg.API = "http://localhost:8088"
	}
	if cfg.Issuer == "" {
		cfg.Issuer = "http://127.0.0.1:18095"
	}
	if u, err := url.Parse(cfg.Issuer); err != nil || u.Host == "" ||
		(u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("chat: the token issuer must be an http or https URL")
	}
	if !natsx.ValidID(cfg.Tenant) {
		return fmt.Errorf("chat: tenant: %w", natsx.ErrInvalidID)
	}
	if !natsx.ValidID(cfg.Space) {
		return fmt.Errorf("chat: space: %w", natsx.ErrInvalidID)
	}
	if !natsx.ValidID(cfg.User) {
		return fmt.Errorf("chat: user: %w", natsx.ErrInvalidID)
	}

	newThread := cfg.Thread == ""
	if newThread {
		id, err := newThreadID()
		if err != nil {
			return err
		}
		cfg.Thread = id
		writef(out, "thread %s\n", cfg.Thread)
	} else if !natsx.ValidID(cfg.Thread) {
		return fmt.Errorf("chat: thread id: %w", natsx.ErrInvalidID)
	}

	app, err := NewDevApp(cfg, clients)
	if err != nil {
		return err
	}
	r := &repl{
		cfg:             cfg,
		app:             app,
		settingsVersion: 1,
	}
	if newThread {
		// App creates the thread before it sends anything. The dev issuer
		// signs the settings document the runtime's CreateThread verifies.
		if err := r.createThread(ctx); err != nil {
			return err
		}
	}
	if err := r.loadHistory(); err != nil {
		writef(out, "  ! %v\n", err)
	}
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
	case "/thread":
		if arg == "" {
			writef(out, "thread %s\n", r.cfg.Thread)
			break
		}
		r.resumeThread(arg, out)
	case "/new":
		id, err := newThreadID()
		if err != nil {
			return false, err
		}
		r.cfg.Thread = id
		r.history = nil
		r.pending = nil
		r.bytes = 0
		r.settingsVersion = 1
		if err := r.createThread(ctx); err != nil {
			writef(out, "  ✗ %s\n", r.errorLine(err))
			break
		}
		writef(out, "new thread %s\n", id)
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
	case "/timeout":
		if arg == "" {
			writef(out, "usage: /timeout <duration> (e.g. 45m)\n")
			break
		}
		d, err := time.ParseDuration(arg)
		if err != nil || d <= 0 {
			writef(out, "  ✗ invalid duration %q\n", arg)
			break
		}
		r.timeout = d
		writef(out, "sandbox idle timeout %s\n", d)
	case "/get", "/get!":
		r.getArtifact(ctx, arg, cmd == "/get!", out)
	case "/end":
		r.endThread(ctx, out)
	case "/attach":
		if arg == "" {
			writef(out, "usage: /attach <path>\n")
			break
		}
		if r.cfg.InputURLs {
			r.attachLink(ctx, arg, out)
			break
		}
		r.attach(arg, out)
	case "/attach-url":
		r.attachURL(arg, out)
	default:
		writef(out, "unknown command %s — try /help\n", cmd)
	}
	return false, nil
}

// resumeThread switches to a saved conversation. The ID becomes a Restate key
// and a file name, so it is validated before either use.
func (r *repl) resumeThread(id string, out io.Writer) {
	if !natsx.ValidID(id) {
		writef(out, "  ✗ thread id: %v\n", natsx.ErrInvalidID)
		return
	}
	r.cfg.Thread = id
	r.history = nil
	r.pending = nil
	r.bytes = 0
	r.settingsVersion = 1
	if err := r.loadHistory(); err != nil {
		writef(out, "  ! %v\n", err)
		return
	}
	writef(out, "thread %s\n", id)
}

// help lists the commands.
const help = `commands:
  /attach <path>        attach a local file to the next message
  /attach-url <url> [name] [sha256:<hex>]  attach a presigned link the API fetches
  /model <name>         choose the model for the following messages
  /models               list the allowed models
  /timeout <duration>   set the sandbox idle timeout (e.g. 45m)
  /get [run]            list exports from the last run, or a remembered run
  /get <name|run/name> [local]  (quote names with spaces)  fetch an export; /get! overwrites
  /cancel               cancel the run whose watch you stopped
  /end                  end this thread (it takes no more messages)
  /new                  start a new thread
  /thread [id]          print the current thread, or resume a saved one
  /verbose              show tool arguments and live sandbox output
  /help                 this list
  /quit                 leave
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
	if models.GetCatalogStale() {
		writef(out, "  (the catalog is stale; availability is unknown)\n")
	}
	if len(models.GetModels()) == 0 {
		writef(out, "  (none configured)\n")
		return
	}
	for _, m := range models.GetModels() {
		mark := "  "
		if m.GetName() == current {
			mark = "* "
		}
		note := ""
		if !m.GetAvailable() && !models.GetCatalogStale() {
			note = " (unavailable)"
		}
		writef(out, "%s%s%s\n", mark, m.GetName(), note)
	}
}

// modelNames returns the catalog's model names in its order.
func modelNames(models *threadsv1.ListModelsResponse) []string {
	names := make([]string, 0, len(models.GetModels()))
	for _, m := range models.GetModels() {
		names = append(names, m.GetName())
	}
	return names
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
	names := modelNames(models)
	if !slices.Contains(names, name) {
		allowed := "(none configured)"
		if len(names) > 0 {
			allowed = strings.Join(names, ", ")
		}
		writef(out, "  ✗ unknown model %q; allowed: %s\n", name, allowed)
		return
	}
	r.model = name
	writef(out, "model %s\n", name)
}

// listModels asks the API for the deployment's model catalog through the app
// protocol. It is detached from a cancelled viewer context: the prompt still
// works after Ctrl+C.
func (r *repl) listModels(ctx context.Context) (*threadsv1.ListModelsResponse, error) {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return r.app.ListModels(cctx)
}

// cancelCurrent cancels the run whose watch ended without a terminal event.
func (r *repl) cancelCurrent(ctx context.Context, out io.Writer) {
	if !r.runActive || r.runID == "" {
		writef(out, "no run to cancel\n")
		return
	}
	r.cancelRun(ctx, r.runID, out)
}

// cancelRun asks the API to stop one run with an app-signed cancel_run
// command (README §10a), which names the run by its thread and mjti. It runs
// detached from the viewer's context: the point of cancelling is that the
// viewer already gave up.
func (r *repl) cancelRun(ctx context.Context, runID string, out io.Writer) {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if r.runMJTI == "" {
		writef(out, "  ✗ the run's message token is not known; cannot cancel run %s\n", runID)
		return
	}
	result, err := r.app.Control(cctx, r.cfg.Thread, "cancel_run", r.runMJTI)
	if err != nil {
		writef(out, "  ✗ %s\n", r.errorLine(err))
		return
	}
	r.runActive = false
	if result == runtimev1.ApplyAppControlResponse_RESULT_STALE {
		writef(out, "run %s had already ended\n", runID)
		return
	}
	writef(out, "cancel requested for run %s\n", runID)
}

// getArtifact lists a run's exports, or downloads one exported file. A
// download arg is "<path>" or "<run>/<path>", optionally followed by a local
// path. force overwrites an existing local file; without it the command
// refuses.
func (r *repl) getArtifact(ctx context.Context, arg string, force bool, out io.Writer) {
	fields, ok := splitQuoted(arg)
	if !ok || len(fields) > 2 {
		writef(out, "usage: /get [run] | /get <path> [local-path] (or /get! to overwrite)\n")
		return
	}
	if len(fields) == 0 {
		r.listExports(r.runID, out)
		return
	}
	if len(fields) == 1 && isRunID(fields[0]) {
		r.listExports(fields[0], out)
		return
	}
	remote, runID := splitArtifactArg(fields[0])
	local := "./" + path.Base(remote)
	if len(fields) == 2 {
		local = fields[1]
	}

	if !force {
		if _, err := os.Stat(local); err == nil {
			writef(out, "  ✗ %s exists; use /get! to overwrite\n", local)
			return
		}
	}

	x, found := r.findExport(remote, runID)
	if !found {
		writef(out, "  ✗ no export named %q in this session; /get fetches what this session's runs delivered to the app's storage\n", path.Base(remote))
		return
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
	defer cancel()
	body, err := r.app.FetchExport(cctx, x.thread, x.key)
	if err != nil {
		writef(out, "  ✗ %s\n", r.errorLine(err))
		return
	}
	defer func() { _ = body.Close() }()
	r.saveExport(body, x, local, force, out)
}

// listExports prints the artifacts one run of the current thread reported.
// Empty runID means no run has been started in this session.
func (r *repl) listExports(runID string, out io.Writer) {
	listed := false
	for _, x := range r.exports {
		if x.thread != r.cfg.Thread || x.run != runID {
			continue
		}
		if !listed {
			writef(out, "exports for run %s:\n", runID)
			listed = true
		}
		digest := "unknown"
		if isSHA256Hex(x.sha256) {
			digest = x.sha256[:12]
		}
		writef(out, "  %s (%s, sha256:%s)\n", x.name, formatBytes(int(x.size)), digest)
	}
	if listed {
		return
	}
	if runID == "" {
		writef(out, "no exports: no run has been started in this session\n")
		return
	}
	writef(out, "no exports remembered for run %s\n", runID)
}

// ageHeader is the first line of every age file (age-encryption.org/v1).
const ageHeader = "age-encryption.org/v1\n"

// maxExportOverhead bounds age's framing around an export's plaintext: the
// header, and 16 bytes per 64 KiB chunk.
const maxExportOverhead = 64 << 10

// saveExport spools a download, decrypts it with the grant's identity when it
// is age ciphertext, checks the plaintext against the size and sha256 the run
// reported, and only then moves it into place. The plaintext never appears in
// an error; only the local path the user chose does.
func (r *repl) saveExport(body io.Reader, x export, local string, force bool, out io.Writer) {
	dir := filepath.Dir(local)
	spool, err := os.CreateTemp(dir, ".export-*")
	if err != nil {
		writef(out, "  ✗ %v\n", err)
		return
	}
	spoolName := spool.Name()
	defer func() { _ = os.Remove(spoolName) }()
	limit := x.size + x.size/1024 + maxExportOverhead
	n, err := io.Copy(spool, io.LimitReader(body, limit+1))
	if cerr := spool.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		writef(out, "  ✗ download %s: %v\n", x.name, err)
		return
	}
	if n > limit {
		writef(out, "  ✗ the stored export is larger than the run reported\n")
		return
	}

	src, err := os.Open(spoolName) // #nosec G304 -- a temp file this function created.
	if err != nil {
		writef(out, "  ✗ %v\n", err)
		return
	}
	defer func() { _ = src.Close() }()
	var plaintext io.Reader = src
	head := make([]byte, len(ageHeader))
	if m, _ := io.ReadFull(src, head); m == len(head) && string(head) == ageHeader {
		if _, err := src.Seek(0, io.SeekStart); err != nil {
			writef(out, "  ✗ %v\n", err)
			return
		}
		identities, err := age.ParseIdentities(strings.NewReader(x.identity))
		if err != nil {
			writef(out, "  ✗ the export is encrypted and this session holds no valid key for it\n")
			return
		}
		if plaintext, err = age.Decrypt(src, identities...); err != nil {
			writef(out, "  ✗ the export cannot be decrypted with the grant's key\n")
			return
		}
	} else if _, err := src.Seek(0, io.SeekStart); err != nil {
		writef(out, "  ✗ %v\n", err)
		return
	}

	dest, err := os.CreateTemp(dir, ".export-*")
	if err != nil {
		writef(out, "  ✗ %v\n", err)
		return
	}
	destName := dest.Name()
	defer func() { _ = os.Remove(destName) }()
	sum := sha256.New()
	written, err := io.Copy(io.MultiWriter(dest, sum), io.LimitReader(plaintext, x.size+1))
	if cerr := dest.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		writef(out, "  ✗ the export cannot be decrypted with the grant's key\n")
		return
	}
	if written != x.size || (x.sha256 != "" && hex.EncodeToString(sum.Sum(nil)) != x.sha256) {
		writef(out, "  ✗ the export does not match the size and sha256 the run reported\n")
		return
	}
	if !force {
		if _, err := os.Stat(local); err == nil {
			writef(out, "  ✗ %s exists; use /get! to overwrite\n", local)
			return
		}
	}
	if err := os.Chmod(destName, 0o600); err != nil {
		writef(out, "  ✗ %v\n", err)
		return
	}
	if err := os.Rename(destName, local); err != nil {
		writef(out, "  ✗ %v\n", err)
		return
	}
	writef(out, "saved %s (%s)\n", local, formatBytes(int(written)))
}

// splitArtifactArg separates an optional "<run>/" prefix from the workspace// path. A run ID is the 32-hex identifier Send produced, which no ordinary
// first path segment looks like.
// splitQuoted splits a command argument on spaces, keeping text inside double
// or single quotes together, so file names with spaces can be named. ok is
// false for an unterminated quote.
func splitQuoted(arg string) (fields []string, ok bool) {
	var cur strings.Builder
	var quote rune
	inField := false
	for _, r := range arg {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			cur.WriteRune(r)
		case r == '"' || r == '\'':
			quote, inField = r, true
		case r == ' ' || r == '\t':
			if inField {
				fields = append(fields, cur.String())
				cur.Reset()
				inField = false
			}
		default:
			cur.WriteRune(r)
			inField = true
		}
	}
	if quote != 0 {
		return nil, false
	}
	if inField {
		fields = append(fields, cur.String())
	}
	return fields, true
}

func splitArtifactArg(arg string) (path, runID string) {
	first, rest, ok := strings.Cut(arg, "/")
	if !ok || !isRunID(first) {
		return arg, ""
	}
	return rest, first
}

// isRunID reports whether s is the 32-character lowercase hex ID the runtime
// uses for runs.
func isRunID(s string) bool {
	if len(s) != 32 {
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

// endThread ends the thread with an app-signed end_thread command (README
// §10): the runtime cancels its running and held runs and refuses every later
// message to it.
func (r *repl) endThread(ctx context.Context, out io.Writer) {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	result, err := r.app.Control(cctx, r.cfg.Thread, "end_thread", "")
	if err != nil {
		writef(out, "  ✗ %s\n", r.errorLine(err))
		return
	}
	r.runActive = false
	if result == runtimev1.ApplyAppControlResponse_RESULT_STALE {
		writef(out, "thread had already ended\n")
		return
	}
	writef(out, "thread ended\n")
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

// attachURL queues a presigned link the gateway fetches at intake. The name
// defaults to the last segment of the URL's path. The URL is never printed: it
// is a bearer credential.
func (r *repl) attachURL(arg string, out io.Writer) {
	const usage = "usage: /attach-url <url> [name] [sha256:<hex>]\n"
	fields := strings.Fields(arg)
	if len(fields) == 0 || len(fields) > 3 {
		writef(out, usage)
		return
	}
	u, err := url.Parse(fields[0])
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		writef(out, "  ✗ not an http(s) URL\n"+usage)
		return
	}
	// A message token commits to the file's digest, so a link the API cannot
	// hash on this side must name its sha256. The prefix is accepted for
	// convenience; the request carries the bare hex. The optional name may come
	// before or after the digest.
	name := path.Base(u.Path)
	sha := ""
	for _, extra := range fields[1:] {
		candidate := strings.TrimPrefix(extra, "sha256:")
		if isSHA256Hex(candidate) {
			sha = candidate
			continue
		}
		name = extra
	}
	if !validInputName(name) {
		writef(out, "  ✗ the link names no plain file name\n"+usage)
		return
	}
	if sha == "" {
		writef(out, "  ✗ the link needs its sha256 for a message token\n"+usage)
		return
	}
	r.pending = append(r.pending, attachment{name: name, link: &runtimev1.InputFile{Name: name, Url: fields[0], Sha256: sha, Level: "public"}})
	writef(out, "attached %s (link)\n", name)
}

// isSHA256Hex reports whether s is 64 lowercase hex characters, the digest
// shape an input file carries.
func isSHA256Hex(s string) bool {
	if len(s) != 64 {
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

// attachLink uploads a local file to the dev issuer's storage and queues the
// presigned link it returns. Neither the link nor the issuer's answer is
// printed.
func (r *repl) attachLink(ctx context.Context, localPath string, out io.Writer) {
	name := filepath.Base(localPath)
	if !validInputName(name) {
		writef(out, "  ✗ cannot attach %q: not a file\n", localPath)
		return
	}
	// #nosec G304 -- the path is the local file the user asked to attach.
	f, err := os.Open(localPath)
	if err != nil {
		writef(out, "  ✗ %v\n", err)
		return
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		writef(out, "  ✗ cannot attach %q: not a file\n", localPath)
		return
	}
	link, err := r.app.UploadInput(ctx, name, f)
	if err != nil {
		writef(out, "  ✗ %v\n", err)
		return
	}
	r.pending = append(r.pending, attachment{name: name, link: link})
	writef(out, "attached %s (link)\n", name)
}

// validInputName accepts one plain path segment, the rule the gateway applies
// to an input's name.
func validInputName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > 255 {
		return false
	}
	if strings.ContainsAny(name, `/\`) {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] == 0x7f {
			return false
		}
	}
	return true
}

// send starts one run and streams it through the renderer.
func (r *repl) send(ctx context.Context, text string, out io.Writer) {
	user := storedMessage{ID: newMessageID(), Role: "user", Content: text}
	conversation := append(append([]storedMessage(nil), r.history...), user)

	grant, grantIdentity, err := r.app.OutputGrant(ctx, r.cfg.Thread)
	if err != nil {
		writef(out, "  ✗ %s\n", r.errorLine(err))
		return
	}

	inputFiles, err := r.readyInputFiles(ctx)
	if err != nil {
		writef(out, "  ✗ %v\n", err)
		return
	}
	req := client.SendMessageRequest{
		ThreadID:    r.cfg.Thread,
		Messages:    toProtoMessages(conversation),
		InputFiles:  inputFiles,
		OutputGrant: grant,
	}
	runCtx, cancel := r.turnContext(ctx)
	defer cancel()

	started, err := r.app.SendMessage(runCtx, r.settingsVersion, req)
	if err != nil {
		if runCtx.Err() != nil {
			stopped(out)
			return
		}
		writef(out, "  ✗ %s\n", r.errorLine(err))
		return
	}
	r.history = conversation
	r.pending = nil
	r.bytes = 0
	r.saveHistory(out)

	runID, mjti := started.RunID, started.MJTI
	if !natsx.ValidID(runID) {
		writef(out, "  ✗ the API returned an invalid run ID\n")
		return
	}
	r.runID = runID
	r.runMJTI = mjti
	r.runActive = true

	stream, err := r.app.WatchRun(runCtx, runID)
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

	rd := render.New(out, render.Options{
		Color:                  r.cfg.Color,
		Verbose:                r.cfg.Verbose,
		AutoApprove:            r.cfg.Yes,
		AutoApproveDestructive: r.cfg.YesDestructive,
	})
	for stream.Receive() {
		e := stream.Msg()
		rd.Event(e)
		r.recordExports(runID, grantIdentity, e)
		if approval, ok := pendingApprovalOf(e); ok {
			r.answerApproval(ctx, runRef{id: runID, mjti: mjti}, approval, rd, out)
		}
		if e.GetType() == string(events.RunFinished) {
			r.appendNewMessages(e.GetPayloadJson())
			r.saveHistory(out)
		}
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

// pendingApproval is the part of an approval.requested event the CLI needs to
// answer. The phrase was generated by the runtime; the CLI only shows it.
// actionHash is the runtime's hash of the action, which the signed approval
// must repeat; hashErr is set when render.ApprovalDisplay refuses the request
// (no hash, a hash the CLI cannot reproduce, or arguments too long to show in
// full), and then nothing is signed (README §9, §9.1).
type pendingApproval struct {
	id         string
	level      string
	phrase     string
	actionHash string
	hashErr    error
}

// runRef names the run an approval belongs to: its id and the jti of the
// message token that started it.
type runRef struct {
	id, mjti string
}

// pendingApprovalOf returns the approval an approval.requested event asks
// about. The renderer has already printed the question when this is called, so
// the CLI only has to read the answer.
func pendingApprovalOf(e *runtimev1.RunEvent) (pendingApproval, bool) {
	if e.GetType() != string(events.Custom) {
		return pendingApproval{}, false
	}
	var p struct {
		Name       string          `json:"name"`
		ApprovalID string          `json:"approval_id"`
		Tool       string          `json:"tool"`
		Level      string          `json:"level"`
		Phrase     string          `json:"phrase"`
		Arguments  json.RawMessage `json:"arguments"`
		ActionHash string          `json:"action_hash"`
	}
	if json.Unmarshal([]byte(e.GetPayloadJson()), &p) != nil || p.Name != "approval.requested" {
		return pendingApproval{}, false
	}
	approval := pendingApproval{id: p.ApprovalID, level: p.Level, phrase: p.Phrase, actionHash: p.ActionHash}
	// Like App, the CLI recomputes the action hash before it signs a decision
	// about the action, and signs only what it could show in full. The
	// renderer has shown the same check's answer: the canonical arguments, or
	// the refusal.
	_, approval.hashErr = render.ApprovalDisplay(p.Tool, p.Arguments, p.ActionHash)
	return approval, true
}

// maxConfirmationAttempts mirrors the gateway's limit. The server is the
// authority and denies the approval after its third mismatch; the client stops
// asking at the same point.
const maxConfirmationAttempts = 3

// answerApproval reads one line for a pending write and sends the answer while
// the run is still being watched. With --yes there is no person, so it approves
// and the renderer has already said so; a destructive action needs both --yes
// and --yes-destructive. For a destructive action the person must then type the
// runtime's phrase, and a mismatch is sent to the server and asked again.
func (r *repl) answerApproval(ctx context.Context, run runRef, approval pendingApproval, rd *render.Renderer, out io.Writer) {
	destructive := approval.level == "double"
	if approval.hashErr != nil {
		// Nothing is signed for an action the CLI cannot identify or show in
		// full; the approval waits out its time and the run goes on without
		// it. The renderer printed the refusal instead of a question, so there
		// is no answer to read.
		return
	}
	switch {
	case r.cfg.Yes && destructive && r.cfg.YesDestructive:
		_ = r.sendApproval(ctx, run, approval, true, approval.phrase, out)
		return
	case r.cfg.Yes && destructive:
		// --yes alone is not enough for a destructive action; the renderer
		// already said why, so this sends the refusal.
		_ = r.sendApproval(ctx, run, approval, false, "", out)
		return
	case r.cfg.Yes:
		_ = r.sendApproval(ctx, run, approval, true, "", out)
		return
	}

	if !r.readAnswer() {
		_ = r.sendApproval(ctx, run, approval, false, "", out)
		return
	}
	if !destructive {
		_ = r.sendApproval(ctx, run, approval, true, "", out)
		return
	}

	for attempt := 0; attempt < maxConfirmationAttempts; attempt++ {
		if attempt > 0 {
			// The server refused the previous phrase and the approval is still
			// pending, so ask again in the same place.
			rd.Confirm(approval.phrase)
		}
		err := r.sendApproval(ctx, run, approval, true, r.readConfirmation(), out)
		if err == nil {
			return
		}
		if !confirmationMismatch(err) {
			return
		}
	}
}

// sendApproval delivers one answer as an app-signed approval command (README
// §9) and reports a failure to the user. The request's run, approval, decision
// and confirmation repeat the command's, as the gateway requires. It returns
// the error so the destructive path can tell a wrong phrase, which is worth
// another attempt, from a failure that is not.
func (r *repl) sendApproval(ctx context.Context, run runRef, approval pendingApproval, approved bool, confirmation string, out io.Writer) error {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if run.mjti == "" {
		err := fmt.Errorf("chat: the issuer at %s returned no jti with the message token, so the approval cannot name the run", r.cfg.Issuer)
		writef(out, "\n  ✗ %v\n", err)
		return err
	}
	err := r.app.Approve(cctx, Answer{
		Thread:       r.cfg.Thread,
		MJTI:         run.mjti,
		Run:          run.id,
		Approval:     approval.id,
		ActionHash:   approval.actionHash,
		Approved:     approved,
		Confirmation: confirmation,
	})
	if err != nil {
		writef(out, "\n  ✗ %s\n", r.errorLine(err))
		return err
	}
	return nil
}

// confirmationMismatch reports whether err is the gateway refusing a typed
// phrase. Any other failure is not retried.
func confirmationMismatch(err error) bool {
	return connect.CodeOf(err) == connect.CodeInvalidArgument &&
		strings.Contains(err.Error(), "confirmation does not match")
}

// readAnswer reads one yes/no answer from the same input the commands come
// from. End of input is no.
func (r *repl) readAnswer() bool {
	if r.sc == nil || !r.sc.Scan() {
		return false
	}
	answer := strings.ToLower(strings.TrimSpace(r.sc.Text()))
	return answer == "y" || answer == "yes"
}

// readConfirmation reads one typed phrase from the same input. End of input is
// an empty phrase, which the server refuses like any other mismatch.
func (r *repl) readConfirmation() string {
	if r.sc == nil || !r.sc.Scan() {
		return ""
	}
	return strings.TrimSpace(r.sc.Text())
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
func terminalEvent(e *runtimev1.RunEvent) bool {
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
// thread unusable.
func (r *repl) turnContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx.Err() != nil {
		return context.WithCancel(context.WithoutCancel(ctx))
	}
	return context.WithCancel(ctx)
}

// createThread registers the current thread with the runtime, the way App
// does before its first message, and keeps the settings version its messages
// must name.
func (r *repl) createThread(ctx context.Context) error {
	version, err := r.app.CreateThread(ctx, r.cfg.Thread)
	if err != nil {
		return err
	}
	r.settingsVersion = version
	return nil
}

// readyInputFiles returns the pending attachments as input links. The app path
// has no dev files, so an inline attachment is uploaded to the dev issuer first
// and sent as a presigned link like /attach-url.
func (r *repl) readyInputFiles(ctx context.Context) ([]*runtimev1.InputFile, error) {
	files := make([]*runtimev1.InputFile, 0, len(r.pending))
	for i := range r.pending {
		a := &r.pending[i]
		if a.link == nil {
			link, err := r.app.UploadInput(ctx, a.name, bytes.NewReader(a.content))
			if err != nil {
				return nil, err
			}
			a.link = link
		}
		files = append(files, a.link)
	}
	return files, nil
}

// toProtoMessages converts the saved conversation to the wire type.
func toProtoMessages(history []storedMessage) []*runtimev1.Message {
	out := make([]*runtimev1.Message, 0, len(history))
	for _, m := range history {
		message := &runtimev1.Message{
			Id:         m.ID,
			Role:       m.Role,
			Content:    m.Content,
			ToolCallId: m.ToolCallID,
			Label:      m.Label,
		}
		for _, call := range m.ToolCalls {
			message.ToolCalls = append(message.ToolCalls, &runtimev1.ToolCall{
				Id:            call.ID,
				Name:          call.Name,
				ArgumentsJson: call.Arguments,
			})
		}
		out = append(out, message)
	}
	return out
}

// appendNewMessages adds what RUN_FINISHED says the run produced. A payload
// without new_messages, or one this client cannot decode, appends nothing: the
// next turn still carries the conversation it already had.
func (r *repl) appendNewMessages(payload string) {
	var finished struct {
		NewMessages []storedMessage `json:"new_messages"`
	}
	if json.Unmarshal([]byte(payload), &finished) != nil {
		return
	}
	r.history = append(r.history, finished.NewMessages...)
}

// threadFile is this thread's saved conversation. Both path components are
// validated IDs, so the path stays inside the tenant's state directory.
func (r *repl) threadFile() (string, error) {
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("chat: find the state directory: %w", err)
		}
		base = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(base, "artctl", r.cfg.Tenant, r.cfg.Thread+".json"), nil
}

// loadHistory restores a saved conversation. A thread with no file starts
// empty, which is what a new thread is.
func (r *repl) loadHistory() error {
	path, err := r.threadFile()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path) // #nosec G304 -- the path comes from validated IDs.
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("chat: read the saved conversation: %w", err)
	}
	var messages []storedMessage
	if err := json.Unmarshal(data, &messages); err != nil {
		return fmt.Errorf("chat: thread %s: the saved conversation is not valid JSON", r.cfg.Thread)
	}
	r.history = messages
	return nil
}

// saveHistory writes the conversation with private permissions: the directory
// is 0700 and the file 0600, because a conversation is the user's data.
func (r *repl) saveHistory(out io.Writer) {
	path, err := r.threadFile()
	if err != nil {
		writef(out, "  ! %v\n", err)
		return
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		writef(out, "  ! save the conversation: %v\n", err)
		return
	}
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a directory needs the execute bit; 0700 is owner-only.
		writef(out, "  ! save the conversation: %v\n", err)
		return
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- see threadFile.
	if err != nil {
		writef(out, "  ! save the conversation: %v\n", err)
		return
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		writef(out, "  ! save the conversation: %v\n", err)
		return
	}
	if err := json.NewEncoder(f).Encode(r.history); err != nil {
		_ = f.Close()
		writef(out, "  ! save the conversation: %v\n", err)
		return
	}
	if err := f.Close(); err != nil {
		writef(out, "  ! save the conversation: %v\n", err)
	}
}

// errorLine maps an API failure onto what the user can act on. The gateway's
// error body is not forwarded for the mapped cases; for anything else the
// Connect message is already a safe description.
func (r *repl) errorLine(err error) string {
	// The gateway's input-file errors name the file and say what to do; they
	// are shown as sent, whatever their code.
	var ce *connect.Error
	if errors.As(err, &ce) && strings.HasPrefix(ce.Message(), "input \"") {
		return ce.Message()
	}
	switch connect.CodeOf(err) {
	case connect.CodeFailedPrecondition:
		if ce != nil && ce.Message() != "run in progress" {
			return ce.Message()
		}
		return "a run is still in progress in this thread — wait or /new"
	case connect.CodeUnauthenticated:
		// The gateway's refusal is a fixed, safe description ("the watch token
		// was refused"); it never echoes the credential.
		reason := "the request was refused"
		if ce != nil && ce.Message() != "" {
			reason = ce.Message()
		}
		return "the API refused the app's credential: " + reason + " — is the dev issuer running at " + r.cfg.Issuer + "?"
	case connect.CodeUnavailable:
		return "cannot reach " + r.cfg.API + " — is mise run dev running?"
	default:
		return err.Error()
	}
}

// newMessageID returns a fresh AG-UI message ID.
func newMessageID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// An ID is conversation metadata, not a security boundary; a clock
		// value still names this message.
		return fmt.Sprintf("m-%d", time.Now().UnixNano())
	}
	return "m-" + hex.EncodeToString(b[:])
}

// newThreadID returns a fresh thread ID: "s-" and six random hex digits.
func newThreadID() (string, error) {
	var b [3]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("chat: thread id: %w", err)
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
