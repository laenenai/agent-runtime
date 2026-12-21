// Package render turns one run's AG-UI events into the lines a person reads.
//
// It exists so the chat CLI has no rendering logic of its own: every event maps
// to one rule here, the rules are exercised with golden output, and the package
// performs no I/O beyond the io.Writer it is given. That keeps it testable
// without a server, a terminal or a TTY.
//
// Two invariants are visible in the output. A run that ends in RUN_ERROR always
// prints the error, so a caller can never hang on a run that is already over. A
// retried model step prints a marker before the new attempt's text, so the
// partial output of the attempt it replaces is never silently duplicated.
//
// It never writes a payload through an error or a log line: payloads are parsed
// and only the fields named below are rendered.
package render

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/sdk/go/core"
	v1 "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/v1"
)

// ANSI attributes. They are applied only when Options.Color is set, so the
// colour-free output contains no escape sequences at all.
const (
	ansiReset  = "\x1b[0m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiCyan   = "\x1b[36m"
	ansiFaint  = "\x1b[2m"
	agentLabel = "agent> "
)

// previewLines is how many stdout lines a tool result shows in default mode.
const previewLines = 3

// Options controls rendering.
type Options struct {
	// Color adds ANSI attributes.
	Color bool
	// Verbose also shows tool arguments and live sandbox output.
	Verbose bool
	// AutoApprove renders an approval request as already answered, for --yes.
	// A destructive action additionally needs AutoApproveDestructive.
	AutoApprove bool
	// AutoApproveDestructive lets --yes answer a destructive action too, for
	// scripted runs that opt in with --yes-destructive.
	AutoApproveDestructive bool
}

// Renderer renders one run's events to a writer.
type Renderer struct {
	w    io.Writer
	opts Options

	// atLineStart tracks whether the cursor is at column zero. Several rules
	// append to the current line and others start a fresh one; without this
	// the "done" and retry lines would leave blank lines behind.
	atLineStart bool
	// messageOpen is set once a message's first delta printed its "agent> "
	// label, and cleared by the message end, a new message, or a retry.
	messageOpen bool
	// attempts remembers the last attempt of each step, so a new attempt for
	// the same step is recognisable as a retry.
	attempts map[string]string
	// seenSteps counts the distinct model steps that started.
	seenSteps map[string]struct{}
	// toolNames maps a tool call ID to its name, so a result knows whether it
	// came from bash or python and may carry an exit status.
	toolNames map[string]string
	// argBuf holds streamed tool arguments until their TOOL_CALL_START names
	// the call: the runtime emits ARGS during the model stream, before the
	// tool is invoked.
	argBuf map[string]string
	// argShown records the calls whose arguments are already on the current
	// line, so only the first fragment needs a separating space.
	argShown map[string]bool

	steps    int
	finished bool
	errMsg   string
	first    time.Time
}

// New returns a Renderer writing to w.
func New(w io.Writer, opts Options) *Renderer {
	return &Renderer{
		w:           w,
		opts:        opts,
		atLineStart: true,
		attempts:    make(map[string]string),
		seenSteps:   make(map[string]struct{}),
		toolNames:   make(map[string]string),
		argBuf:      make(map[string]string),
		argShown:    make(map[string]bool),
	}
}

// Summary reports the run's outcome so far: the number of distinct model steps
// that started, whether the run finished successfully, and the RUN_ERROR
// message when there was one.
func (r *Renderer) Summary() (steps int, finished bool, errMsg string) {
	return r.steps, r.finished, r.errMsg
}

// Event renders one event. An event whose type or payload it does not know is
// ignored, not treated as a failure: the event stream is forward-compatible by
// design.
func (r *Renderer) Event(e *v1.RunEvent) {
	if e == nil {
		return
	}
	if ts := e.GetTs(); r.first.IsZero() && ts != nil {
		r.first = ts.AsTime()
	}

	switch events.Type(e.GetType()) {
	case events.TextMessageStart:
		r.messageOpen = false
	case events.TextMessageContent:
		r.text(e)
	case events.TextMessageEnd:
		r.messageOpen = false
	case events.StepStarted:
		r.stepStart(e)
	case events.ToolCallStart:
		r.toolStart(e)
	case events.ToolCallArgs:
		r.toolArgs(e)
	case events.ToolCallResult:
		r.toolResult(e)
	case events.StateSnapshot:
		r.plan(e)
	case events.Custom:
		r.custom(e)
	case events.RunFinished:
		r.runFinished(e)
	case events.RunError:
		r.runError(e)
	}
}

// text writes one model text delta, labelling the first delta of a message.
func (r *Renderer) text(e *v1.RunEvent) {
	var p struct {
		Delta string `json:"delta"`
	}
	if !decode(e.GetPayloadJson(), &p) || p.Delta == "" {
		return
	}
	if !r.messageOpen {
		r.write(agentLabel)
		r.messageOpen = true
	}
	r.write(p.Delta)
}

// stepStart counts a model step, and marks a new attempt of one already seen.
func (r *Renderer) stepStart(e *v1.RunEvent) {
	stepID := e.GetStepId()
	if stepID == "" {
		return
	}
	if _, ok := r.seenSteps[stepID]; !ok {
		r.seenSteps[stepID] = struct{}{}
		r.steps++
	}
	attempt := e.GetAttempt()
	if attempt == "" {
		return
	}
	if prev, ok := r.attempts[stepID]; ok && prev != attempt {
		r.newlineIfNeeded()
		r.write(r.colorize(ansiFaint, "  ↻ retrying "+stepID+"\n"))
		// The new attempt starts the message again: its earlier text stays on
		// screen, above the marker, and is not silently extended.
		r.messageOpen = false
	}
	r.attempts[stepID] = attempt
}

// toolStart remembers the call's name and leaves the line open for its result.
// In verbose mode it also prints any arguments that arrived while the model was
// still streaming them, so they follow the name they belong to.
func (r *Renderer) toolStart(e *v1.RunEvent) {
	var p struct {
		ToolCallID string `json:"tool_call_id"`
		Name       string `json:"name"`
	}
	if !decode(e.GetPayloadJson(), &p) {
		return
	}
	if p.ToolCallID != "" && p.Name != "" {
		r.toolNames[p.ToolCallID] = p.Name
	}
	r.newlineIfNeeded()
	r.write("  ▸ " + p.Name)
	if r.opts.Verbose {
		if args, ok := r.takeArgs(p.ToolCallID); ok {
			r.write(" " + r.colorize(ansiFaint, args))
			r.argShown[p.ToolCallID] = true
		}
	}
}

// toolArgs handles one streamed argument fragment. Fragments that arrive before
// their call is named are buffered; later ones are appended to the open line.
// Either way they are only shown in verbose mode.
func (r *Renderer) toolArgs(e *v1.RunEvent) {
	if !r.opts.Verbose {
		return
	}
	var p struct {
		ToolCallID string `json:"tool_call_id"`
		Delta      string `json:"delta"`
	}
	if !decode(e.GetPayloadJson(), &p) || p.Delta == "" {
		return
	}
	if _, known := r.toolNames[p.ToolCallID]; !known {
		r.argBuf[p.ToolCallID] += p.Delta
		return
	}
	if !r.argShown[p.ToolCallID] {
		r.write(" ")
		r.argShown[p.ToolCallID] = true
	}
	r.write(r.colorize(ansiFaint, p.Delta))
}

// takeArgs removes and returns the buffered arguments for a call. Fragments the
// provider sent before it named the call are buffered under the empty ID, so
// they are adopted by the first call that starts without its own.
func (r *Renderer) takeArgs(id string) (string, bool) {
	if args, ok := r.argBuf[id]; ok {
		delete(r.argBuf, id)
		return args, true
	}
	if args, ok := r.argBuf[""]; ok {
		delete(r.argBuf, "")
		return args, true
	}
	return "", false
}

// toolResult ends the tool line with a status, then previews its stdout. bash
// and python results carry an exit status and a stdout section; other tools
// only get the mark.
func (r *Renderer) toolResult(e *v1.RunEvent) {
	var p struct {
		ToolCallID string `json:"tool_call_id"`
		Content    string `json:"content"`
		IsError    bool   `json:"is_error"`
	}
	if !decode(e.GetPayloadJson(), &p) {
		return
	}

	mark := "✓"
	if p.IsError {
		mark = "✗"
	}
	if r.atLineStart {
		r.write("  ")
	} else {
		r.write(" ")
	}
	if p.IsError {
		r.write(r.colorize(ansiRed, mark))
	} else {
		r.write(r.colorize(ansiGreen, mark))
	}

	name := r.toolNames[p.ToolCallID]
	if code, ok := exitCode(p.Content); ok && (name == "bash" || name == "python") {
		r.write(fmt.Sprintf(" exit %d", code))
	}
	r.write("\n")

	lines := stdoutLines(p.Content)
	shown := lines
	if len(shown) > previewLines {
		shown = shown[:previewLines]
	}
	for _, line := range shown {
		r.write("    │ " + line + "\n")
	}
	if len(lines) > previewLines {
		r.write(fmt.Sprintf("    … %d more lines\n", len(lines)-previewLines))
	}
}

// plan renders a STATE_SNAPSHOT's plan, replacing the previous view.
func (r *Renderer) plan(e *v1.RunEvent) {
	var p struct {
		Plan []struct {
			Title  string `json:"title"`
			Status string `json:"status"`
		} `json:"plan"`
	}
	if !decode(e.GetPayloadJson(), &p) || len(p.Plan) == 0 {
		return
	}
	r.newlineIfNeeded()
	var b strings.Builder
	b.WriteString("  plan  ")
	for i, item := range p.Plan {
		if i > 0 {
			b.WriteString("  ")
		}
		switch item.Status {
		case "done":
			b.WriteString(r.colorize(ansiGreen, "✓"))
		case "in_progress":
			b.WriteString(r.colorize(ansiCyan, "●"))
		default:
			b.WriteString(r.colorize(ansiFaint, "○"))
		}
		b.WriteString(" " + item.Title)
	}
	b.WriteString("\n")
	r.write(b.String())
}

// custom renders the runtime's CUSTOM events. An approval request is always
// shown: it is the question the run is blocked on. Sandbox output is model-run
// code's output, shown only in verbose mode and rendered as data, never parsed
// for control.
func (r *Renderer) custom(e *v1.RunEvent) {
	var p struct {
		Name       string          `json:"name"`
		Data       string          `json:"data"`
		Tool       string          `json:"tool"`
		Level      string          `json:"level"`
		Phrase     string          `json:"phrase"`
		Target     string          `json:"target"`
		Reason     string          `json:"reason"`
		Arguments  json.RawMessage `json:"arguments"`
		ActionHash string          `json:"action_hash"`
	}
	if !decode(e.GetPayloadJson(), &p) {
		return
	}
	if p.Name == "approval.requested" {
		r.approval(p.Tool, p.Level, p.Phrase, p.Arguments, p.ActionHash)
		return
	}
	if p.Name == "control.applied" {
		r.newlineIfNeeded()
		r.write("  ⛔ " + p.Target + " stopped by an operator: " + p.Reason + "\n")
		return
	}
	if !r.opts.Verbose || p.Name != "sandbox.output" || p.Data == "" {
		return
	}
	r.newlineIfNeeded()
	r.write(r.colorize(ansiFaint, p.Data))
}

// approval prints the question a write tool is waiting on. The arguments are
// shown as their canonical (JCS) form, in full: the exact bytes the action
// hash covers, with invisible runes escaped (ApprovalDisplay). An approval the
// CLI cannot show in full, or whose hash it cannot reproduce, is refused: no
// question is asked and nothing is auto-approved. Without --yes the line
// stays open for the answer; a destructive action follows it with the phrase
// the person must type. A destructive action is not approved by --yes alone:
// the scripted path opts in with --yes-destructive.
func (r *Renderer) approval(tool, level, phrase string, arguments json.RawMessage, actionHash string) {
	r.newlineIfNeeded()
	r.write("  ? approve " + escapeInvisible(tool))
	shown, err := ApprovalDisplay(tool, arguments, actionHash)
	if err != nil {
		r.write("\n  " + r.colorize(ansiRed, "✗ not answering: "+err.Error()) + "\n")
		return
	}
	r.write(" " + shown)
	// The level is the wire value internal/agent writes into the event.
	if level == "double" {
		switch {
		case r.opts.AutoApproveDestructive:
			r.write("  (auto-approved)\n")
		case r.opts.AutoApprove:
			r.write("  (not auto-approved: destructive; use --yes-destructive)\n")
		default:
			r.write("  [y/N] ")
			r.Confirm(phrase)
		}
		return
	}
	if r.opts.AutoApprove {
		r.write("  (auto-approved)\n")
		return
	}
	r.write("  [y/N] ")
}

// Confirm prints the typed-phrase prompt for a destructive approval. The CLI
// calls it again after a mismatch, so every attempt asks in the same place.
func (r *Renderer) Confirm(phrase string) {
	r.write("\n  Type  " + escapeInvisible(phrase) + "  to confirm: ")
}

// ApprovalDisplay checks one approval request the way an app must before it
// shows or signs a decision (README §9, §9.1) and returns the arguments as the
// person sees them: the canonical (JCS) form the action hash covers, in full,
// with invisible runes escaped. It refuses a request without an action hash,
// one whose hash it cannot reproduce from the tool and arguments, and one whose
// arguments are too long to show in full; the CLI signs nothing for those.
func ApprovalDisplay(tool string, arguments json.RawMessage, actionHash string) (string, error) {
	if actionHash == "" {
		return "", errors.New("the approval request carries no action hash")
	}
	canonical, err := core.Canonicalize(arguments)
	if err != nil {
		return "", fmt.Errorf("cannot read the arguments: %w", err)
	}
	got, err := core.ActionHash(tool, arguments)
	if err != nil {
		return "", fmt.Errorf("cannot hash the action: %w", err)
	}
	if got != actionHash {
		return "", errors.New("the approval request's action hash does not match its tool and arguments")
	}
	if utf8.RuneCount(canonical) > core.MaxArgumentsChars {
		return "", errors.New("the arguments are too long to show in full")
	}
	return escapeInvisible(string(canonical)), nil
}

// escapeInvisible writes every rune that could hide or disguise what the
// person approves as \uXXXX (a surrogate pair above U+FFFF), so the terminal
// shows each one; everything else is kept as is. See invisible for the set.
func escapeInvisible(s string) string {
	var b strings.Builder
	for _, r := range s {
		if !invisible(r) {
			b.WriteRune(r)
			continue
		}
		if r > 0xFFFF {
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, hi, lo)
			continue
		}
		fmt.Fprintf(&b, `\u%04x`, r)
	}
	return b.String()
}

// invisible reports whether r renders as nothing, as an ordinary space, or
// not reliably at all: controls (Cc), format characters (Cf, which hold the
// bidi controls and zero-width characters), line and paragraph separators,
// the other default ignorable code points (Hangul fillers, the combining
// grapheme joiner, variation selectors, Mongolian free variation selectors),
// spaces other than U+0020, the braille blank U+2800, private use (Co),
// unassigned code points (Cn) and the replacement character, which stands in
// for invalid input.
func invisible(r rune) bool {
	switch {
	case r == ' ':
		return false
	case r == 0x2800, r == utf8.RuneError:
		return true
	case unicode.IsControl(r),
		unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Zs, unicode.Co,
			unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector):
		return true
	}
	// Unassigned (Cn): in no other general category.
	return !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z,
		unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs)
}

// runFinished prints the closing line: step count and wall time. It then
// names the files the run changed but did not export, which are the files the
// user cannot download.
func (r *Renderer) runFinished(e *v1.RunEvent) {
	r.finished = true
	var p struct {
		Unexported []string `json:"unexported"`
	}
	_ = decode(e.GetPayloadJson(), &p)
	r.newlineIfNeeded()
	r.write(fmt.Sprintf("  done · %d steps · %.1fs\n", r.steps, r.elapsed(e)))
	if len(p.Unexported) > 0 {
		r.write(r.colorize(ansiRed, "  ⚠ not exported: "+strings.Join(p.Unexported, ", ")+
			" — ask the agent to export them") + "\n")
	}
}

// runError prints the failure and records it for Summary. A caller watching a
// run that ended this way always sees why.
func (r *Renderer) runError(e *v1.RunEvent) {
	var p struct {
		Message string `json:"message"`
	}
	if !decode(e.GetPayloadJson(), &p) {
		return
	}
	r.errMsg = p.Message
	r.newlineIfNeeded()
	r.write(r.colorize(ansiRed, "  ✗ run failed: "+p.Message) + "\n")
}

// elapsed is the time from the first event seen to e. It is zero when either
// end carries no timestamp.
func (r *Renderer) elapsed(e *v1.RunEvent) float64 {
	ts := e.GetTs()
	if ts == nil || r.first.IsZero() {
		return 0
	}
	d := ts.AsTime().Sub(r.first)
	if d < 0 {
		return 0
	}
	return d.Seconds()
}

// write emits text and tracks whether it ended a line.
func (r *Renderer) write(s string) {
	if s == "" {
		return
	}
	_, _ = fmt.Fprint(r.w, s)
	r.atLineStart = strings.HasSuffix(s, "\n")
}

// newlineIfNeeded closes a line left open by a partial delta.
func (r *Renderer) newlineIfNeeded() {
	if !r.atLineStart {
		r.write("\n")
	}
}

// colorize applies an attribute only in colour mode.
func (r *Renderer) colorize(attr, s string) string {
	if !r.opts.Color {
		return s
	}
	return attr + s + ansiReset
}

// decode parses a payload. A malformed payload is ignored rather than echoed:
// its content is whatever the runtime sent, and a renderer must not turn it
// into an error path.
func decode(payload string, v any) bool {
	if payload == "" {
		return false
	}
	return json.Unmarshal([]byte(payload), v) == nil
}

// exitCode returns the exit status at the start of a sandbox tool's content,
// "exit_code: N\n--- stdout ---...". A content without that shape has none.
func exitCode(content string) (int, bool) {
	line, _, ok := strings.Cut(content, "\n")
	if !ok {
		return 0, false
	}
	value, ok := strings.CutPrefix(line, "exit_code: ")
	if !ok {
		return 0, false
	}
	code, err := strconv.Atoi(value)
	if err != nil {
		return 0, false
	}
	return code, true
}

// stdoutLines returns the lines of a sandbox tool's stdout section. One
// trailing newline is not a line of its own: real output ends with it, and
// counting it would make every truncation report one extra line.
func stdoutLines(content string) []string {
	const (
		start = "--- stdout ---\n"
		end   = "\n--- stderr ---"
	)
	_, rest, ok := strings.Cut(content, start)
	if !ok {
		return nil
	}
	section, _, _ := strings.Cut(rest, end)
	section = strings.TrimSuffix(section, "\n")
	if section == "" {
		return nil
	}
	return strings.Split(section, "\n")
}
