# artctl as the SDK reference app, with a rich terminal chat (design)

Date: 2026-12-21. Owner decisions, first-hand: artctl uses ONLY the Go SDK and is the reference implementation of an app; its chat is a rich inline terminal app (option "Rich inline app").

## Intent
- Prove the Go SDK end to end. artctl is the app every integrator can copy, so if it works, the SDK works.
- Stop a second, hand-written app implementation from drifting. The chat broke for 3 days in Dec 2026 without anyone noticing.
- Make testing the runtime pleasant: the owner uses `artctl chat` daily.

## Goals
1. **SDK only (Task 12b).**
   - artctl's app side uses only `sdk/go`: `client` for every gateway call, and the SDK's signing for thread settings, message tokens, watch tokens, approvals and controls.
   - The dev issuer keeps the dev app's private key and mints with SDK signing calls, or artctl signs locally with the SDK from a dev key file. Whichever path is chosen, no go-jose or internal/appauth is used in artctl or the devissuer app side.
   - If the SDK lacks a call artctl needs, it is added to the SDK, with tests and docs. No private path.
   - Enforced by a depguard rule: cmd/artctl and internal/cli/... may not import internal/appauth, gen/go/... or go-jose.
2. **Rich inline chat (Task 12c).** Built with Bubble Tea, Bubbles, Lip Gloss and Glamour. It runs inline, not full-screen, so scrollback keeps working.
   - **Input box:**
     - up/down history, persisted to `~/.local/state/artctl/history` (0600) and capped;
     - Ctrl-R reverse search;
     - multi-line editing (Alt-Enter or Shift-Enter for a newline);
     - Tab completion for /commands, file paths after /attach, and models after /model.
   - **Output:**
     - streamed markdown replies (Glamour);
     - a spinner, plus live tool and sandbox status lines (tool, short args, ✓/✗);
     - `--verbose` expands arguments and live sandbox output.
   - **Approvals:** an inline arrow-key choice of Approve, Deny or Show arguments. The confirmation phrase for destructive tools is a typed field that must match.
   - **Status line:** thread, model, run state (idle, running, waiting for approval) and elapsed time.
   - **Keys:** Esc cancels the current run (with confirmation); Ctrl-C twice quits; `?` or /help shows the keymap.
   - **Plain mode:** when stdin or stdout isn't a TTY, or with `--plain`, it keeps today's line behaviour, so scripts, `--yes` and the e2e tests keep working.

## Non-goals
- Full-screen layout, mouse support and themes beyond light/dark auto-detection.
- New protocol features. /model and /timeout stay inert on app threads, and /get waits for an app GetArtifact; the UI shows them as unavailable rather than faking them.

## Anti-goals
- Any chat code path that bypasses the SDK.
- Breaking scripted or non-TTY use.
- History files readable by others, or tokens, URLs or keys written to history. Lines with /attach-url presigned links are stored without the query string.

## Approaches considered
- **Rich inline app with Charm** (chosen by the owner). The most polished and widely used Go TUI stack. The cost is new dependencies; they are well maintained and from a trusted source, pinned and govulncheck'd.
- **A line editor only** (readline or liner): history and completion without the polish. Rejected by the owner.

## Order and acceptance
- 12a (chat working on the app path, plus the dev fixes) merges first.
- 12b: artctl and the devissuer on the SDK. Acceptance:
  - the depguard rule passes;
  - TestChatAppPathEndToEnd passes unchanged and now exercises the SDK;
  - the SDK gains any missing calls, with tests.
- 12c: the rich chat on top. Acceptance:
  - TUI model tests use Bubble Tea's teatest: history, completion, approval choice, Esc cancel;
  - plain-mode e2e unchanged;
  - a live smoke on the dev stack, with a short recorded transcript for the owner.

## Left to the builder
The exact key bindings beyond those above, the colours, the layout of tool status lines, and the history cap (suggested: 1,000 entries).
