# Runtime backlog

Items that are agreed as direction but not planned yet. Each lists who
decides and what is already settled. Owner decisions are recorded with their
date when made.

## RT-1 Rich answers (OpenUI)

- **Status:** open, for the product owner. Pairs with Kin backlog **BL-1**
  (`rust-actor` `docs/plans/agent-platform-roadmap.md:178`, commit 9ca0eeb4).
- **What:** the model can answer with declarative UI in OpenUI Lang
  (openui.com, MIT, Thesys): choice buttons for clarifying questions,
  tables, charts, plan/progress views, file cards. Kin renders it on the web
  (React 19, dsui) and natively in Kin Companion (SwiftUI renderer).
- **Settled starting shape (both leads):**
  - Kin owns a component catalogue mapped onto dsui components only, with no
    HTML, CSS, script or URLs other than Kin-signed links.
  - The catalogue is delivered hash-pinned, like a skill. The signed thread
    settings name the format and catalogue (`openui-lang@1`, `kin-ui@<hash>`).
  - The runtime puts the catalogue's prompt in the system prompt, streams
    the output in run events, and lands it with `format = openui-lang@1` and
    the message's sensitivity label.
  - Kin validates it against the pinned schema on LandRun; unknown or
    oversized nodes fall back to plain text, on the web and on iPhone.
  - Clicks only send a new message (a new Kin-signed message token), never a
    direct action. Side effects still go through tools, approvals and Kin's
    live decisions.
  - The model can never draw Kin's system UI (approvals, connect your
    account, sign-in); model-drawn UI looks distinct.
  - No hosted OpenUI Gateway or Cloud: content stays on-prem.
- **Before deciding:** a spike measuring how reliably our models (DeepSeek,
  Kimi, local models) produce valid OpenUI Lang against a ~10-component
  catalogue, and the prompt cost per run.
- **Contract impact when picked up:** an additive section in kin-skills-v1
  (the thread-settings member, the catalogue delivery and
  `LandedMessage.format`).

## RT-2 Warm pools beyond scanning, and VM snapshots

- **Status:** later; follows the R6 scan warm pool.
- **What:** reuse the single-use warm pool for `convert.document`,
  `embed.chunks` and chat sandboxes (hides Kata's slower start); optionally
  Firecracker snapshot/restore for millisecond starts. Snapshots are harder
  on Kata, so this follows the Talos/Kata decision.
- **Related:** the image pipeline and node layout in
  `docs/specs/2026-12-17-infra-design.md` (§4.1, §4.5).

