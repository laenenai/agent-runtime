# ADR 0007: Web-session connections as a later feature

- **Status:** Accepted as a later direction (R7+); no tasks planned yet
- **Date:** 2026-12-18
- **Decided by:** the owner, first-hand, 2026-12-18
- **Related:** toolgw design `docs/specs/2026-12-18-toolgw-design.md` on branch `docs/toolgw` (`be5da7d`), §4.7 and feature F18; [ADR 0002](0002-own-tool-gateway.md); contract [§12d](../contracts/app-runtime-v1/README.md) (credentials)

## Context

Some sites a person uses have only a browser login, with no API or OAuth, for example paywalled content the person pays for.

## Decision

1. **Order of preference:** an official API, MCP server or licensed feed (a configured provider) → an OAuth connection (R7) → a **web session** → **never stored passwords**.
2. **The person logs in themselves** in a controlled remote-browser view inside the app (their own password and second factor); we never see or store the password.
3. **Only the resulting session cookies are kept,** locked to the site's domain, sealed per person in OpenBao like refresh tokens, with their expiry; on expiry the person logs in again; disconnect revokes.
4. **A separate browser-tool service** behind toolgw uses them (never the code sandbox); browser egress is allow-listed to the site; downloads go through file grants.
5. **Results are private to the person;** page text is untrusted.
6. **Approved sites only,** on a list the owner or legal approve after a terms check; off by default.
7. The config reserves the auth mode `web_session` now; it is refused until implemented.

## Alternatives considered

- **Storing a person's site password and logging in for them:** rejected (never stored passwords).
- **Running the browser in the code sandbox:** rejected; the sandbox has no network and runs untrusted code.

## Consequences

- Good: access to content a person already pays for, without holding their password.
- Bad: the remote login view is large (browser streaming, input relay, isolation) and a headless browser image must be kept patched; legal review per site; prompt-injection exposure from page text.
