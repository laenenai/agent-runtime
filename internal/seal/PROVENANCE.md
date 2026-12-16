# Provenance

- **Source repository:** `https://github.com/laenenai/seal`
- **Tag:** `v0.3.0`
- **Commit:** `577956ea10e636524e46dd94bcc2ca06ddce9dc4`
- **Copied:** 2026-12-16

Copied by product-owner decision 2026-12-16; the original repository is left
as is and is no longer the source for agent-runtime.

## Changes made while copying

- Go import paths rewritten from `github.com/laenenai/seal` to
  `github.com/laenenai/agent-runtime/internal/seal`, and from
  `github.com/laenenai/keyring` to
  `github.com/laenenai/agent-runtime/internal/keyring` (the in-repo keyring
  copy). No library code was otherwise changed.
- Dropped repository and module plumbing: `.github/`, `.gitignore`,
  `.golangci.yml`, `go.mod`, `go.sum`, `mise.toml`, and `scripts/`. The
  repository's own build, formatting, lint and test tasks apply instead. No
  script was needed by a test.
