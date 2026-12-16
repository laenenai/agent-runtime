# Provenance

- **Source repository:** `https://github.com/laenenai/keyring`
- **Tag:** `v0.3.0`
- **Commit:** `60930ff42c05e0d8b07a2689163d3609b4db5baa`
- **Copied:** 2026-12-16

Copied by product-owner decision 2026-12-16; the original repository is left
as is and is no longer the source for agent-runtime.

## Changes made while copying

- Go import paths rewritten from `github.com/laenenai/keyring` to
  `github.com/laenenai/agent-runtime/internal/keyring`. No library code was
  otherwise changed.
- Dropped repository and module plumbing: `.github/`, `.gitignore`,
  `.golangci.yml`, `go.mod`, `go.sum`, `mise.toml`, `scripts/`, and the
  nested module files `postgres/go.mod` and `postgres/go.sum`. The repository's
  own build, formatting, lint and test tasks apply instead. No script was
  needed by a test.
