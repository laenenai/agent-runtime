# API reference assets

apigw serves these at `/docs`, `/docs/scalar.js`, `/openapi.yaml` and
`/openapi.json` (see `internal/apigw/docs.go`; `DOCS_ENABLED=false` turns the
routes off). Nothing here is edited by hand.

| File | Source | Regenerate |
|---|---|---|
| `openapi.yaml`, `openapi.json` | `gen/openapi/agentruntime.openapi.yaml` (protoc-gen-connect-openapi, pinned in `mise.toml`, options in `buf.gen.yaml`, base in `docs/api/openapi.base.yaml`) with `docs/api/guide.md` as `info.description` | `mise run generate` (runs `specmerge`) |
| `scalar.js` | `@scalar/api-reference` standalone bundle, scrubbed for offline use | `mise run docs-vendor` |

## Scalar

| | |
|---|---|
| Package | `@scalar/api-reference` |
| Version | 1.86.1 (published 2026-12-01) |
| Source | `https://registry.npmjs.org/@scalar/api-reference/-/api-reference-1.86.1.tgz`, file `package/dist/browser/standalone.js` |
| Tarball sha256 | `9d4bdd05820687ae761967080154eaa74ed03685a627d43817eaee484624447e` |
| Upstream `standalone.js` sha256 | `7c604ff1531d8111ddb2a8886bf980f81dedd9ab6d485b83d2c4d0198d9ce9ce` |
| Vendored `scalar.js` sha256 (scrubbed) | `71c63e2ced37a39dc5c8dbd6b6a207a7da004b58315f9aa6c47791062a3ec1ba` |
| Licence | MIT (`@scalar/api-reference`); bundled licences are kept in its `/*! */` comments |

`scripts/docs-vendor.sh` downloads the tarball, checks both upstream hashes,
scrubs the bundle and checks the result's hash. The scrub renames the host of
every absolute `http(s)` URL to an RFC 6761 `.invalid` name
(`proxy.scalar.com` → `proxy-scalar-com.invalid`), so nothing in the page can
reach Scalar's services, a CDN or a font host even through a default the page
configuration forgot. XML namespace, DTD and JSON Schema identifiers, loopback
parse bases and licence comments are kept. `TestDocsServesScalarOffline`
enforces the result.

### Upgrading

1. Pick a release at least 14 days old (`npm view @scalar/api-reference time --json`).
2. Set `version` and the three hashes in `scripts/docs-vendor.sh` (run it once
   with each wrong hash to read the right one, after checking the tarball
   against the registry's `dist.integrity`), update this table and
   `docs.ScalarVersion`.
3. `go test ./internal/apigw/ -run Docs`. The test re-derives the toast
   stylesheet's CSP hash from the bundle; the theme stylesheet's hash
   (`themeStyleHash` in `internal/apigw/docs.go`) is not in the bundle
   verbatim, so render `/docs` in headless Chrome
   (`--enable-logging=stderr --dump-dom`) and copy the `sha256-...` value from
   any "Applying inline style violates ..." console line.
4. Check that the page still configures Scalar with no proxy
   (`proxyUrl: ""`), no telemetry and no agent, and that "try it" requests go
   to the gateway's own origin.
