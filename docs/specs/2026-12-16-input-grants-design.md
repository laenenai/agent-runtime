# Input files from presigned URLs — design

- **Date:** 2026-12-16
- **Status:** approved by the user, 2026-12-16 · plan: `docs/superpowers/plans/2026-12-16-input-files.md`
- **Builds on:** design §13a (file inputs), the output grant (security Task 6), sealed temporary storage (security Task 7)

## 1. Why

The app keeps its documents in its own S3 bucket and hands the runtime **a presigned GET URL per file**. Today the only way in is `dev_files`: the bytes inline in `SendMessage`, 10 MiB in total, meant for development. The first real use: a skill that takes two PDFs from the app's bucket, translates them into English and returns a Word document (`skills/examples/pdf-translate`).

## 2. Goals, non-goals, anti-goals

**Goals**
- `SendMessage` accepts input files as presigned URLs; the files appear in the thread's sandbox under `/workspace/<name>`, exactly like uploaded files today.
- Bad links fail **the call**, with a clear error naming the file: expired, refused, too large, wrong host, hash mismatch.
- The runtime needs no S3 credentials of its own.

**Non-goals (this design)**
- Lazy or on-demand fetching during the run.
- Resumable or ranged downloads, multi-GB files.
- A separately signed per-file manifest (see §5, decision 4).
- OCR for scanned PDFs (an image change, tracked separately).

**Anti-goals: failure even if it "works"**
- A presigned URL reaching the model, an event, a log line, an audit record, an error message or the Restate journal. The URL is a bearer credential.
- A sandbox node or the sandbox itself touching S3 or the network.
- Plaintext of an input written to any disk outside sealed storage.
- The runtime fetching arbitrary URLs: an SSRF hole dressed up as a feature.

## 3. Approaches considered

| | Approach | Verdict |
|---|---|---|
| **A** | **The API gateway downloads at intake**, seals into temporary storage, then starts the run | **Chosen** (with the user, 2026-12-16) |
| B | The run downloads as its first journaled step | Rejected: the URL would sit in the Restate journal (run input) for the journal's lifetime; errors arrive only after the run started |
| C | The agent fetches with `fetch_url` / the sandbox downloads | Rejected: `fetch_url` returns content to the model context, the sandbox has no network, the model would see the credential |

A costs SendMessage latency for the download (seconds for typical PDFs); in exchange the credential is used once, in memory, and dropped, and the caller gets an immediate, honest error.

## 4. Design

### API (`proto/laenenai/agentruntime/v1/runtime.proto`)

```proto
message SendMessageRequest {
  ...
  // InputFiles are fetched by the runtime at intake from the app's storage
  // and staged into the sandbox workspace. Each URL is a bearer credential:
  // the runtime never logs it, events it, journals it or shows it to the model.
  repeated InputFile input_files = 8;
}

// InputFile is one presigned GET URL for a file the run should receive.
message InputFile {
  // Name is the file's name in the workspace: one path segment.
  string name = 1;
  // Url is a presigned GET URL on an allowed host.
  string url = 2;
  // Sha256 is the optional hex SHA-256 of the file's content (after age
  // decryption). When set, a mismatch refuses the request.
  string sha256 = 3;
}
```

`dev_files` stays (dev only); both may appear in one request. Names must be unique across both.

### Intake (`internal/apigw`, new package `internal/inputfetch`)

The same order as `stageFiles`, before `Thread.Send`:

1. **Validate everything first, fetch nothing.** Name (`baseName` rules), count (`INPUT_MAX_FILES`, default 20), URL parse, scheme `https` (`http` only with `INPUT_ALLOW_PRIVATE=true`, dev), host in `INPUT_URL_HOSTS` (exact hosts; empty list refuses every input URL), no userinfo, `sha256` well-formed. Any failure → `InvalidArgument`, zero requests made.
2. **Fetch each file**, one at a time:
   - HTTP client with the `netguard` dialer (private, loopback, link-local and metadata IPs refused unless `INPUT_ALLOW_PRIVATE`), **redirects refused**, timeout `INPUT_FETCH_TIMEOUT` (default 2 min per file), no cookies, no forwarded auth headers.
   - Size: `Content-Length` checked up front when present; the body always read through a limit of `INPUT_MAX_BYTES` per file (default 100 MiB) and `INPUT_MAX_TOTAL_BYTES` per request (default 500 MiB).
3. **One pass, no plaintext on disk:** `body → (age decrypt when the stream starts with the age header) → limit + sha256 + count → SealedStore.Put(tenant, thread, uploads/<thread>/<random>/<name>)`. A streaming decrypt replaces today's in-memory `agex.DecryptIfEncrypted` for this path.
4. **After Put:** a hash mismatch or an over-limit body → delete the object, refuse the request. A failure part-way through deletes every object this request already stored.
5. Each file becomes a `StageFile`, exactly like a dev file, so staging, the unexported-files rule and archiving need no change.

### Errors (Connect codes; messages name the file, never the URL)

| Case | Code | Message |
|---|---|---|
| Bad name, host not allowed, malformed URL | `InvalidArgument` | `input "a.pdf": host not allowed` |
| S3 answers 403 / 404 / 400 | `FailedPrecondition` | `input "a.pdf": the link was refused or has expired` |
| Too large | `ResourceExhausted` | `input "a.pdf": larger than 100 MiB` |
| Hash mismatch | `InvalidArgument` | `input "a.pdf": content does not match sha256` |
| Timeout, 5xx, network | `Unavailable` | `input "a.pdf": could not be downloaded` |
| Encrypted to us but undecryptable | `InvalidArgument` | `input "a.pdf": cannot be decrypted` |

The underlying error (which may contain the URL) is never wrapped into the response or logged; logs carry tenant, thread, file name, size and the code only.

### Audit

One record per request with inputs, on `audit.<tenant>.input`: thread, run, and per file `{name, size, sha256}`. No URL, no host.

### Development

- `cmd/devissuer` gains `POST /input`: stores a local file in the dev SeaweedFS bucket and returns a presigned GET URL (15 min).
- `artctl chat --input-urls`: `/attach` uploads through the dev issuer and sends a URL instead of inline bytes. `/attach-url <url> [name]` sends a link you already have.
- `scripts/dev.sh` sets `INPUT_URL_HOSTS=127.0.0.1`, `INPUT_ALLOW_PRIVATE=true`.

### Tests (named, must fail when the feature is removed)

- `TestInputFromPresignedURL`: SeaweedFS testenv; the PDF lands sealed, stages into the workspace, byte-equal.
- `TestInputHostNotAllowedMakesNoRequest`, `TestInputRedirectRefused`, `TestInputExpiredLinkFailsClearly` (a real expired SeaweedFS presign).
- `TestInputTooLarge` (with and without `Content-Length`), `TestInputHashMismatchDeletesObject`, `TestInputFailureCleansUpEarlierFiles`.
- `TestInputAgeEncryptedIsDecryptedAtIntake`.
- `TestInputURLNeverLeaks`: a URL with a unique marker; assert it appears in no log output, event, audit record, error message or Restate state.
- `TestNoPlaintextOnDiskForInputs`: TMPDIR scan, as for exports.

## 5. Decisions (Claude's calls unless marked)

1. **Approach A** *(the user's choice, 2026-12-16)*.
2. **Copy at intake, not reference:** the file is immutable for the thread's life and the link may expire right after (matches §13a rule 3).
3. **Separate host allowlist** (`INPUT_URL_HOSTS`) from outputs: reading and writing buckets may differ.
4. **No separately signed manifest.** §13a rule 2 asked for one, mainly to carry classification labels. Labels now travel in the run token (§17a), which the app signs; the presigned URL is itself signed by the app's storage. A manifest would add a second signature with nothing new to protect. §13a is amended accordingly.
5. **Sequential downloads** in the first version; parallel fetching is an easy later change if latency matters.

## 6. Left to the builder

Package layout inside `internal/inputfetch`, the streaming age reader's shape, the exact limit-reader composition, and the dev CLI's UX wording.

## 7. Related, separate work (not in this design)

- **sandboxd spools the workspace archive in plaintext to node disk** (`internal/sandbox/node/daemon.go` `writeArchive`): fix to one-pass sealing.
- **Ending a thread deletes its temporary objects** (or destroys the thread key).
- **Base image vs design §14:** the image lacks `tesseract`, Docling, pdfplumber and Node, which §14 lists. Scanned PDFs need OCR.
