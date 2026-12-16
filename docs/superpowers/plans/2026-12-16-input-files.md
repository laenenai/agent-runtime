# Input Files from Presigned URLs — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `SendMessage` accepts `input_files: [{name, url, sha256?}]`; the API gateway downloads each presigned GET URL at intake, seals it into the thread's temporary storage, and the file appears in the sandbox as `/workspace/<name>`.

**Architecture:** A new package `internal/inputfetch` validates and fetches (netguard dialer, no redirects, limits, streaming age decryption, SHA-256) straight into `natsx.SealedStore`. `internal/apigw` calls it before `Thread.Send`, turns its typed errors into Connect codes, and stages the results exactly like dev files. Dev tooling (dev issuer, CLI) produces real SeaweedFS presigned GETs.

**Tech Stack:** Go, connect-go/buf, NATS object store (`natsx.SealedStore`), `filippo.io/age`, SeaweedFS 4.57 testenv, AWS SigV4 query presigning (stdlib only).

**Spec:** `docs/specs/2026-12-16-input-grants-design.md` (approved 2026-12-16). Read §2 anti-goals and §4 before any task.

## Global Constraints

- A presigned URL never appears in a log line, event, audit record, error message, model context, Restate state or journal. Errors name the file, never the URL.
- Plaintext of an input never touches disk outside `SealedStore`: one pass `body → (age decrypt) → limit + sha256 + count → SealedStore.Put`.
- Defaults: `INPUT_MAX_FILES=20`, `INPUT_MAX_BYTES=104857600` (100 MiB per file), `INPUT_MAX_TOTAL_BYTES=524288000` (500 MiB per request), `INPUT_FETCH_TIMEOUT=2m` per file. `INPUT_URL_HOSTS` empty = every input URL refused. `INPUT_ALLOW_PRIVATE=false` (dev sets true).
- Scheme `https` only, except `http` when `INPUT_ALLOW_PRIVATE=true`. Redirects refused. No userinfo in URLs.
- Object key: `uploads/<thread>/<random>/<name>` (same as dev files: `uploadsPrefix`, `randomName`, `baseName` in `internal/apigw/server.go`).
- Names unique across `dev_files` and `input_files` of one request.
- Standard library for SigV4 presigning; `filippo.io/age` already in go.mod. No other new dependency.
- Run Go through mise; integration tests skip under `-short`; never build tags.

## Review Focus

1. **URL in an error chain.** `*url.Error` from `net/http` embeds the full URL; wrapping it with `%w` leaks it. Every error leaving `inputfetch` is one of its typed errors with the file name only. Pinned by `TestInputURLNeverLeaks` (Task 3) and `TestFetchErrorsCarryNoURL` (Task 2).
2. **A body larger than its `Content-Length`, or no `Content-Length`.** The limit applies to bytes read, not the header. Pinned by `TestInputTooLarge` (Task 2) with both cases.
3. **Partial failure.** File 2 of 3 fails: file 1's object is already stored and must be deleted; nothing staged, no run started. Pinned by `TestInputFailureCleansUpEarlierFiles` (Task 2) and `TestSendMessageInputFailureStartsNoRun` (Task 3).
4. **Host allowlist bypass.** `https://allowed.example@evil/`, uppercase host, trailing dot, IP literal of an allowed name, port variants. Host compare is exact on `url.Hostname()` lowercased, trailing dot stripped; userinfo refused. Pinned by `TestValidateRefusesHostTricks` (Task 2).
5. **An S3 error page served with 200 or a redirect to a login page.** Redirect → refused, 200 HTML is stored as the file (the caller's problem) unless `sha256` is given → mismatch. Pinned by `TestInputRedirectRefused` and `TestInputHashMismatchDeletesObject` (Task 2).

---

### Task 1: Building blocks — sealed delete, presigned GET, streaming age

**Files:**
- Modify: `internal/natsx/sealed.go` (add `Delete`)
- Modify: `internal/s3post/s3post.go` (add `PresignGet`)
- Modify: `internal/agex/agex.go` (add `DecryptReader`)
- Test: `internal/natsx/sealed_test.go`, `internal/s3post/s3post_test.go`, `internal/agex/agex_test.go`

**Interfaces:**
- Produces:
  - `func (s *SealedStore) Delete(ctx context.Context, tenant, thread, name string) error` — validates like `Put`; deleting a missing object returns nil.
  - `func PresignGet(cfg Config, key string, ttl time.Duration, now time.Time) (string, error)` — AWS SigV4 query presign (`X-Amz-Algorithm=AWS4-HMAC-SHA256`, `X-Amz-Expires` = ttl seconds, max 7 days), path-style `<Endpoint>/<Bucket>/<key>`, `UNSIGNED-PAYLOAD`.
  - `func DecryptReader(r io.Reader, identity *age.X25519Identity) (io.Reader, error)` — peeks the first bytes (via `bufio.Reader`); age header (`age-encryption.org/v1`) → `age.Decrypt`, otherwise the plaintext reader unchanged. Encrypted with a nil identity or the wrong key → error.

- [ ] **Step 1: Write the failing tests**
  - `TestSealedDelete`: Put then Delete then Stat → `jetstream.ErrObjectNotFound`; Delete of a missing name → nil; Delete with another tenant → error.
  - `TestPresignGetAgainstSeaweed` (testenv SeaweedFS, skips under `-short`): put an object with the testenv credential, `PresignGet(…, 5*time.Minute, time.Now())`, plain `http.Get` → 200 and the bytes; a URL presigned with `now = time.Now().Add(-10*time.Minute)` and ttl 1 min → 403.
  - `TestDecryptReader`: plaintext passes through byte-equal; age-encrypted to the identity → plaintext; encrypted to another key → error; encrypted with nil identity → error.
- [ ] **Step 2: Run them, see each fail** — `mise exec -- go test ./internal/natsx/ ./internal/s3post/ ./internal/agex/ -run 'TestSealedDelete|TestPresignGetAgainstSeaweed|TestDecryptReader' -count=1`
- [ ] **Step 3: Implement the three functions**
- [ ] **Step 4: Run the tests, all pass; `mise run lint`**
- [ ] **Step 5: Commit** `feat(input): sealed delete, SigV4 presigned GET, streaming age decryption`

### Task 2: `internal/inputfetch` — validate and fetch into sealed storage

**Files:**
- Create: `internal/inputfetch/inputfetch.go`, `internal/inputfetch/errors.go`
- Test: `internal/inputfetch/inputfetch_test.go` (httptest servers), `internal/inputfetch/seaweed_test.go` (testenv SeaweedFS)

**Interfaces:**
- Consumes: Task 1's `SealedStore.Delete`, `agex.DecryptReader`, `s3post.PresignGet` (tests); `netguard.ClientWithPolicy`, `netguard.PublicOnly`.
- Produces:
  ```go
  type Config struct {
      AllowedHosts  []string            // INPUT_URL_HOSTS, exact host names
      AllowPrivate  bool                // INPUT_ALLOW_PRIVATE
      MaxFiles      int                 // default 20
      MaxBytes      int64               // per file, default 100 MiB
      MaxTotalBytes int64               // per request, default 500 MiB
      Timeout       time.Duration       // per file, default 2m
      Identity      *age.X25519Identity // optional: decrypts inputs encrypted to the runtime
  }
  type File struct{ Name, URL, SHA256 string }
  type Stored struct {
      Name, ObjectKey, SHA256 string // SHA256 of the plaintext, hex
      Size                    int64
  }
  func New(cfg Config) *Fetcher                       // applies defaults
  func ConfigFromEnv() (Config, error)                // reads the INPUT_* variables; malformed → error
  func (f *Fetcher) Validate(files []File) error      // no network
  func (f *Fetcher) Fetch(ctx context.Context, store *natsx.SealedStore, tenant, thread, prefix string, files []File) ([]Stored, error)
  ```
  `Fetch` calls `Validate` first, stores each file under `prefix + <random> + "/" + name` (prefix supplied by apigw: `uploads/<thread>/`), downloads sequentially, and on any error deletes every object it stored in this call.
- Errors (`errors.go`): one exported type `*Error{File string; Kind Kind}` with `Kind` constants `KindInvalid`, `KindHostNotAllowed`, `KindRefused`, `KindTooLarge`, `KindHashMismatch`, `KindUnavailable`, `KindUndecryptable`. `Error()` returns exactly the spec §4 messages, e.g. `input "a.pdf": the link was refused or has expired`. No other error type leaves the package; underlying causes are dropped, never wrapped.

- [ ] **Step 1: Write the failing tests** (httptest unless noted)
  - `TestValidateRefusesHostTricks`: hosts `["s3.example"]`; refused with `KindHostNotAllowed` or `KindInvalid` and zero requests to a counting server: `https://s3.example@evil.example/x`, `https://evil.example/x`, `ftp://s3.example/x`, `http://s3.example/x` (AllowPrivate=false), a 21st file, duplicate names, name `../x`, bad `sha256` (`"zz"`). Accepted: `https://S3.EXAMPLE./x` and `https://s3.example:9443/x`.
  - `TestInputFromPresignedURL` (seaweed_test.go): presign two objects (a PDF-sized random 3 MiB blob and a small text), Fetch → two `Stored`; `store.Get` returns byte-equal content; `SHA256` matches.
  - `TestInputExpiredLinkFailsClearly` (seaweed_test.go): expired presign → `KindRefused`, message `input "a.pdf": the link was refused or has expired`.
  - `TestInputRedirectRefused`: server answers 302 → `KindRefused`; the redirect target server receives zero requests.
  - `TestInputTooLarge`: MaxBytes 1 KiB; server A sends `Content-Length: 4096` → `KindTooLarge` without reading the body; server B streams 4 KiB with no Content-Length → `KindTooLarge`; no object remains in the store for either.
  - `TestInputTotalTooLarge`: MaxTotalBytes 3 KiB, two 2 KiB files → `KindTooLarge` on the second; the first is deleted.
  - `TestInputHashMismatchDeletesObject`: correct body, wrong `sha256` → `KindHashMismatch`; store has no object under the prefix.
  - `TestInputFailureCleansUpEarlierFiles`: 3 files, the third returns 500 → `KindUnavailable`; the store lists nothing under the prefix.
  - `TestInputAgeEncryptedIsDecryptedAtIntake`: body age-encrypted to `Config.Identity` → stored plaintext equals the original; with a different identity → `KindUndecryptable`.
  - `TestFetchErrorsCarryNoURL`: for each failing case above, `err.Error()` and `fmt.Sprintf("%+v", err)` do not contain the URL's host, path or query (use a URL with marker `SECRETMARKER` in the query).
  - `TestNoPlaintextOnDiskForInputs`: `t.Setenv("TMPDIR", dir)`; fetch a body containing `PLAINMARKER`; after Fetch, no file under `dir` contains the marker.
- [ ] **Step 2: Run them, see each fail** — `mise exec -- go test ./internal/inputfetch/ -count=1`
- [ ] **Step 3: Implement** — HTTP client from `netguard.ClientWithPolicy(cfg.Timeout, policy)` with `CheckRedirect` returning `http.ErrUseLastResponse` (a 3xx is then `KindRefused`); per-file `context.WithTimeout`; status 400/401/403/404 → `KindRefused`, other non-2xx and transport errors → `KindUnavailable`; reader chain `io.LimitReader(body, min(MaxBytes, remainingTotal)+1)` → `DecryptReader` → `io.TeeReader` into sha256 + counter → `store.Put`. Decide "too large" from the counter after Put (then Delete) and from `Content-Length` before reading.
- [ ] **Step 4: Run tests WITHOUT `-short`, all pass; `mise run lint`**
- [ ] **Step 5: Commit** `feat(input): fetch presigned input URLs into sealed temporary storage`

### Task 3: API — `input_files` on SendMessage, errors, audit

**Files:**
- Modify: `proto/laenenai/agentruntime/v1/runtime.proto` (+ `mise run generate`; commit `gen/`)
- Modify: `internal/apigw/server.go` (intake), `cmd/apigw/main.go` (config from env)
- Modify: `internal/audit/audit.go` (input record)
- Modify: `docs/specs/2026-12-15-agent-runtime-design.md` §13a rule 2 (amended: labels come from the run token; no per-file manifest — see the input design §5 decision 4), `README.md` env table
- Test: `internal/apigw/server_test.go`, `internal/apigw/input_integration_test.go`, `internal/audit/audit_test.go`

**Interfaces:**
- Consumes: Task 2's `inputfetch.New`, `ConfigFromEnv`, `Validate`, `Fetch`, `*inputfetch.Error`.
- Produces:
  - proto: `repeated InputFile input_files = 8;` on `SendMessageRequest`; `message InputFile { string name = 1; string url = 2; string sha256 = 3; }` with the comments from spec §4.
  - `apigw.Config.Inputs *inputfetch.Fetcher` (nil → any `input_files` refused with `FailedPrecondition`, `input files are not configured`).
  - `audit.InputRecord{Tenant, Thread, Run string; Files []InputFileRecord}`, `InputFileRecord{Name string; Size int64; SHA256 string}`, `func InputSubject(tenant string) string` = `audit.<tenant>.input`, `func PublishInput(ctx, js, rec InputRecord) error`.

- [ ] **Step 1: Write the failing tests**
  - `TestSendMessageStagesInputFiles` (integration, SeaweedFS + NATS): request with two `input_files` → the run's staged files include both names at `uploads/<thread>/…`; sandbox read of `/workspace/<name>` is byte-equal (reuse the existing apigw/agent integration harness that stages dev files).
  - `TestSendMessageInputErrorCodes`: table over `inputfetch.Kind` → Connect code (`KindInvalid`/`KindHostNotAllowed`/`KindHashMismatch`/`KindUndecryptable` → `InvalidArgument`, `KindRefused` → `FailedPrecondition`, `KindTooLarge` → `ResourceExhausted`, `KindUnavailable` → `Unavailable`) and the message equals `Error()`.
  - `TestSendMessageInputFailureStartsNoRun`: a failing input → no `Thread.Send` call recorded by the fake sender, no object under the thread's uploads prefix.
  - `TestSendMessageDuplicateNamesAcrossDevAndInputFiles` → `InvalidArgument`, zero fetches.
  - `TestInputURLNeverLeaks` (integration): URL query carries `SECRETMARKER`; after a successful run and after a failing one, the marker is absent from captured `slog` output, every RUN_EVENTS message, every AUDIT_EVENTS message, the Connect error, and Restate state of the Thread and Run (read through the testenv's admin query as the existing `StateKeys` test does).
  - `TestAuditInputRecord`: a successful intake publishes one record on `audit.<tenant>.input` with name, size, sha256 and no URL or host.
- [ ] **Step 2: Run them, see each fail** — `mise exec -- go test ./internal/apigw/ ./internal/audit/ -count=1`
- [ ] **Step 3: Implement** — in `SendMessage`, after `dev_files` validation: names-unique check across both lists, `Inputs.Validate`, then `Inputs.Fetch(ctx, store, tenant, thread, uploadsPrefix+thread+"/", files)`; map `*inputfetch.Error` to codes as tested; append `StageFile{ObjectKey, Path: Name}` to the dev-file stages; publish the audit record after the run ID is known. `cmd/apigw` builds the fetcher from `inputfetch.ConfigFromEnv()` with the existing input identity; a config error is a startup error.
- [ ] **Step 4: Run tests WITHOUT `-short` and `mise run lint`; update §13a and the README env table (`INPUT_URL_HOSTS`, `INPUT_ALLOW_PRIVATE`, `INPUT_MAX_FILES`, `INPUT_MAX_BYTES`, `INPUT_MAX_TOTAL_BYTES`, `INPUT_FETCH_TIMEOUT`)**
- [ ] **Step 5: Commit** `feat(input): SendMessage accepts presigned input URLs, fetched and sealed at intake`

### Task 4: Dev tooling — issuer presigns, CLI sends links

**Files:**
- Modify: `cmd/devissuer/main.go` (`POST /input`), `internal/cli/chat/chat.go` (`--input-urls`, `/attach-url`), `cmd/artctl/main.go` (flag), `scripts/dev.sh` (env)
- Test: `cmd/devissuer/main_test.go` (or the existing issuer test file), `internal/cli/chat/chat_test.go`

**Interfaces:**
- Consumes: Task 1's `s3post.PresignGet`; Task 3's proto `InputFile`.
- Produces:
  - dev issuer `POST /input?name=<name>` with the file as the body → stores it in the dev bucket under `inputs/<random>/<name>` and returns `{"name": "...", "url": "<presigned GET, 15 min>", "sha256": "<hex>"}`. Loopback only, like `/token`; body limit 100 MiB.
  - `artctl chat --input-urls`: `/attach <path>` uploads through `POST /input` and queues an `InputFile` instead of a `DevFile`. `/attach-url <url> [name]` queues an `InputFile` (name defaults to the URL path's base name, validated like `/attach`). The CLI never prints a URL it queued; it prints `attached <name> (link)`.
  - `scripts/dev.sh` sets for apigw: `INPUT_URL_HOSTS=127.0.0.1`, `INPUT_ALLOW_PRIVATE=true`.

- [ ] **Step 1: Write the failing tests**
  - `TestIssuerInputPresigns` (SeaweedFS testenv): POST a file → JSON with name and sha256; `http.Get(url)` returns the bytes.
  - `TestAttachWithInputURLsQueuesLink`: with the flag and a fake issuer, `/attach f.pdf` → the next SendMessage carries one `InputFile{Name:"f.pdf"}` and no `DevFile`; REPL output does not contain the URL.
  - `TestAttachURLCommand`: `/attach-url https://h/p/a.pdf` → `InputFile{Name:"a.pdf"}`; `/attach-url https://h/p/a.pdf b.pdf` → name `b.pdf`; `/attach-url https://h/` → usage error.
- [ ] **Step 2: Run them, see each fail**
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run tests WITHOUT `-short`, `mise run lint`**
- [ ] **Step 5: Commit** `feat(input): dev issuer presigns inputs; artctl sends links (--input-urls, /attach-url)`

The lead then restarts `mise run dev` and checks live: `artctl chat --input-urls`, `/attach` a PPTX, ask the doc-converter skill for a PDF, `/get` it; and `/attach-url` with an expired link → the clear error.
