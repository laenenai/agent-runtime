# kin-skills-v1 R1 Foundations Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The runtime accepts Kin-signed thread settings and message tokens,
mints EdDSA call tokens, hashes skills with skill hash v1, and proves it
against a fake Kin and the contract's conformance list.

**Architecture:**
- **Kin verification:** a new `internal/kinauth` package verifies every
  Kin-signed object through a per-issuer registry: pinned JWKS, allowed
  `typ`s and the deployment id as `aud`. It decodes the payloads strictly into
  Go structs named after the proto fields.
- **Thread settings:** they live in the existing `Thread` virtual object.
  `SendMessage` gains a Kin path beside the legacy run-token path, which stays
  until R2.
- **Call tokens:** minted by the existing `toolauth.Signer` keys, under
  their own `typ`.

**Tech Stack:** Go 1.27, go-jose v4, Restate Go SDK, NATS KV (replay),
Connect (runtime API), `golang.org/x/text/unicode/norm` (NFC tables 17.0.0,
allowed since ≥ 16.0.0), YAML (`gopkg.in/yaml.v3`, already a dependency of
gatewayctl).

**Spec:** `docs/contracts/kin-skills-v1/README.md` at `6b5bb4f` (§2, §3.1,
§4, §11.1, §12e bounds, §14); roadmap
`docs/superpowers/plans/2026-12-16-kin-runtime-roadmap.md`.

## Global Constraints

- **Deployment id:** `^[A-Za-z0-9._:-]{1,128}$`. Dev uses `agent-runtime:dev`.
- **Kin-signed objects:**
  - `alg` must be `ES256`; every other `alg`, `none` included, is refused;
  - the `jku`, `x5u`, `x5c` and `jwk` headers are ignored, and a `crit`
    header is refused;
  - `typ` is checked everywhere: `kin-thread-settings+jwt`,
    `kin-message+jwt`, `kin-approval+jwt`, `kin-control+jwt`.
- **Leeway:** ±60 s on every `iat`, `nbf` and `exp` check.
- **Lifetimes, checked from `iat`:** a message token lives 900 s, a call
  token 60 s, an approval or control command 300 s; the settings document has
  no `exp`. An object is refused when its `iat` is more than 60 s in the
  future, when `exp − iat` exceeds its maximum, or when `exp` is more than
  the maximum plus 60 s after now.
- **Size:** a token over 2,048 bytes encoded is refused, and so is a settings
  document over 8,192 bytes.
- **Unknown `kid`:** refetch the issuer's JWKS at most once per 60 s per
  issuer, then refuse.
- **Call token:**
  - `typ: runtime-call+jwt`, EdDSA only;
  - `iss` = the deployment id;
  - `exp − iat` ≤ 60 s, minted at exactly 60 s;
  - claims `sub`, `tenant`, `thread`, `space`, `mjti`, `act {kind,name,hash}`,
    `scope`, `agent` and `grant` (only when the message token has them),
    `jti`, `iat` and `exp`.
- **Message token claims:** `iss`, `aud`, `sub`, `tenant`, `thread`,
  `settings_version`, `inputs` (`sha256:<64 hex>`), `jti`, `iat`, `exp`,
  `agent` (`^[a-z]{2,4}_[0-9A-HJKMNP-TV-Z]{26}$`), `grant` (only with
  `agent`) and `ctx`. Nothing else is allowed.
- **`ctx` bounds:**
  - ≤ 16 keys;
  - key `^[a-z][a-z0-9_]{0,31}$`;
  - value `^[A-Za-z0-9._:-]{1,128}$`;
  - ≤ 768 bytes as compact JSON;
  - the keys `tenant`, `space`, `thread`, `mjti`, `agent` and `grant` are
    reserved;
  - a message key overrides the thread's key.
- **Settings members** (exact): `iss`, `aud`, `iat`, `thread`, `tenant`,
  `space`, `owner`, `settings_version` (1 … 2^53−1), `ceiling`, `limits`,
  `approval_wait_seconds` (0 … 86,400), `approval_hold_seconds`
  (0 … 604,800, required), `ctx`, `model_policy`.
  - `limits`, all required: `model_calls` 1 … 1,000; `seconds` 1 … 7,200;
    `max_approvals_per_run` 0 … 100; `max_run_seconds` 60 … 604,800 and
    ≥ `seconds`.
  - A cost limit, or any unknown member at any depth, is refused.
- **Labels:** `public < internal < confidential < restricted`; compartments
  `^[a-z0-9]+(-[a-z0-9]+)*$`, ≤ 64 chars, ≤ 32 per label. A covers B iff
  `A.level ≥ B.level` and `A.comp ⊇ B.comp`; the join takes the max level and
  the union of compartments.
- **Skill hash v1:**
  - Unicode **16.0.0** for the general category (Cn, Cc, Cf) and simple case
    folding (C + S) from `reference/ucd/CaseFolding-16.0.0.txt`;
  - NFC tables ≥ 16.0.0;
  - bounds: 20 MiB compressed, 108 MiB tar stream, 100 MiB of file data,
    2,000 entries, a 64 KiB extended header, and a path of ≤ 255 bytes in
    ≤ 16 segments.
- **Never log or return** a token, a signature, a settings payload or `ctx`
  values together with a person id. Refusals across the trust boundary are
  one sentinel each; the reason goes only into a local debug counter label
  (not the value).
- **Production configuration refuses a `dev: true` issuer entry**, and a Kin
  entry without a client-cert pin.

## Review Focus

1. **Duplicate JSON members** in a JWS payload or header
   (`{"aud":"A","aud":"B"}`): refused. Go's decoder would otherwise take the
   last one. Test in Task 4.
2. **Number shapes:** `settings_version` as `1.0`, `1e3`, a negative number,
   2^53 or a string is refused, and 2^53−1 is accepted. The same applies to
   `iat`, `exp` and the limits. Test in Task 5.
3. **Clock edges:** `iat` = now+60 s is accepted and now+61 s refused; a
   message token with `exp − iat` = 900 is accepted and 901 refused. Test in
   Task 4.
4. **JWKS flood:** 100 tokens with random unknown `kid`s cause at most one
   JWKS fetch per 60 s per issuer. Test in Task 4.
5. **Racing settings:** concurrent `UpdateThreadSettings` with versions 3 and
   2 always end at version 3; `CreateThread` with the same thread id under
   another tenant answers `already_exists`. Test in Task 7.

---

## File Structure

- `docs/contracts/kin-skills-v1/conformance/`:
  - `tests.yaml`: the language-neutral §14 list;
  - `README.md`: its format;
  - `runtime-reference.md`: deliverable (a).
- `internal/conformance/`: the loader for the list, plus a coverage test that
  maps the runtime's R1 IDs to Go tests.
- `internal/jcs/`: RFC 8785 with the contract profile.
- `internal/skillhash/`: skill hash v1, plus `ucd/` with the generated
  Unicode 16.0.0 tables.
- `internal/labels/`: levels, cover and join.
- `internal/kinauth/`:
  - `registry.go`: issuers and config;
  - `jws.go`: the common checks;
  - `settings.go`: the thread settings document;
  - `message.go`: the message token;
  - `calltoken.go`: the call-token minter;
  - `effective.go`: the stricter-of rule;
  - `inputs.go`: the §11.1 manifest.
- `internal/kinclient/`: the Connect-JSON client for Kin's
  `GetThreadSettings`.
- `internal/kinfake/`: the fake Kin test server.
- `proto/laenenai/agentruntime/threads/v1/threads.proto`: a byte-identical
  copy of the contract's file.
- `internal/apigw/kin.go`: the `CreateThread` and `UpdateThreadSettings`
  handlers and the Kin path of `SendMessage`.
- `internal/agent/thread.go`: settings state on the `Thread` object, and
  limits read per step.
- `cmd/devissuer/`: the Kin-shaped dev issuer.
- `deploy/dev/kin-issuers.yaml` and `scripts/dev.sh`: the dev configuration.

---

### Task 1: Conformance list from §14

**Files:**
- Create: `docs/contracts/kin-skills-v1/conformance/tests.yaml`, `docs/contracts/kin-skills-v1/conformance/README.md`
- Create: `internal/conformance/list.go`, `internal/conformance/list_test.go`

**Interfaces:**
- Produces:
  - `type Test struct { ID, Section, Side, Phase, Given, When, Then, Status string; Refs []string }`;
  - `func Load(path string) ([]Test, error)`;
  - `func RuntimeTests(phase string) []Test`.
  Side is `runtime|kin|both`; Status is `specified|stub`.

- [ ] **Step 1: Write `tests.yaml`.**
  - One entry per §14 bullet, split per assertion, with IDs `<AREA>-<n>`.
  - R1 entries are `specified`. They give exact inputs and expected answers:
    `SH-*` (one per fixture path in `fixtures/expected.json`), `DEP-1..4`,
    `TYP-1`, `ALG-1..2`, `REP-1`, `LIF-1..4`, `SET-1..3`, `INP-1..4` (with
    the §11.1 vector), `SIZE-1..2` (2,049 refused, 2,048 accepted) and
    `CTX-1` (bounds).
  - Every other entry is `stub`, with ID, section, side and phase (R2–R8,
    from the roadmap) and the §14 sentence as `then`.
- [ ] **Step 2: Write `list_test.go`.** `TestListParses` loads the file and
  asserts IDs are unique and match `^[A-Z]{2,5}-[0-9]+$`, and every entry has
  a side in the set and a phase in `R1..R8`. `TestR1RuntimeCovered` asserts
  every `specified` runtime or both test with phase `R1` appears in
  `covered` (a map in `list_test.go` from ID to Go test name, filled as
  Tasks 2–13 land), so a test-list ID can't be left without a runner.
- [ ] **Step 3: Run** `go test ./internal/conformance/`. Expected: FAIL on
  coverage (map empty).
- [ ] **Step 4: Implement `Load` and `RuntimeTests`.** Use yaml.v3 with
  `KnownFields(true)`. Mark `TestR1RuntimeCovered` `t.Skip` until Task 13,
  which removes the skip.
- [ ] **Step 5: Run** `go test ./internal/conformance/`. Expected: PASS.
- [ ] **Step 6: Commit:** `docs(contract): language-neutral conformance list (§14)`.

### Task 2: JCS and the input manifest digest

**Files:**
- Create: `internal/jcs/jcs.go`, `internal/jcs/jcs_test.go`
- Create: `internal/kinauth/inputs.go`, `internal/kinauth/inputs_test.go`
- Create: `internal/labels/labels.go`, `internal/labels/labels_test.go`

**Interfaces:**
- Produces:
  - `func jcs.Canonicalize(v []byte) ([]byte, error)`, which refuses per the
    contract profile (§9.1): non-I-JSON numbers, duplicate members, lone
    surrogates;
  - `type labels.Label struct { Level string; Compartments []string }`, with
    `func labels.Parse(level string, comps []string) (Label, error)`,
    `func (a Label) Covers(b Label) bool` and `func (a Label) Join(b Label) Label`;
  - `type kinauth.InputEntry struct { Set, Name, SHA256 string; Label labels.Label }`,
    with `func kinauth.InputsDigest(entries []InputEntry) (string, error)`
    and `func kinauth.StartLabel(entries []InputEntry) labels.Label`.

- [ ] **Step 1: Tests.**
  - `TestJCSVectors` runs every entry of
    `docs/contracts/kin-skills-v1/fixtures/jcs-vectors.json`: the hash, or
    the refusal code (for example `unsafe_number`), matches.
  - `TestInputsVector` asserts the §11.1 vector: `brief.pdf` (content
    `brief`, `internal`) and `salaries.xlsx` (content `salaries`,
    `confidential`, `{hr}`) give
    `sha256:dcf5ceff46d42a0b57f5f7c6631f5c0024b65f93ba772e68342381b95d9e71a5`.
  - `TestInputsRefusals`: a duplicate name within a set is refused, and so
    are unsorted or duplicate compartments.
  - `TestLabels`: `internal` does not cover `confidential{hr}`; the join of
    `internal{a}` and `confidential{b}` is `confidential{a,b}`; an unknown
    level is refused.
  - `TestStartLabelEmpty` = `public{}`.
- [ ] **Step 2: Run** `go test ./internal/jcs/ ./internal/kinauth/ ./internal/labels/`. Expected: FAIL (undefined).
- [ ] **Step 3: Implement.**
  - Write JCS by hand per RFC 8785: ES6 number formatting via
    `strconv.FormatFloat(f,'g',-1,64)` with the RFC's exponent rules, and
    members sorted by UTF-16 code units.
  - Sort the manifest entries by `set`, then by `name` bytes.
- [ ] **Step 4: Run the same command.** Expected: PASS, 15/15 vectors.
- [ ] **Step 5: Commit:** `feat(jcs): RFC 8785 contract profile, input manifest digest, labels`.

### Task 3: Skill hash v1

**Files:**
- Create: `internal/skillhash/hash.go`, `internal/skillhash/unicode.go`,
  `internal/skillhash/ucd/gen.go` (`//go:generate`),
  `internal/skillhash/ucd/tables.go` (generated)
- Create: `docs/contracts/kin-skills-v1/reference/ucd/DerivedGeneralCategory-16.0.0.txt`
  (vendored from `https://www.unicode.org/Public/16.0.0/ucd/extracted/`),
  with its sha256 added to `VENDORED.md`
- Modify: `internal/skills/source.go`, `cmd/devissuer/main.go`,
  `cmd/skillbundle/main.go`, and the tests that call
  `skills.CanonicalHash` (listed by `grep -rln CanonicalHash`); delete
  `CanonicalHash` and `writeCanonicalTar` from `internal/skills/hash.go`
- Test: `internal/skillhash/hash_test.go`

**Interfaces:**
- Produces:
  - `func skillhash.FromDir(fsys fs.FS) (Result, error)`;
  - `func skillhash.FromBundle(r io.Reader) (Result, error)`, which reads at
    most 20,971,520 compressed bytes;
  - `type Result struct { Hash string; Manifest []byte; Files []File }`;
  - `type File struct { Path string; Mode fs.FileMode; Data []byte }`;
  - `type Refusal struct { Code string }`, which implements `error`; codes
    as in `fixtures/expected.json` (for example `case_collision`).
  - `skills.WriteBundle` stays, for `skill-bundle.sh`.

- [ ] **Step 1: Test.** `TestFixtures` reads
  `docs/contracts/kin-skills-v1/fixtures/expected.json`:
  - asserts `skillhash == "v1"` and `unicode == "16.0.0"`;
  - for each of the 50 fixtures, a directory path goes through `FromDir`
    and a `.tar.gz` through `FromBundle`;
  - asserts `Hash` equals `expect.hash`, or `errors.As(err, &Refusal{})`
    with `Code == expect.refused`;
  - asserts each `NN-*.manifest.txt` equals `Result.Manifest` byte for byte.
  `TestUnicodeTables` asserts U+1F80 folds to itself (simple folding) and a
  code point assigned only in 17.0.0 (U+1CEC0) counts as Cn.
- [ ] **Step 2: Run** `go test ./internal/skillhash/`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - `gen.go` parses `DerivedGeneralCategory-16.0.0.txt` (Cn/Cc/Cf ranges)
    and `CaseFolding-16.0.0.txt` (statuses C and S) into sorted range
    tables in `tables.go`. Never use the stdlib `unicode` package for these
    checks, because it is 17.0.0.
  - `hash.go` follows §4.2–§4.6 in the order the reference does
    (`reference/skillhash.py`): `check_path`, `fold_key`, `entry_path`,
    `manifest`, `from_bundle`.
- [ ] **Step 4: Run** `go test ./internal/skillhash/` and `go test ./internal/skills/... ./cmd/...`. Expected: PASS, with 50 fixtures and all manifests equal.
- [ ] **Step 5: Commit:** `feat(skills): skill hash v1 replaces the tar-based CanonicalHash (§4)`.

### Task 4: Issuer registry and common JWS checks

**Files:**
- Create: `internal/kinauth/registry.go`, `internal/kinauth/jws.go`, `internal/kinauth/jws_test.go`

**Interfaces:**
- Produces:
  - `type Issuer struct { Iss, JWKSURL, DeploymentID, ClientCertSHA256 string; Typs []string; Dev bool }`;
  - `func LoadIssuers(path string, production bool) (*Registry, error)`;
  - `func (r *Registry) Lookup(iss string) (Issuer, bool)`;
  - `func (r *Registry) Verify(ctx context.Context, raw, typ string, maxLife time.Duration, now time.Time) (payload []byte, iss Issuer, err error)`,
    where a `maxLife` of 0 means no `exp` is allowed;
  - `var ErrRefused = errors.New("kinauth: refused")`;
  - the constants `Leeway = 60*time.Second`, `MaxTokenBytes = 2048`,
    `MaxSettingsBytes = 8192`.
  - Config file YAML: `deployment_id`, then `issuers: [{iss, jwks_url, typs, client_cert_sha256, dev}]`.

- [ ] **Step 1: Tests** (keys minted in-test with ES256, plus Ed25519 and
  HS256 for refusals):
  - `TestAlgRefused` (`none`, HS256, RS256, EdDSA);
  - `TestHeaderKeysIgnored` (a `jku` pointing at an attacker JWKS has no
    effect);
  - `TestCritRefused`;
  - `TestTypConfusion` (each of the four typs is refused where another is
    expected);
  - `TestAudMustBeDeployment`;
  - `TestLifetimeEdges`: `iat` at now+60 s accepted and now+61 s refused;
    `exp−iat` of 900 accepted and 901 refused for `maxLife=900s`;
  - `TestNoExpForSettings` (an `exp` present when `maxLife=0` is refused);
  - `TestSizeCap` (2,049 bytes refused, 2,048 accepted);
  - `TestDuplicateMembers` (header or payload with duplicate keys refused);
  - `TestUnknownKidRefetchBounded` (100 random kids, one JWKS fetch counted
    by the `httptest` server);
  - `TestProductionRefusesDev`;
  - `TestProductionRequiresPin`.
  Every refusal asserts `errors.Is(err, ErrRefused)`.
- [ ] **Step 2: Run** `go test ./internal/kinauth/ -run 'Test(Alg|Header|Crit|Typ|Aud|Lifetime|NoExp|Size|Duplicate|UnknownKid|Production)'`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - Parse with `jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})`.
  - Check the size before parsing.
  - Detect duplicate members with a `json.Decoder` token walk (one helper,
    `rejectDuplicates([]byte) error`, used for header and payload).
  - The JWKS cache and refetch follow `internal/authn`'s pattern, per issuer.
- [ ] **Step 4: Run the same command.** Expected: PASS.
- [ ] **Step 5: Commit:** `feat(kinauth): issuer registry and Kin-signed object checks (§2.2, §2.7)`.

### Task 5: Settings document and message token

**Files:**
- Create: `internal/kinauth/settings.go`, `internal/kinauth/message.go`, `internal/kinauth/claims_test.go`, `internal/kinauth/drift_test.go`

**Interfaces:**
- Consumes: `Registry.Verify` (Task 4); `labels.Label` and `InputsDigest`
  (Task 2).
- Produces:
  - `type Settings struct { Iss, Aud, Thread, Tenant, Space, Owner string; IAT int64; Version uint64; Ceiling labels.Label; Limits Limits; ApprovalWaitSeconds, ApprovalHoldSeconds uint32; Ctx map[string]string; ModelPolicy ModelPolicy; Raw string }`;
  - `type Limits struct { ModelCalls, Seconds, MaxApprovalsPerRun, MaxRunSeconds uint32 }`;
  - `type ModelPolicy struct { AllowedClasses, AllowedModels []string }`;
  - `func (r *Registry) VerifySettings(ctx context.Context, raw string, now time.Time) (Settings, error)`;
  - `type MessageToken struct { Iss, Sub, Tenant, Thread, JTI, Inputs, Agent, Grant string; SettingsVersion uint64; IAT, EXP int64; Ctx map[string]string }`;
  - `func (r *Registry) VerifyMessage(ctx context.Context, raw string, now time.Time, replay authn.ReplayCache) (MessageToken, error)`,
    which records the `jti` under the key `kin:<iss>:<jti>` until
    `exp + 60 s`, and refuses one already seen.

- [ ] **Step 1: Tests.**
  - `TestSettingsValid`: a full document is accepted, and every member
    round-trips.
  - `TestSettingsRefusals`, a table: an unknown top-level member and an
    unknown `limits` member; a cost limit; `max_run_seconds < seconds`; each
    bound ±1 (`model_calls` 0 and 1,001; `seconds` 0 and 7,201;
    `approval_wait_seconds` 86,401; `approval_hold_seconds` missing or
    604,801); `settings_version` 0, 2^53, `1.0`, `"1"` and -1; an
    `UNSPECIFIED` model class; an empty `allowed_classes`; the ctx bounds
    (17 keys, a reserved key `tenant`, a value with `/`, 769 bytes).
  - `TestMessageValid`: with `agent`, `grant` and `ctx`.
  - `TestMessageRefusals`: `grant` without `agent`; `sub` missing;
    `settings_version` 0; an unknown claim (`roles`); `exp−iat` of 901.
  - `TestMessageReplayAcrossNodes`: two `Registry` values share one
    `authn.NewNATSReplayCache` from `testenv.NATS(t)`; the second
    `VerifyMessage` of the same token fails.
  - `TestDriftAgainstProto` parses the field names of
    `kin/threads/v1/thread_settings.proto` `ThreadSettings`, `RunLimits` and
    `ModelPolicy`, and of `signed_documents.proto` `MessageTokenClaims`
    (regex over `^\s+\S+ (\w+) = \d+`). It asserts they equal the Go
    structs' JSON tags, so a contract change breaks the build.
- [ ] **Step 2: Run** `go test ./internal/kinauth/ -run 'Test(Settings|Message|Drift)'`. Expected: FAIL.
- [ ] **Step 3: Implement.** Decode the payload with `json.Decoder`,
  `DisallowUnknownFields` and `UseNumber`, into wire structs with pointer
  fields so a missing required member is detectable. Validate integers with
  `json.Number`: an integer literal only, ≤ 2^53−1.
- [ ] **Step 4: Run the same command.** Expected: PASS.
- [ ] **Step 5: Commit:** `feat(kinauth): thread settings document and context-only message token (§2.3, §2.4, §12e)`.

### Task 6: Stricter-of settings

**Files:**
- Create: `internal/kinauth/effective.go`, `internal/kinauth/effective_test.go`

**Interfaces:**
- Consumes: `Settings` (Task 5); `labels.Label.Covers`.
- Produces:
  - `func Stricter(started, newest Settings) Settings`, member by member
    (§2.8);
  - `func Tightened(old, next Settings) bool`, true when any member of
    `next` is stricter;
  - `func MaxRunEnd(msgIAT int64, started, newest Settings) time.Time`,
    which is `msgIAT` plus the smaller `max_run_seconds`.

- [ ] **Step 1: Tests.**
  - `TestStricterCeiling`: started `confidential{hr}`, newest `internal` →
    `internal`. A newest of `restricted` keeps `confidential{hr}`, because
    the newest is not covered by the old one, so it is a loosening.
  - `TestStricterLimits`: each member takes the minimum.
  - `TestStricterModelPolicy`: a subset is tighter; a disjoint or wider set
    keeps the started one.
  - `TestMaxRunEnd`: the minimum of both.
  - `TestHoldTighter`: a smaller `approval_hold_seconds` is tighter.
- [ ] **Step 2: Run** `go test ./internal/kinauth/ -run 'Test(Stricter|MaxRunEnd|HoldTighter)'`. Expected: FAIL.
- [ ] **Step 3: Implement.** A model policy is "tighter" only when the new
  allowed set (classes × models) is a subset; otherwise the old one stays.
- [ ] **Step 4: Run the same command.** Expected: PASS.
- [ ] **Step 5: Commit:** `feat(kinauth): stricter-of settings for running runs (§2.8)`.

### Task 7: CreateThread and UpdateThreadSettings

**Files:**
- Create: `proto/laenenai/agentruntime/threads/v1/threads.proto` (a byte copy of the contract's), regenerated `gen/go/...`
- Create: `internal/apigw/kin.go`, `internal/apigw/kin_test.go`
- Modify: `internal/agent/thread.go` (new handlers `PutSettings` and `Settings` on `ThreadObject`), `cmd/apigw/main.go` (register the service; the `KIN_ISSUERS_FILE` and `DEPLOYMENT_ID` env, with `RUNTIME_ENV=production`)
- Test: `internal/agent/thread_settings_integration_test.go`, `proto/contract_copy_test.go`

**Interfaces:**
- Consumes: `Registry.VerifySettings` (Task 5).
- Produces:
  - on the `Thread` object, keyed `tenant/thread`:
    `PutSettings(ctx restate.ObjectContext, s kinauth.Settings) (PutResult, error)`,
    with `type PutResult struct { Version uint64; Noop bool }`, and
    `Settings(ctx restate.ObjectSharedContext) (kinauth.Settings, error)`;
  - the state keys `settings` (newest) and `owner` (set once);
  - the apigw handlers `CreateThread` and `UpdateThreadSettings` per the
    contract proto's comments.
  - Errors:
    - CreateThread, same thread id with another tenant or space:
      `already_exists`;
    - UpdateThreadSettings, a version at or below the stored one:
      `failed_precondition`, except an identical repeat, which is a no-op;
    - a changed `thread`, `tenant`, `space` or `owner`: `invalid_argument`;
    - any verification failure: `unauthenticated`.
  - Client cert: when the issuer pins `ClientCertSHA256`, the TLS peer
    certificate's sha256 must match; otherwise `unauthenticated`.

- [ ] **Step 1: Tests.**
  - `TestContractProtoCopy`: the bytes equal
    `docs/contracts/kin-skills-v1/laenenai/agentruntime/threads/v1/threads.proto`.
  - Integration, with Restate from `testenv.RestateEndpoint` and the fake
    Kin from Task 11 (a placeholder signer helper in the test until then):
    - `TestCreateThreadIdempotent`;
    - `TestCreateOtherTenantAlreadyExists`;
    - `TestUpdateLowerRefused`;
    - `TestUpdateIdenticalNoop`;
    - `TestUpdateIdentityChangeRefused`;
    - `TestConcurrentUpdatesHighestWins` (versions 3 and 2 in parallel;
      final 3);
    - `TestDeploymentBinding` (a document for `agent-runtime:other` is
      refused at both RPCs);
    - `TestClientCertPin`.
- [ ] **Step 2: Run** `mise run generate && go test ./proto/... ./internal/apigw/ ./internal/agent/ -run 'Test(Contract|CreateThread|CreateOther|Update|Concurrent|Deployment|ClientCert)'`. Expected: FAIL.
- [ ] **Step 3: Implement.** Do the version comparison and the identity
  check inside `PutSettings`; Restate serialises per key, which makes the
  race test deterministic.
- [ ] **Step 4: Run the same command.** Expected: PASS.
- [ ] **Step 5: Commit:** `feat(threads): CreateThread and UpdateThreadSettings from Kin-signed documents (§2.3, §2.8)`.

### Task 8: Settings in the run

**Files:**
- Modify: `internal/agent/run.go` (`RunInput` gains `KinThread bool`, `MessageIAT int64`, `StartLabel labels.Label`, `StartedSettings kinauth.Settings`), `internal/agent/loop.go`, `internal/agent/approval.go`
- Test: `internal/agent/kin_limits_integration_test.go`

**Interfaces:**
- Consumes: `Thread.Settings` (Task 7), `kinauth.Stricter` and `MaxRunEnd`
  (Task 6).
- Produces: `func (d *durableRun) effectiveSettings() (kinauth.Settings, error)`.
  It reads the newest settings through a `restate.Run` step at each step
  boundary and returns `Stricter(started, newest)`.

- [ ] **Step 1: Tests**, fake LLM as in the existing integration tests:
  - `TestKinModelCallsLimit`: `model_calls` = 2 ends the run after two model
    calls, with the outcome `limit_steps`.
  - `TestKinTighteningMidRun`: an `UpdateThreadSettings` lowering
    `model_calls` during the run applies from the next step.
  - `TestKinLooseningNextRun`: a raised limit does not apply to the running
    run.
  - `TestKinCeilingStop`: a start label above a tightened ceiling stops the
    run before its next step.
  - `TestKinApprovalWait`: `approval_wait_seconds` = 2 times out after 2 s on
    a Kin thread. Legacy threads keep the 10-minute `approvalTimeout`.
  - `TestKinMaxRunAge`: a run past `MaxRunEnd` stops.
- [ ] **Step 2: Run** `go test ./internal/agent/ -run TestKin`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - On Kin threads, `effectiveSettings` replaces the step budget's
    `MaxSteps` with `model_calls`; legacy threads are unchanged.
  - The seconds limit excludes approval waits; `MaxRunEnd` includes them.
  - Approvals use `approval_wait_seconds`; 0 refuses at once.
  - Approvals counted at `max_approvals_per_run`, plus one, end the run.
- [ ] **Step 4: Run the same command.** Expected: PASS.
- [ ] **Step 5: Commit:** `feat(agent): Kin thread limits, ceiling and approval wait from settings (§2.3, §2.8)`.

### Task 9: SendMessage on a Kin thread

**Files:**
- Modify: `proto/laenenai/agentruntime/v1/runtime.proto`, per §11.1:
  - `InputFile` gains `string level = 4` and `repeated string compartments = 5`;
  - `DevFile` gains `string level = 3` and `repeated string compartments = 4`;
  - `SendMessageRequest.continuation = 9` (type
  `laenenai.agentruntime.threads.v1.Continuation`; refused until R3); the
  file is regenerated.
- Modify: `internal/apigw/server.go` (the `SendMessage` auth branch), `internal/apigw/kin.go`
- Test: `internal/apigw/kin_send_test.go`

**Interfaces:**
- Consumes: `VerifyMessage` (Task 5), `InputsDigest` and `StartLabel`
  (Task 2), `Thread.Settings` (Task 7), `kinclient.GetThreadSettings`
  (Task 10).
- Produces:
  - `func (s *Server) kinSend(ctx context.Context, raw string, req *v1.SendMessageRequest) (*v1.SendMessageResponse, error)`;
  - routing: the unverified `iss` is peeked from the JWS payload. If it is
    in the Kin registry, `kinSend` runs; otherwise the legacy
    `authn.Verifier` (until R2).

- [ ] **Step 1: Tests.**
  - `TestKinSendHappy`: the run starts, `RunInput.KinThread`, and the start
    label is the join of the inputs.
  - `TestKinSendThreadMismatch`: token `thread` ≠ `thread_id`.
  - `TestKinSendTenantMismatch`.
  - `TestKinSendUnknownThread`.
  - `TestKinSendInputsMismatch`: a changed sha256, a claim without inputs,
    and inputs without a claim.
  - `TestKinSendAboveCeiling`: the start label is not covered, so it is
    refused.
  - `TestKinSendNewerSettings`: `settings_version` 5 with 4 stored; the fake
    Kin answers 5 and the run starts with 5. When the fake answers 4, or is
    down, the message is refused.
  - `TestKinSendOneMessageOnly`: more than one message in
    `SendMessageRequest.messages` on a Kin thread is refused (see the
    roadmap's note: no history until R4).
  - `TestKinSendContinuationRefused`, until R3.
  - `TestKinSendReplay`: the same token twice is refused the second time.
- [ ] **Step 2: Run** `mise run generate && go test ./internal/apigw/ -run TestKinSend`. Expected: FAIL.
- [ ] **Step 3: Implement.** Use the check order of §2.4. Every failure is
  `unauthenticated`, except the ceiling (`failed_precondition`) and a
  malformed request (`invalid_argument`).
- [ ] **Step 4: Run the same command.** Expected: PASS.
- [ ] **Step 5: Commit:** `feat(apigw): SendMessage with a Kin message token (§2.4, §11.1)`.

### Task 10: Call-token minter and the Kin client

**Files:**
- Create: `internal/kinauth/calltoken.go`, `internal/kinauth/calltoken_test.go`, `internal/kinclient/client.go`, `internal/kinclient/client_test.go`

**Interfaces:**
- Consumes: `toolauth.Signer` (its current key and kid; JWKS already served
  at `/.well-known/jwks.json` by `cmd/runtime`).
- Produces:
  - `type Act struct { Kind, Name, Hash string }`;
  - `type RunBinding struct { Sub, Tenant, Thread, Space, MJTI, Agent, Grant string }`;
  - `func MintCall(s *toolauth.Signer, deploymentID string, b RunBinding, aud, scope string, act Act, now time.Time) (string, error)`.
    It refuses `aud` outside
    `{kin-skills, kin-agents, kin-memory, kin-files}`, a scope not allowed
    for that `aud` and `act.kind` per the §2.6 table, and any result over
    2,048 bytes.
  - `func kinclient.New(endpoint string, httpc *http.Client) *Client`;
  - `func (c *Client) GetThreadSettings(ctx context.Context, callToken, thread string) (string, error)`,
    which returns the compact JWS. It sends
    `POST {endpoint}/kin.threads.v1.ThreadSettingsDelivery/GetThreadSettings`
    with `Content-Type: application/json` and Bearer auth, with a 10 s
    timeout. Kin's `not_found` maps to `ErrThreadEnded`.

- [ ] **Step 1: Tests.**
  - `TestMintCallShape`: decode the token and assert the header
    `typ=runtime-call+jwt`, `alg=EdDSA`, the kid; claims exactly the
    contract's list; `exp−iat=60`; `agent` and `grant` omitted when empty.
  - `TestMintCallActTable`: `kin-skills` with `act.kind=skill` refused;
    `kin-agents` with `scope=skills.status` refused; `kin-memory` with
    `act.kind=runtime` refused.
  - `TestMintCallSize`: a realistic space-skill token is ≤ 2,048 bytes; the
    contract computed 1,052.
  - `TestToolTokenNotCallToken`: a `toolauth` tool token has a different
    `typ`.
  - `TestGetThreadSettings` against `httptest`: the method, the path, no
    query string, the Bearer token.
- [ ] **Step 2: Run** `go test ./internal/kinauth/ ./internal/kinclient/ -run 'Test(MintCall|ToolToken|GetThreadSettings)'`. Expected: FAIL.
- [ ] **Step 3: Implement.** Use the signer's current key only, never the
  previous one.
- [ ] **Step 4: Run the same command.** Expected: PASS.
- [ ] **Step 5: Commit:** `feat(kinauth): EdDSA call-token minter and Kin settings client (§2.5, §2.8)`.

### Task 11: Fake Kin

**Files:**
- Create: `internal/kinfake/kinfake.go`, `internal/kinfake/kinfake_test.go`

**Interfaces:**
- Produces:
  - `func Start(t *testing.T, opts Options) *Kin`, with
    `type Options struct { Iss, DeploymentID, RuntimeJWKSURL string }`;
  - `(*Kin).JWKSURL() string` and `(*Kin).Endpoint() string`;
  - `(*Kin).SignSettings(s kinauth.Settings) string`;
  - `(*Kin).SignMessage(m kinauth.MessageToken) string`;
  - `(*Kin).SignControl(claims map[string]any) string` and
    `(*Kin).SignApproval(claims map[string]any) string`, for R3;
  - `(*Kin).SetSettings(thread, raw string)`, which serves
    `GetThreadSettings` after verifying the call token against
    `RuntimeJWKSURL`, its `typ`, the `kin-skills` aud and the
    `threads.settings` scope;
  - `(*Kin).Calls() []Call`, with `type Call struct { Method, Scope string }`;
  - `(*Kin).Down(bool)`;
  - `(*Kin).RegistryEntry() kinauth.Issuer`.

- [ ] **Step 1: Tests.**
  - `TestFakeSignsVerifiable`: each signed object passes the matching
    `Registry.Verify*`.
  - `TestFakeRefusesWrongCallToken`: a wrong scope gets 401, and so does a
    tool token.
  - `TestFakeDown`: answers 503.
- [ ] **Step 2: Run** `go test ./internal/kinfake/`. Expected: FAIL.
- [ ] **Step 3: Implement** with ES256 keys from `ecdsa.GenerateKey(elliptic.P256())` and `httptest.NewServer`.
- [ ] **Step 4: Run the same command.** Expected: PASS. Then replace Task 7's
  placeholder signer with `kinfake` and rerun Task 7's tests.
- [ ] **Step 5: Commit:** `test(kinfake): fake Kin for contract tests`.

### Task 12: Dev issuer in Kin's shape, and deliverable (a)

**Files:**
- Modify: `cmd/devissuer/main.go`:
  - an ES256 key at `build/dev/secrets/devissuer-es256.key` (0600);
  - `POST /settings` signs a settings document for a thread;
  - `POST /message` signs a message token;
  - the JWKS publishes both keys;
  - the loopback-only rule stays.
- Modify: `internal/cli/chat/chat.go`: on a new thread, `artctl chat` gets
  `/settings` and calls `CreateThread`, then sends every message with a
  `/message` token.
- Create: `deploy/dev/kin-issuers.yaml`:
  - `deployment_id: agent-runtime:dev`;
  - one entry with `iss: http://127.0.0.1:<devissuer port>`, `dev: true`,
    `typs: [kin-thread-settings+jwt, kin-message+jwt, kin-approval+jwt, kin-control+jwt]`
    and no pin.
- Modify: `scripts/dev.sh` (export `KIN_ISSUERS_FILE`, `DEPLOYMENT_ID`)
- Create: `docs/contracts/kin-skills-v1/conformance/runtime-reference.md`

**Interfaces:**
- Consumes: Tasks 5, 7 and 9.

- [ ] **Step 1: Tests.**
  - `cmd/devissuer/main_test.go` gains `TestDevSettingsAndMessage`: both
    verify with a `Registry` loaded from `deploy/dev/kin-issuers.yaml`.
  - `TestDevRefusedInProduction`: `LoadIssuers(..., production=true)`
    fails.
- [ ] **Step 2: Run** `go test ./cmd/devissuer/ ./internal/cli/...`. Expected: FAIL.
- [ ] **Step 3: Implement.** Write `runtime-reference.md`, with:
  - the runtime JWKS URL and `typ` list;
  - the dev deployment id;
  - one decoded example of each: a call token, a `CreateThread` exchange,
    and a `SendMessage` with a message token (JSON bodies, no real keys);
  - the registry entry Kin's dev issuer needs.
- [ ] **Step 4: Run the tests again.** Then run `scripts/dev.sh` and
  `artctl chat` → "hello". Expected: an answer streams. `docker ps` shows
  only the dev stack.
- [ ] **Step 5: Commit:** `feat(devissuer): Kin-shaped settings and message tokens; runtime reference for Kin (a)`.

### Task 13: End to end against the fake Kin

**Files:**
- Create: `internal/apigw/kin_e2e_integration_test.go`
- Modify: `internal/conformance/list_test.go` (fill `covered`, remove the skip)

**Interfaces:**
- Consumes: all earlier tasks.

- [ ] **Step 1: Test.** `TestKinR1EndToEnd`:
  1. the fake Kin's settings, then `CreateThread`;
  2. `SendMessage` with a message token and two labelled inputs;
  3. the run completes;
  4. a call token minted for `GetThreadSettings` is accepted by the fake
     Kin;
  5. a second apigw instance sharing NATS refuses the replayed message
     token;
  6. a registry with `deployment_id: agent-runtime:other` refuses the
     settings document and the message token.

  Fill `covered` for every R1 runtime ID from Task 1.
- [ ] **Step 2: Run** `go test ./internal/apigw/ -run TestKinR1EndToEnd && go test ./internal/conformance/`. Expected: PASS, with no R1 runtime ID uncovered.
- [ ] **Step 3: Run the gate:** `mise run check`. Expected: exit 0.
- [ ] **Step 4: Commit:** `test(kin): R1 end to end against the fake Kin; conformance coverage`.
