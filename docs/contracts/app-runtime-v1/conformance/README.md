# Conformance list: app-runtime-v1 §14

`tests.yaml` is the language-neutral form of §14 of the contract
(`docs/contracts/app-runtime-v1/README.md`). It lives once, here, so both sides
implement the same assertions under the same IDs.

## Format

```yaml
tests:
  - id: DEP-1
    section: "2.2"
    side: both
    phase: R1
    status: specified
    given: a settings document signed for deployment A ...
    when: CreateThread verifies the document
    then: refused
    refs: ["§2.2", "§14"]
```

One entry is one assertion. A §14 bullet that states several independent
assertions is split, so a failure names the exact behaviour.

| Field | Meaning |
|---|---|
| `id` | `<AREA>-<n>`, area `[A-Z]{2,5}`; unique. R1's IDs are fixed by the R1 plan. |
| `section` | The contract section that defines the behaviour, e.g. `2.2`, `12d.4`. |
| `side` | `runtime`, `app` or `both`: which side runs the assertion (`app` is the app on the other side of the protocol, e.g. Kin). |
| `phase` | `R1` … `R8`, from `docs/superpowers/plans/2026-12-16-kin-runtime-roadmap.md`; or `TG`, the toolgw plan (`docs/superpowers/plans/2026-12-18-toolgw.md`), for the TGW cases (§12f), covered by that plan's T9. |
| `status` | `specified` (exact inputs and expected answer written down) or `stub` (ID and intent reserved for a later phase). |
| `given` | The inputs, exact where R1 is `specified`. |
| `when` | The operation under test. |
| `then` | The expected answer. For stubs this is the §14 sentence. |
| `refs` | Optional contract anchors. |

R1 is `specified`: `SH-*` (one per fixture path in
`fixtures/expected.json`), `DEP-1..4`, `TYP-1`, `ALG-1..2`, `REP-1`,
`LIF-1..4`, `SET-1..3`, `INP-1..4`, `SIZE-1..2` and `CTX-1`. Every other
entry is a `stub`, filled in when its phase starts.

## JSON twin

Kin has no YAML parser, so `tests.json` is the same list in JSON: top level
`{"tests":[...]}`, each test's keys in the order `id`, `section`, `side`,
`phase`, `status`, `given`, `when`, `then`, `refs`, with empty fields omitted,
2-space indented and with a trailing newline. Regenerate it after editing
`tests.yaml`:

```sh
go run ./internal/conformance/cmd/genjson
```

or `mise run conformance-json`. `internal/conformance/json_test.go` fails when
the checked-in file is stale.

## Runtime runner

`internal/conformance` loads this file and filters it by phase
(`RuntimeTests`). `internal/conformance/list_test.go` keeps the file honest
and, from Task 13 on, fails when a specified `runtime`/`both` R1 ID has no Go
test in its `covered` map. The list is the contract; a runner is what proves
it, and neither is allowed to drift from the other silently.

## Sections prefixed "OP"

A `section` starting with `OP` (for example `OP 12.5`) refers to the
one-protocol design, `docs/specs/2026-12-17-one-protocol-design.md`, not to
the contract README. The CAP, HIS, END, RM, TEL and JRN groups come from it.
They carry phase `R3`: these cases
must be covered by the end of R3 (the migration's cases before R3 starts).
JRN (the command journal) is distinct from RST (the contract's restore drill).

## Vector files

Both sides reproduce these with the contract's reference scripts (run from
the contract directory, `python3 -I reference/<script>`):

| File | Script | Cases |
|---|---|---|
| `messages-vectors.json` (README §2.4) | `check_messages.py` | HIS-4 |
| `key-vectors.json` (README §12d.2) | `check_keys.py` | KEY-1 |
