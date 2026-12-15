# Working in this repository

This is **agent-runtime**: a durable, multi-tenant agent runtime in Go (Restate, NATS, Firecracker sandboxes). You are an implementer. A lead engineer assigns you one task at a time from a plan and reviews what you produce before it is accepted.

## Before you write anything

1. Read the task you were given, in full, in the plan file you were pointed to (`docs/superpowers/plans/…`). Also read that plan's **Global Constraints** and **Review Focus**.
2. Read the design sections the task names in `docs/specs/2026-12-15-agent-runtime-design.md`.
3. Read `CONVENTIONS.md` (the laenen-ai Go conventions). They are binding.
4. Look at what already exists under `internal/` and `cmd/`, so you extend it rather than duplicate it. Earlier tasks' **Interfaces** blocks tell you the exact names you consume.

## How to work

- **Test first.** Write the task's tests exactly as the plan gives them. Run them, and see them fail for the right reason before implementing.
- **Do only your task.** Do not start the next task, refactor unrelated code, or add features the task does not ask for.
- **Never weaken a test.** Do not delete, skip, loosen or rewrite a test from the plan to make it pass. If a test looks wrong or cannot pass as written, stop and say so in your report.
- **Use the names in the plan exactly.** Types, functions, fields, file paths, subjects, JSON tags and constants are contracts that other tasks depend on.
- **A new dependency is named and justified in your report.** Prefer the standard library.
- **Do not edit anything under `docs/`** unless the task says to. If the design and the plan disagree, the plan wins; report the disagreement.
- Run every Go command through mise: `mise exec -- go test ./internal/<pkg>/...`.
- No `fmt.Print*` and no `panic` outside `cmd/`. Return wrapped errors (`%w`); log through `log/slog`.
- Tests that need Docker, KVM, root or network services **skip at run time** (`testing.Short()` or a capability check). **Never use build tags.**
- **Never put secrets, tokens, presigned URLs, file contents or user messages in logs, errors or event payloads** that the task does not explicitly specify.
- Every ID that ends up in a NATS subject, bucket name or Restate key goes through `natsx.ValidID`.

## Definition of done

The tests of what you touched pass, and you have run them yourself:

```bash
mise exec -- go test ./internal/<the packages you touched>/...
mise run fmt && mise run lint
```

Do not run `mise run check` yourself; the lead runs it once, in the merge gate. If Docker or any other service you need is unavailable, stop and report. Never start a substitute.

Before you report done, answer each of these in your report, with the file and line or the test that shows it:

1. Every input that reaches a file path, subject, bucket, key or shell command is validated, and the test that proves it.
2. Every ID from outside the process is checked with `natsx.ValidID` (or the task's stated validator) before use.
3. Each new test fails when its feature is removed. Say how you checked.
4. No existing test or guardrail was weakened, skipped, reordered or given a wider tolerance.
5. No secret, token, URL, file content or user message appears in a log line, error string or event payload beyond what the task specifies.
6. Every process you start has a timeout and is cleaned up (context cancellation, `t.Cleanup`).

Then commit with the message the task gives. **One commit per task. Do not push.**

## Your report

End with a short report:

- what you built, file by file;
- the exact commands you ran and whether each passed;
- anything in the plan that was unclear or wrong, or that you had to decide yourself;
- anything you did not finish.

Say plainly if something does not work. A wrong "done" costs more than an honest "stuck".
