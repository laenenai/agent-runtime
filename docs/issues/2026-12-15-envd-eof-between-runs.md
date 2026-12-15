# RESOLVED: sandbox envd connection EOF between runs of a thread

**Root cause (2026-12-15):** the Docker backend's startup sweep removed *every* container labelled `agent-runtime.session` on the Docker host. Any other sandboxd/test package starting a Docker backend in parallel destroyed live sandboxes, including a running dev stack's. Container and volume names were also only `<sandbox-id>`, so two nodes could collide. **Fix:** containers and volumes are named and labelled per node (`ar-<node>-<sid>`, `ws-<node>-<sid>`, `agent-runtime.node=<node>`), the sweep removes only its own node's leftovers, and tests use random node IDs. Regression test: `TestDockerSweepOnlyRemovesOwnNode`.

- **Seen:** 2026-12-15, merge gate for task/a6-approvals, `TestSandboxPersistsAcrossRuns`, full suite under load (`mise run check`).
- **Not reproduced:** 5× in isolation (branch and main), 3× `-race -count=3 ./internal/agent/ ./internal/sandbox/...`.
- **Symptom:** run 1 of the thread completes (including `SandboxSession/Archive` and the end-of-run listing). Run 2's first `SandboxSession/Do` (exec) fails with `exec: Post "http://envd/exec": EOF`, then the archive fails with `Get "http://envd/archive": EOF` → `sandboxd: archive failed` → run fails with 500.
- **So:** the run-1 sandbox's envd became unreachable between runs (local backend, envd in-process on a unix socket). No handler panic, no data race in the log.
- **Hypotheses to check:** (1) keep-alive connection reuse in the envd client after the streaming `/archive` response (server closed it, non-idempotent POST is not retried); (2) the local backend closing or replacing the envd server on some path (expiry, Gen-based Expire, backstop reaper with a zero idle timeout); (3) sandboxd claiming/creating a second session object for the same sandbox ID on Ensure after Archive.
- **Fix bar:** a test that reproduces it deterministically (e.g., forced connection close, or the specific lifecycle path) before the fix.

## Log excerpt
```
[test-all] 2026/12/15 14:57:15 INFO Handling invocation method=SandboxSession/GetAssignment invocationID=inv_1dDusAaP9VTa1JctagSV44an0aZanAzLUh
[test-all] 2026/12/15 14:57:15 INFO Invocation completed successfully method=SandboxSession/GetAssignment invocationID=inv_1dDusAaP9VTa1JctagSV44an0aZanAzLUh
[test-all] 2026/12/15 14:57:15 INFO Invocation completed successfully method=SandboxSession/Do invocationID=inv_1dDusAaP9VTa3rlwPclIUOZ3itTrEJwwil
[test-all] 2026/12/15 14:57:15 INFO Handling invocation method=SandboxSession/Ensure invocationID=inv_1dDusAaP9VTa1oLA6p129eyezFO7Im2Zz3
[test-all] 2026/12/15 14:57:15 INFO Invocation completed successfully method=SandboxSession/Ensure invocationID=inv_1dDusAaP9VTa1oLA6p129eyezFO7Im2Zz3
[test-all] 2026/12/15 14:57:15 INFO Handling invocation method=SandboxSession/Do invocationID=inv_1dDusAaP9VTa55ymp268I4QOy4vY5q09Xj
[test-all] 2026/12/15 14:57:16 INFO Handling invocation method=SandboxSession/GetAssignment invocationID=inv_1dDusAaP9VTa0aVaZA2gR2oVJgNoUedGY4
[test-all] 2026/12/15 14:57:16 INFO Invocation completed successfully method=SandboxSession/GetAssignment invocationID=inv_1dDusAaP9VTa0aVaZA2gR2oVJgNoUedGY4
[test-all] 2026/12/15 14:57:16 INFO Invocation completed successfully method=SandboxSession/Do invocationID=inv_1dDusAaP9VTa55ymp268I4QOy4vY5q09Xj
[test-all] 2026/12/15 14:57:16 INFO Handling invocation method=SandboxSession/Archive invocationID=inv_1dDusAaP9VTa1lyx6FoMBFW2Z3b4bfw6Ax
[test-all] 2026/12/15 14:57:16 INFO Handling invocation method=SandboxSession/GetAssignment invocationID=inv_1dDusAaP9VTa6R4XlwUJYOZcn3jefIeZaj
[test-all] 2026/12/15 14:57:16 INFO Invocation completed successfully method=SandboxSession/GetAssignment invocationID=inv_1dDusAaP9VTa6R4XlwUJYOZcn3jefIeZaj
[test-all] 2026/12/15 14:57:16 INFO Invocation completed successfully method=SandboxSession/Archive invocationID=inv_1dDusAaP9VTa1lyx6FoMBFW2Z3b4bfw6Ax
[test-all] 2026/12/15 14:57:16 INFO Handling invocation method=SandboxSession/Ensure invocationID=inv_1dDusAaP9VTa3zyJbgX5BGXxsEG7f3gq4h
[test-all] 2026/12/15 14:57:16 INFO Invocation completed successfully method=SandboxSession/Ensure invocationID=inv_1dDusAaP9VTa3zyJbgX5BGXxsEG7f3gq4h
[test-all] 2026/12/15 14:57:16 INFO Handling invocation method=SandboxSession/Do invocationID=inv_1dDusAaP9VTa5WNLu4P9LRmvJPyw22cgGl
[test-all] 2026/12/15 14:57:16 INFO Handling invocation method=SandboxSession/GetAssignment invocationID=inv_1dDusAaP9VTa3FaNapuzOa095OIetxoqjb
[test-all] 2026/12/15 14:57:16 INFO Invocation completed successfully method=SandboxSession/GetAssignment invocationID=inv_1dDusAaP9VTa3FaNapuzOa095OIetxoqjb
[test-all] 2026/12/15 14:57:16 INFO Invocation completed successfully method=SandboxSession/Do invocationID=inv_1dDusAaP9VTa5WNLu4P9LRmvJPyw22cgGl
[test-all] 2026/12/15 14:57:16 INFO Handling invocation method=Thread/Complete invocationID=inv_1fEibyHQPgPS4LCoI0NfXl3Ep39ymTRPBT
[test-all] 2026/12/15 14:57:16 INFO Invocation completed successfully method=Thread/Complete invocationID=inv_1fEibyHQPgPS4LCoI0NfXl3Ep39ymTRPBT
[test-all] 2026/12/15 14:57:16 INFO Invocation completed successfully method=Run/Run invocationID=inv_1kqTaqheknOF243pjMIMPVtc1Ig4ExSTWx
[test-all] 2026/12/15 14:57:16 INFO Handling invocation method=Thread/Send invocationID=inv_1fEibyHQPgPS5x5BlvSfkhR0C5G4AP2LrP
[test-all] 2026/12/15 14:57:16 INFO Invocation completed successfully method=Thread/Send invocationID=inv_1fEibyHQPgPS5x5BlvSfkhR0C5G4AP2LrP
[test-all] 2026/12/15 14:57:16 INFO Handling invocation method=Run/Run invocationID=inv_1lUSqD4prxoa6XPDRea5DcJUEbXZcTBL0H
[test-all] 2026/12/15 14:57:16 INFO Handling invocation method=SandboxSession/Ensure invocationID=inv_1dDusAaP9VTa1YkovtwfFmt2K7gHarwZ3z
[test-all] 2026/12/15 14:57:16 INFO Invocation completed successfully method=SandboxSession/Ensure invocationID=inv_1dDusAaP9VTa1YkovtwfFmt2K7gHarwZ3z
[test-all] 2026/12/15 14:57:16 INFO Handling invocation method=SandboxSession/Do invocationID=inv_1dDusAaP9VTa5o2wIj5SPJKxTuiTlOcnw5
[test-all] 2026/12/15 14:57:16 WARN sandboxd: exec error="exec: Post \"http://envd/exec\": EOF"
[test-all] 2026/12/15 14:57:16 INFO Handling invocation method=SandboxSession/GetAssignment invocationID=inv_1dDusAaP9VTa35ZLZEzUFTPdeduM4s8ilc
[test-all] 2026/12/15 14:57:16 INFO Invocation completed successfully method=SandboxSession/GetAssignment invocationID=inv_1dDusAaP9VTa35ZLZEzUFTPdeduM4s8ilc
[test-all] 2026/12/15 14:57:16 INFO Invocation completed successfully method=SandboxSession/Do invocationID=inv_1dDusAaP9VTa5o2wIj5SPJKxTuiTlOcnw5
[test-all] 2026/12/15 14:57:16 INFO Handling invocation method=SandboxSession/Ensure invocationID=inv_1dDusAaP9VTa3JThvhnpdxekxfsHfUBEhb
[test-all] 2026/12/15 14:57:16 INFO Invocation completed successfully method=SandboxSession/Ensure invocationID=inv_1dDusAaP9VTa3JThvhnpdxekxfsHfUBEhb
[test-all] 2026/12/15 14:57:16 INFO Handling invocation method=SandboxSession/Do invocationID=inv_1dDusAaP9VTa38idqWsUYvVolc14kPwx1f
[test-all] 2026/12/15 14:57:16 WARN sandboxd: exec error="exec: Post \"http://envd/exec\": EOF"
[test-all] 2026/12/15 14:57:16 INFO Handling invocation method=SandboxSession/GetAssignment invocationID=inv_1dDusAaP9VTa0hQhlCmPqYryIOsfoGh9qx
[test-all] 2026/12/15 14:57:16 INFO Invocation completed successfully method=SandboxSession/GetAssignment invocationID=inv_1dDusAaP9VTa0hQhlCmPqYryIOsfoGh9qx
[test-all] 2026/12/15 14:57:16 INFO Invocation completed successfully method=SandboxSession/Do invocationID=inv_1dDusAaP9VTa38idqWsUYvVolc14kPwx1f
[test-all] 2026/12/15 14:57:16 INFO Handling invocation method=SandboxSession/Archive invocationID=inv_1dDusAaP9VTa3IbDyG64cTd9rYjZiyBVQd
[test-all] 2026/12/15 14:57:16 WARN sandboxd: archive session=064ad0494924b88aaa55ab372124214c error="archive: Get \"http://envd/archive\": EOF"
[test-all] 2026/12/15 14:57:16 INFO Handling invocation method=SandboxSession/GetAssignment invocationID=inv_1dDusAaP9VTa4xZN0NYVPRRl5Fs79lZbHf
[test-all] 2026/12/15 14:57:16 INFO Invocation completed successfully method=SandboxSession/GetAssignment invocationID=inv_1dDusAaP9VTa4xZN0NYVPRRl5Fs79lZbHf
[test-all] 2026/12/15 14:57:16 WARN Invocation returned a terminal failure method=SandboxSession/Archive invocationID=inv_1dDusAaP9VTa3IbDyG64cTd9rYjZiyBVQd err="sandboxd: archive failed"
[test-all] 2026/12/15 14:57:17 WARN Invocation returned a terminal failure method=Run/Run invocationID=inv_1lUSqD4prxoa6XPDRea5DcJUEbXZcTBL0H err="session: archive sandbox: sandboxd: archive failed"
```
