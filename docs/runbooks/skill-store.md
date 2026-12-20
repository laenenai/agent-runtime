# Shared skill store runbook

The shared skill store (`skills-<tenant key>` JetStream object stores) lives in
its own NATS account, `SKILLS`, which sandbox nodes and every other identity
cannot reach: only the runtime's `runtime-skills` connection is in it.

- The runtime connects with `SKILL_STORE_NATS_CREDS` (production) or
  `SKILL_STORE_NATS_USER`/`SKILL_STORE_NATS_PASSWORD` (development), on the
  same `NATS_URL` and `NATS_CA` as its main connection. In production it
  refuses to start without them.
- Inspect or delete a tenant's skill store as `runtime-skills`; the core
  identities see no such bucket.
- Objects expire 16 days after their last write (bucket TTL); a load rewrites
  a copy that is 12 hours old.
- A tenant shred (R5) must purge `skills-<tenant key>` in this account as well
  as `ws-<tenant key>` in the core account.
