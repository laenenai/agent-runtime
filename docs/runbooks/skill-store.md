# Shared skill store runbook

The shared skill store (`skills-<tenant key>` JetStream object stores) lives in
its own NATS account, `SKILLS`, which sandbox nodes and every other identity
cannot reach: only the runtime's `runtime-skills` connection is in it.

- The runtime connects with `SKILL_STORE_NATS_CREDS` (production) or
  `SKILL_STORE_NATS_USER`/`SKILL_STORE_NATS_PASSWORD` (development only), on
  the same `NATS_URL` and `NATS_CA` as its main connection. With
  `RUNTIME_ENV=production` it refuses to start without credentials, with a
  user and password, or when that connection can see the core `RUN_EVENTS`
  stream (it is then not in an account of its own).
- The `SKILLS` account has finite JetStream limits (file storage only; dev:
  1 GiB).
- Inspect or delete a tenant's skill store as `runtime-skills`; the core
  identities see no such bucket.
- Objects expire 16 days after their last write (bucket TTL); a load rewrites
  a copy that is 12 hours old.
- Concurrent loads on one runtime share a memory budget,
  `SKILL_LOAD_MEMORY_BYTES` (default 256 MiB). A load that cannot reserve its
  share within 30 s fails as unavailable (`agentruntime.skills.store.result`
  `{result="unavailable"}`, log reason `memory`); raise the budget or the
  node's memory if that is frequent.
- Eviction of a corrupt copy purges only the chunks of the version that was
  read (by its NUID), so a newer version written meanwhile keeps its data.
  Remaining risk: the object's metadata is then deleted when it still names
  the purged version, checked just before the delete but not atomically. A
  writer whose new version lands in that sub-millisecond window loses it (the
  delete purges the current version's chunks); the next load fetches from the
  source and writes it again. Metadata that survives its purged chunks is
  found at once on the next read (no wait on missing chunks) and that load
  rewrites the object; any load that could not use the stored copy writes
  its verified copy through whatever the stored copy's age.
- A tenant shred (R5) must purge `skills-<tenant key>` in this account as well
  as `ws-<tenant key>` in the core account.
