# OpenBao policy for the apigw gateway's workspace envelope encryption.
#
# The gateway stages uploads and streams artifacts, so it mints and unwraps
# the same per-thread workspace DEKs the runtime does, under the same transit
# keys: openbaotransit prefixes every KEK id with "kek-" (the workspace KEK
# id is "agent-runtime-<tenant key>", the journal's are
# "agent-runtime-journal-t-…" and "agent-runtime-journal-p-…"), so every key
# this policy names is "kek-agent-runtime-*".
#
# The gateway performs exactly these transit operations and nothing else.
# The call sites, reached from cmd/apigw/main.go through
# natsx.KeyManagerFromEnv:
#
#   GenerateDEK -> transit datakey/plaintext
#     internal/natsx/sealed.go (the workspace mint, via natsx.WorkspaceBucket
#     from internal/apigw/server.go), internal/runkeys/runkeys.go (via
#     runkeys.Open from internal/apigw/app.go), internal/cmdjournal/journal.go
#     (via cmdjournal.Open).
#   UnwrapDEK -> transit decrypt
#     the same three call sites in internal/natsx/sealed.go,
#     internal/runkeys/runkeys.go and internal/cmdjournal/journal.go.
#   first-use key creation -> POST transit keys/<name>
#     internal/keyring/keymanager/openbaotransit's createKEKIfMissing, the
#     fallback the GenerateDEK path takes on a mount with upsert disabled.
#   the destruction tombstone check -> GET transit keys/destroyed-kek-<name>
#     openbaotransit's refuseIfDestroyed runs before and after every
#     GenerateDEK/UnwrapDEK call; the tombstone is a key named
#     "destroyed-kek-agent-runtime-*", which the "kek-agent-runtime-*" glob
#     does not match, so the read is granted on its own line.
#
# It is deliberately granted nothing else: no encrypt (the gateway never
# calls WrapDEK), no rewrap, and on the key path no delete, no export and
# no config deletion (the journal erasers that call DestroyKEK are not
# wired into the gateway). The create + update grant on the key path does
# also permit key config and rotate, as the comment on that grant records;
# every other capability stays refused. No model-keys and no runtime KV
# read — those belong to the runtime's own identity.

path "transit/datakey/plaintext/kek-agent-runtime-*" {
  capabilities = ["update"]
}

path "transit/decrypt/kek-agent-runtime-*" {
  capabilities = ["update"]
}

# OpenBao (2.7.4) checks the transit key-creation endpoint as "update", not
# "create": with "create" alone a first-use key creation is denied (verified on
# the PN55 lab by homelab, 2026-12-27). "update" also permits key config changes
# and rotate under this glob; accepted by the lead: at worst a denial of service,
# since the gateway holds no delete, export or config-deletion grant and can
# already decrypt everything it serves.
path "transit/keys/kek-agent-runtime-*" {
  capabilities = ["create", "update"]
}

path "transit/keys/destroyed-kek-agent-runtime-*" {
  capabilities = ["read"]
}
