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
# calls WrapDEK), no rewrap, no rotate, no delete or key config (the journal
# erasers that call DestroyKEK are not wired into the gateway), no model-keys
# and no runtime KV read — those belong to the runtime's own identity.

path "transit/datakey/plaintext/kek-agent-runtime-*" {
  capabilities = ["update"]
}

path "transit/decrypt/kek-agent-runtime-*" {
  capabilities = ["update"]
}

path "transit/keys/kek-agent-runtime-*" {
  capabilities = ["create"]
}

path "transit/keys/destroyed-kek-agent-runtime-*" {
  capabilities = ["read"]
}
