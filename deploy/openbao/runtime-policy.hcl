# OpenBao policy for the runtime's workspace envelope encryption.
#
# The runtime holds a DEK-wrapping capability and nothing else: it may create
# a tenant's transit key on first use, ask transit to mint and unwrap DEKs,
# rotate a version, and read the key's metadata. It may not delete a key —
# crypto-shredding is an operator action — and it may not read plaintext key
# material out of any other path.
#
# The mount is transit's own (see keyring's openbaotransit), and the adapter
# prefixes every KEK id with "kek-". The logical names in the design are
# "agent-runtime-<tenant>", so the transit paths are
# "transit/*/kek-agent-runtime-*". Granting the unprefixed "agent-runtime-*"
# would match nothing.

path "transit/datakey/plaintext/kek-agent-runtime-*" {
  capabilities = ["update"]
}

path "transit/encrypt/kek-agent-runtime-*" {
  capabilities = ["update"]
}

path "transit/decrypt/kek-agent-runtime-*" {
  capabilities = ["update"]
}

path "transit/rewrap/kek-agent-runtime-*" {
  capabilities = ["update"]
}

# First use creates the key; rotation creates a version; reading reports the
# current version and confirms a destroyed key.
path "transit/keys/kek-agent-runtime-*" {
  capabilities = ["create", "read", "update"]
}

path "transit/keys/kek-agent-runtime-*/rotate" {
  capabilities = ["update"]
}

# openbaotransit's refuseIfDestroyed reads the destruction tombstone before
# and after every wrap and unwrap. The tombstone is a transit key named
# "destroyed-kek-agent-runtime-*", which the "kek-agent-runtime-*" glob above
# does not match, so the read is granted on its own line. Without it every
# operation fails with 403 instead of "not destroyed".
path "transit/keys/destroyed-kek-agent-runtime-*" {
  capabilities = ["read"]
}

# Per-app model keys (T-1) and the keyed tenancy tag are readable by the
# runtime's own identity and by no app policy. The runtime only reads them; the
# model-keys mount's contents are never written by this process.
path "model-keys/data/*" {
  capabilities = ["read"]
}

path "runtime/data/telemetry/tenancy-tag" {
  capabilities = ["read"]
}
