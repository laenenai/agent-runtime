# OpenBao policy for toolgw's upstream provider secrets.
#
# The toolgw role reads provider secrets from its own KV v2 mount, toolgw/:
# data at toolgw/providers/* and nothing else. It has no write capability
# anywhere and cannot read the runtime's keyring, model-key or tenancy-tag
# paths. Provider records carry only toolgw/providers/<name>#<field> refs.
# Secrets live in toolgw's memory for an upstream call and are never logged.

path "toolgw/data/providers/*" {
  capabilities = ["read"]
}
