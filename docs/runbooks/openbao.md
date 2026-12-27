# OpenBao: Kubernetes auth, private CA and mount names

Use this runbook for the PN55 runtime lab, whose Kubernetes auth mount is
`kubernetes-pn55` and whose OpenBao mounts carry the `ar-` prefix. The runtime
uses role `ar-runtime`, the API gateway `ar-apigw`, and toolgw `ar-toolgw`.
All three roles have a one-hour token TTL and a four-hour maximum TTL.

## Kubernetes auth

The lab runs one Kubernetes ServiceAccount per process identity, in its
namespace `agent-runtime-lab`: `runtime`, `apigw` and `toolgw`, declared
in `deploy/k8s/agent-runtime-lab/serviceaccounts.yaml` (or created
directly):

```sh
kubectl -n agent-runtime-lab create serviceaccount runtime
kubectl -n agent-runtime-lab create serviceaccount apigw
kubectl -n agent-runtime-lab create serviceaccount toolgw
```

OpenBao's own ServiceAccount must be allowed to review the projected runtime
tokens. This example assumes that ServiceAccount is `openbao` in the `openbao`
namespace; substitute the actual deployment identity:

```sh
kubectl create clusterrolebinding openbao-auth-delegator \
  --clusterrole=system:auth-delegator \
  --serviceaccount=openbao:openbao
```

Enable and configure the auth mount with the cluster API address, its CA, and
an OpenBao token-reviewer credential. Read those credentials from their files;
never put their contents in a command, log, ticket or this runbook:

```sh
bao auth enable -path=kubernetes-pn55 kubernetes
bao write auth/kubernetes-pn55/config \
  kubernetes_host=https://kubernetes.default.svc \
  kubernetes_ca_cert=@/path/to/cluster-ca.pem \
  token_reviewer_jwt=@/path/to/reviewer.jwt
```

Bind each role to exactly its ServiceAccount, namespace and policy:

```sh
bao write auth/kubernetes-pn55/role/ar-runtime \
  bound_service_account_names=runtime \
  bound_service_account_namespaces=agent-runtime-lab \
  policies=ar-runtime token_ttl=1h token_max_ttl=4h
bao write auth/kubernetes-pn55/role/ar-apigw \
  bound_service_account_names=apigw \
  bound_service_account_namespaces=agent-runtime-lab \
  policies=ar-apigw token_ttl=1h token_max_ttl=4h
bao write auth/kubernetes-pn55/role/ar-toolgw \
  bound_service_account_names=toolgw \
  bound_service_account_namespaces=agent-runtime-lab \
  policies=ar-toolgw token_ttl=1h token_max_ttl=4h
```

The default policy files in `deploy/openbao/*.hcl` assume the **default**
mount names (`transit`, `model-keys`, `runtime` and `toolgw`). They do not
change when the runtime environment changes. For the PN55 mounts, install
policies with every quoted mount prefix renamed, for example:

```sh
sed \
  -e 's/"transit\//"ar-transit\//g' \
  -e 's/"model-keys\//"ar-model-keys\//g' \
  -e 's/"runtime\//"ar-runtime\//g' \
  deploy/openbao/runtime-policy.hcl | bao policy write ar-runtime -
sed -e 's/"transit\//"ar-transit\//g' \
  deploy/openbao/apigw-policy.hcl | bao policy write ar-apigw -
sed -e 's/"toolgw\//"ar-toolgw\//g' \
  deploy/openbao/toolgw-policy.hcl | bao policy write ar-toolgw -
```

The apigw policy (`deploy/openbao/apigw-policy.hcl`) grants exactly the
gateway's three key-manager uses, all under `kek-agent-runtime-*`: mint
and unwrap the per-thread workspace DEKs, unwrap the held-state run keys,
and mint and unwrap the tenant and person command-journal DEKs
(`transit/datakey/plaintext` and `transit/decrypt`), plus create and
update of those transit keys on first use and the
`destroyed-kek-agent-runtime-*` tombstone read — no model-key or
tenancy-tag access. The runtime policy reads the same tombstones
(`deploy/openbao/runtime-policy.hcl`).

Mount each pod's projected ServiceAccount token at the normal Kubernetes path.
The client reads the file again on every login, re-logs in around two-thirds
of the token lease (with jitter), and re-logs in once after a 403. A failed
login or a second 403 fails the protected operation closed.

## Private CA and TLS

Set `OPENBAO_CACERT` to a readable PEM file containing the private CA that
signed OpenBao's server certificate. When set, this is the **only** trusted
root: system roots are not added. Every OpenBao client requires TLS 1.2 or
newer. `OPENBAO_ADDR` remains the base server URL, such as
`https://openbao.openbao.svc:8200`, without userinfo, an API path, a query or a
fragment.

## Environment

| Variable | Meaning | Default |
| --- | --- | --- |
| `OPENBAO_ADDR` | OpenBao base URL | required |
| `OPENBAO_AUTH` | `token` or `kubernetes` | `token` |
| `OPENBAO_TOKEN` | Static token when auth is `token` | required for token auth |
| `OPENBAO_K8S_MOUNT` | Kubernetes auth mount | required for Kubernetes auth |
| `OPENBAO_K8S_ROLE` | Role bound to the pod ServiceAccount | required for Kubernetes auth |
| `OPENBAO_K8S_JWT_FILE` | Projected ServiceAccount token file | `/var/run/secrets/kubernetes.io/serviceaccount/token` |
| `OPENBAO_CACERT` | PEM file for the sole trusted OpenBao CA | system roots when unset |
| `OPENBAO_MODEL_KEYS_MOUNT` | KV v2 mount for per-app model keys | `model-keys` |
| `OPENBAO_RUNTIME_MOUNT` | KV v2 mount for runtime secrets | `runtime` |
| `OPENBAO_TOOLGW_MOUNT` | KV v2 mount for toolgw provider secrets | `toolgw` |
| `OPENBAO_TRANSIT_MOUNT` | Transit mount for the keyring | `transit` |

For the PN55 runtime, set the mounts to `ar-model-keys`, `ar-runtime` and
`ar-transit`, and set its role to `ar-runtime`. For the API gateway, set
`OPENBAO_TRANSIT_MOUNT=ar-transit` and `OPENBAO_K8S_ROLE=ar-apigw`. For
toolgw, set `OPENBAO_TOOLGW_MOUNT=ar-toolgw` and `OPENBAO_K8S_ROLE=ar-toolgw`.

Issuer entries retain the stable logical reference
`litellm_key_ref: model-keys/<name>`; only the physical OpenBao mount changes.
Provider records likewise retain references beginning `toolgw/providers/`.
The reference validation rules are unchanged.

Static-token auth remains available for compatibility, including in
production, but a production client emits one warning naming finding **S-14**.
Kubernetes auth is the preferred long-lived deployment configuration.
