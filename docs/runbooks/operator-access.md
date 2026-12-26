# Operator access: the kill switches (ops.v1 SwitchService)

The kill switches — stop or resume a tool, skill, model or every run, globally
or for one tenant — live behind their own Connect service,
`laenenai.agentruntime.ops.v1.SwitchService`. Its callers are **operators**:
identities the runtime itself pins, not apps and not run tokens. A run token,
whatever roles it carries (`platform_admin` and `admin` included), cannot set,
lift or override a switch: the app package's `ControlService.Stop/Resume/List`
answer `permission_denied` with
`operator switches moved to laenenai.agentruntime.ops.v1.SwitchService`. The
one app-signed control surface is `ApplyAppControl`, which applies an app's
commands to its **own** threads and runs only.

This implements the operator-credential decision of the `Architecture and API
v1` draft (O-4, O-5, D10 stage 1) and closes security review S-2: whoever holds
an app's signing key can no longer mint a role that lifts an operator's global
stop.

## Make an operator certificate

Production identifies an operator by a client certificate the gateway pins.
Issue one from the CA your deployment already uses for app client certificates
(the CA in `APIGW_CLIENT_CA_FILE`), or a dedicated operator CA:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout operator.key -out operator.crt -days 90 -nodes \
  -subj "/CN=oncall" -addext "extendedKeyUsage=clientAuth"
```

The leaf's SHA-256 is the pin; the common name is only a label. Keep the key
where the operator's `artctl` runs can read it — it reaches the gateway only
as the TLS client certificate itself, and never appears in a log line.

## Pin it

`OPERATORS_FILE` names the gateway's operator registry, read once at start-up:

```yaml
operators:
  - name: oncall
    client_cert_sha256: <hex sha-256 of operator.crt>
    platform_admin: true          # any scope, global included
  - name: acme-admin
    client_cert_sha256: <hex sha-256>
    tenants:                      # tenant-scoped: never global, and each
                                  # entry names the issuer the tenant belongs to
      - issuer: https://app.example
        tenant: org_01JFQ7Z8K3M9X2C4V6B8N0P1R3
```

- The pin is the hex SHA-256 of the certificate exactly as presented; colons
  and upper case are accepted and normalised.
- Every operator needs `platform_admin` or at least one tenant scope. A
  tenant scope names both the issuer the tenant belongs to and the tenant id
  (`{issuer: <iss>, tenant: <id>}`); a bare tenant string is refused at
  start-up, and so is an unknown member. The tenant id must be a valid
  runtime id, and the issuer one the gateway trusts.
- Names are unique and at most 128 characters; a name becomes the switch's
  `by` value and its audit record, so it is shown to the model and the user —
  never a secret.
- Production refuses to start without `OPERATORS_FILE`, and refuses any
  operator in it without a `client_cert_sha256`. An invalid file (unknown
  member, duplicate name or pin, two unpinned operators) refuses start-up in
  every environment.
- With no operator configured the service still mounts and answers
  `unauthenticated`: the switches keep their authorisation and lose their
  callers.

To rotate, issue a new certificate, add a second entry with its pin, restart,
verify, then remove the old entry. The pin — not CA verification alone — is
the authority.

## The development loopback rule

Development may leave one operator's `client_cert_sha256` empty. On a
non-production deployment (`RUNTIME_ENV` unset, `dev` or `development`), a
**loopback** peer presenting no client certificate is that operator, so
`artctl control …` on the same machine as the gateway needs zero setup.
`deploy/dev/operators.yaml` ships exactly this: one unpinned `platform_admin`
named `dev`.

Production closes the rule: every operator is pinned, and a peer without a
pinned certificate — loopback included — is `unauthenticated`. The refusal is
one message for every failure; which check failed is not the caller's to
learn.

## Use artctl

```sh
artctl control stop tool mcp_erp_book_invoice --tenant org_… --issuer https://app.example --reason "INC-2041" [--for 2h]
artctl control stop runs --reason "suspected prompt injection"
artctl control resume tool mcp_erp_book_invoice
artctl control list [--tenant org_… --issuer https://app.example]
```

The gateway decides who the caller is; the CLI sends no role, caller-tenant or
user header. In production, present the pinned certificate:

```sh
export ARTCTL_CLIENT_CERT=operator.crt
export ARTCTL_CLIENT_CERT_KEY=operator.key
```

When the gateway refuses the operator credential, `artctl` answers with one
error that names the fix: run on the gateway's machine in development (the
loopback rule needs no certificate), or present the pinned certificate in
production.

## What an operator may do

- A `platform_admin` operator sets, removes and lists switches in any scope,
  global included.
- A tenant-scoped operator may act only on the (issuer, tenant) pairs its
  registry entry pins: the request must name that entry's issuer as well as
  its tenant, and the issuer must be one the gateway trusts. The same tenant
  id under any other issuer is `permission_denied` and nothing is written —
  two issuers may mint the same tenant id, and an operator pinned to one of
  them never reaches the other's data. A global switch or the global scope is
  `permission_denied` too.
- A stop requires a reason (shown to the model and the user, at most 200
  characters) and may carry an expiry of at most 30 days.
- Every change is audited, with the operator's configured name as `by`.

## What an app can no longer do

An app-signed run token with `roles: ["platform_admin"]` or `["admin"]` used
to authorise `ControlService.Stop/Resume/List`; because the app itself signs
those tokens, whoever held the app key could lift an operator's stop. Those
three calls now always answer `permission_denied` and name the service the
switches moved to. `ApplyAppControl` (an app's self-stop on its own threads
and runs) is unchanged, and nothing an app can sign reaches or modifies a
switch set through ops.v1.
