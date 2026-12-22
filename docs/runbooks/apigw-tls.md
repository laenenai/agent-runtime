# API gateway TLS and request bounds

`apigw` terminates TLS itself. Production requires this: a plain HTTP request has
no peer certificate, so the issuer's required client-certificate pin could never
pass. Development keeps plain HTTP when the TLS settings are absent.

This implements the gateway transport-security decision in the draft
`Architecture and API v1` (currently decision O-6). **The draft is not signed;
owner sign-off remains required.**

## Configure the listener

Set all three paths together:

```sh
export RUNTIME_ENV=production
export APIGW_TLS_CERT_FILE=/etc/agent-runtime/apigw/tls.crt
export APIGW_TLS_KEY_FILE=/etc/agent-runtime/apigw/tls.key
export APIGW_CLIENT_CA_FILE=/etc/agent-runtime/apigw/app-clients-ca.crt
```

- `APIGW_TLS_CERT_FILE` and `APIGW_TLS_KEY_FILE` are the gateway's server
  certificate and private key.
- `APIGW_CLIENT_CA_FILE` contains the CA certificates that issue **app client
  certificates**. It is not the CA bundle an HTTPS client uses to verify the
  gateway.
- A partial configuration, an unreadable key pair, or a client CA file with no
  certificates refuses startup. Production with none of these settings also
  refuses startup, before the gateway connects to its backing services.

The listener negotiates TLS 1.3 where both peers support it and never accepts
less than TLS 1.2. Clients must use an `https://` gateway URL and trust the CA
that issued the gateway's server certificate.

The TLS handshake uses `VerifyClientCertIfGiven`, not a globally mandatory app
certificate: `/docs` is available to non-app callers and development has routes
that admit callers without a client certificate. Every app route that requires
a pinned certificate still refuses a missing certificate in its authorization
check. When a certificate is presented, TLS verifies its chain against
`APIGW_CLIENT_CA_FILE`; the app check also compares the leaf's SHA-256 with the
issuer pin and rejects a leaf outside `NotBefore`..`NotAfter`. A client
certificate signed by the CA but not pinned therefore does not authenticate an
app.

## Roll out or rotate

1. Issue the gateway certificate for every DNS name or IP address clients use,
   and distribute its issuing CA to those clients.
2. Configure the three files and switch production clients from `http://` to
   `https://` as part of the gateway rollout. A plain HTTP client will not be
   redirected or upgraded.
3. Verify an app request with each pinned client certificate and verify that a
   request with no certificate is refused before removing any old listener.
4. For app client-certificate rotation, issue from the configured client CA and
   update the issuer registry's `client_cert_sha256` to the new leaf hash. CA
   verification alone does not replace the pin update. Do not put private-key
   contents, certificates, or registry documents in startup logs.

Plain HTTP remains valid only for development (`RUNTIME_ENV` unset, `dev`, or
`development`) with all three TLS settings absent.

## Request deadlines and body size

The server bounds header reads, whole request reads, idle keep-alive connections,
and header bytes. `WriteTimeout` is deliberately unset: it covers an entire HTTP
response and would terminate a healthy long-lived `WatchRun` stream. Shutdown
still has a deadline and forcibly closes streams that outlive its grace period.

Connect request bodies have a hard boundary before authentication and payload
decoding, including the finite message that opens `WatchRun`; only its response
is long-lived. The limit includes worst-case JSON string escaping, base64 inline
file encoding, and envelope overhead. It follows `MAX_DEV_FILE_BYTES` instead of
silently breaking the development stack's larger inline uploads. A request whose
declared content length exceeds the boundary gets HTTP 413. The standard
library's `MaxBytesReader` also enforces the boundary when the content length is
absent or false, and Connect's decoded-message limit applies the same compatible
ceiling after gzip decompression so compression cannot bypass it.
