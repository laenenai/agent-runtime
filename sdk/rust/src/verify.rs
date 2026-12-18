//! Verification of the runtime's EdDSA tokens: call tokens (§2.5, §12b,
//! §12d), tool call and list tokens (§12f), and the typed run-less tokens.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::jcs;
use crate::jws::{Algorithm, JwkSet, JwsError, verify_compact};
use crate::objects::Label;

pub const TYP_RUNTIME_CALL: &str = "runtime-call+jwt";
pub const TYP_RUNTIME_JOB_CALL: &str = "runtime-job-call+jwt";
pub const TYP_RUNTIME_CONNECT_CALL: &str = "runtime-connect-call+jwt";
pub const TYP_RUNTIME_SYNC_CALL: &str = "runtime-sync-call+jwt";
pub const TYP_RUNTIME_TOOL: &str = "runtime-tool+jwt";
pub const TYP_RUNTIME_TOOL_LIST: &str = "runtime-tool-list+jwt";

pub const METHOD_TOOLS_CALL: &str = "tools/call";
pub const METHOD_TOOLS_LIST: &str = "tools/list";
pub const SCOPE_JOBS_REPORT: &str = "jobs.report";
pub const SCOPE_CONNECT_REPORT: &str = "connect.report";
pub const SCOPE_COMMANDS_SYNC: &str = "commands.sync";
pub const SCOPE_CONNECTIONS_REPORT: &str = "connections.report";
/// The call-token scope of `ReportRunSignal` (contract §17).
pub const SCOPE_RUN_SIGNAL: &str = "run.signal";
/// The largest signal seq, 2^53 - 1: seq travels as the `sseq` JWT number,
/// and the contract's JSON profile refuses larger integers.
pub const MAX_SIGNAL_SEQ: i64 = (1 << 53) - 1;

pub const LEEWAY_SECONDS: i64 = 60;
pub const CALL_MAX_LIFETIME_SECONDS: i64 = 60;
const MAX_TOKEN_BYTES: usize = 2048;

/// The expected endpoint context for a call token (contract §2.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallExpect {
    /// The runtime's deployment id expected in the token's `iss`.
    pub iss: String,
    /// The verifying app's own `ap_` key, derived from its issuer URL by
    /// [`CallExpect::new`] with the §12d.2 recipe.
    pub app: String,
    pub aud: String,
    pub scope: String,
}

impl CallExpect {
    /// Build an expectation for a verifying app. `iss` is the runtime
    /// deployment id the token must carry; `issuer` is the verifying app's own
    /// issuer URL (the entry `iss` in its configuration), from which the
    /// expected `app` key is derived once with [`crate::keys::app_key`].
    pub fn new(
        iss: impl Into<String>,
        issuer: impl Into<String>,
        aud: impl Into<String>,
        scope: impl Into<String>,
    ) -> Self {
        let iss = iss.into();
        let issuer = issuer.into();
        let app = crate::keys::app_key(&issuer);
        Self {
            iss,
            app,
            aud: aud.into(),
            scope: scope.into(),
        }
    }
}

/// Refusals from runtime-token verification. Each names a rule, never a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("format")]
    Format,
    #[error("header")]
    Header,
    #[error("alg")]
    Alg,
    #[error("kid")]
    Kid,
    #[error("typ")]
    Typ,
    #[error("signature")]
    Signature,
    #[error("iss")]
    Iss,
    #[error("aud")]
    Aud,
    #[error("app")]
    App,
    #[error("scope")]
    Scope,
    #[error("act")]
    Act,
    #[error("args")]
    Args,
    #[error("iat")]
    Iat,
    #[error("exp")]
    Exp,
    #[error("claims")]
    Claims,
    #[error("ring feature disabled")]
    RingUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Actor {
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub hash: String,
}

/// The verified claims of `runtime-call+jwt` (contract §2.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallTokenClaims {
    pub iss: String,
    #[serde(default)]
    pub app: String,
    pub aud: String,
    pub sub: String,
    pub tenant: String,
    pub space: String,
    pub thread: String,
    pub mjti: String,
    pub act: Actor,
    pub scope: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<String>,
    /// The signal_id of the one `ReportRunSignal` request a `run.signal`
    /// token is minted for (contract §2.5, §17); `None` on any other scope.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub sig: Option<String>,
    /// That request's seq, 1 to 2^53 - 1; `None` on any other scope.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub sseq: Option<i64>,
}

/// Deserializes a member that, when present, must hold a value: `null` is
/// refused rather than read as absent.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// `sig` and `sseq` are required and well formed on a `run.signal` token and
/// absent on every other scope.
fn check_signal_binding(claims: &CallTokenClaims) -> Result<(), VerifyError> {
    if claims.scope != SCOPE_RUN_SIGNAL {
        if claims.sig.is_some() || claims.sseq.is_some() {
            return Err(VerifyError::Claims);
        }
        return Ok(());
    }
    let sig_ok = claims.sig.as_deref().is_some_and(|sig| {
        sig.len() == 35
            && sig.starts_with("sg_")
            && sig[3..]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    let sseq_ok = claims
        .sseq
        .is_some_and(|sseq| (1..=MAX_SIGNAL_SEQ).contains(&sseq));
    if sig_ok && sseq_ok {
        Ok(())
    } else {
        Err(VerifyError::Claims)
    }
}

/// Verify a `runtime-call+jwt` against the runtime's key set and endpoint
/// expectations at Unix time `now`.
pub fn verify_call_token(
    raw: &str,
    keys: &JwkSet,
    expect: &CallExpect,
    now: i64,
) -> Result<CallTokenClaims, VerifyError> {
    let mut claims: CallTokenClaims = verify_eddsa(raw, keys, TYP_RUNTIME_CALL)?;

    if claims.iss != expect.iss {
        return Err(VerifyError::Iss);
    }
    if claims.aud != expect.aud {
        return Err(VerifyError::Aud);
    }
    check_app_claim(&claims.app, &expect.app)?;
    if claims.scope != expect.scope {
        return Err(VerifyError::Scope);
    }

    for id in [
        &claims.iss,
        &claims.aud,
        &claims.app,
        &claims.sub,
        &claims.tenant,
        &claims.thread,
        &claims.mjti,
        &claims.jti,
        &claims.scope,
    ] {
        if !valid_contract_id(id) {
            return Err(VerifyError::Claims);
        }
    }
    if !claims.space.is_empty() && !valid_contract_id(&claims.space) {
        return Err(VerifyError::Claims);
    }

    check_time(claims.iat, claims.exp, now)?;
    validate_act(&claims.scope, &claims.act)?;
    check_signal_binding(&claims)?;
    let (agent, grant) = normalize_agent_grant(claims.agent, claims.grant)?;
    claims.agent = agent;
    claims.grant = grant;
    Ok(claims)
}

fn verify_eddsa<T: DeserializeOwned>(
    raw: &str,
    keys: &JwkSet,
    expected_typ: &str,
) -> Result<T, VerifyError> {
    if raw.len() > MAX_TOKEN_BYTES {
        return Err(VerifyError::Format);
    }
    let verified =
        verify_compact(raw, Algorithm::EdDsa, expected_typ, keys).map_err(map_jws_error)?;
    // Signed objects are I-JSON: duplicate members, lone surrogates and
    // non-JSON input are refused before the claim view is decoded.
    jcs::canonicalize(&verified.payload).map_err(|_| VerifyError::Claims)?;
    serde_json::from_slice(&verified.payload).map_err(|_| VerifyError::Claims)
}

fn map_jws_error(err: JwsError) -> VerifyError {
    match err {
        JwsError::Format => VerifyError::Format,
        JwsError::Header => VerifyError::Header,
        JwsError::Alg => VerifyError::Alg,
        JwsError::Kid => VerifyError::Kid,
        JwsError::Typ => VerifyError::Typ,
        JwsError::Signature => VerifyError::Signature,
        JwsError::Key => VerifyError::Claims,
        JwsError::RingUnavailable => VerifyError::RingUnavailable,
    }
}

fn check_time(iat: i64, exp: i64, now: i64) -> Result<(), VerifyError> {
    if iat <= 0 || exp <= 0 {
        return Err(VerifyError::Iat);
    }
    if iat > now + LEEWAY_SECONDS {
        return Err(VerifyError::Iat);
    }
    if exp <= iat || exp - iat > CALL_MAX_LIFETIME_SECONDS {
        return Err(VerifyError::Exp);
    }
    if exp > now + CALL_MAX_LIFETIME_SECONDS + LEEWAY_SECONDS {
        return Err(VerifyError::Exp);
    }
    if now > exp + LEEWAY_SECONDS {
        return Err(VerifyError::Exp);
    }
    Ok(())
}

fn normalize_agent_grant(
    agent: Option<String>,
    grant: Option<String>,
) -> Result<(Option<String>, Option<String>), VerifyError> {
    let agent = agent.filter(|s| !s.is_empty());
    let grant = grant.filter(|s| !s.is_empty());
    if let Some(agent) = agent.as_deref() {
        if !valid_agent_id(agent) {
            return Err(VerifyError::Claims);
        }
    }
    if let Some(grant) = grant.as_deref() {
        if agent.is_none() || !valid_agent_id(grant) {
            return Err(VerifyError::Claims);
        }
    }
    Ok((agent, grant))
}

fn validate_act(scope: &str, act: &Actor) -> Result<(), VerifyError> {
    let allowed = match scope {
        "skills.fetch"
        | "skills.status"
        | "skills.search"
        | "threads.settings"
        | "run.context"
        | "run.land"
        | "run.transcript_grant"
        | "run.signal" => &["runtime"][..],
        "memory.search"
        | "memory.write"
        | "memory.forget"
        | "data.document_search"
        | "data.document_read"
        | "data.space_search"
        | "files.read"
        | "files.write" => &["skill", "tool"][..],
        _ => return Err(VerifyError::Act),
    };
    if !allowed.contains(&act.kind.as_str()) {
        return Err(VerifyError::Act);
    }
    match act.kind.as_str() {
        "runtime" => validate_runtime_act(act, "agent-runtime"),
        "skill" => {
            if !valid_skill_name(&act.name) || !valid_sha256(&act.hash) {
                return Err(VerifyError::Act);
            }
            Ok(())
        }
        "tool" => {
            if !valid_tool_name(&act.name) || !act.hash.is_empty() {
                return Err(VerifyError::Act);
            }
            Ok(())
        }
        _ => Err(VerifyError::Act),
    }
}

fn validate_runtime_act(act: &Actor, name: &str) -> Result<(), VerifyError> {
    if act.kind == "runtime" && act.name == name && act.hash.is_empty() {
        Ok(())
    } else {
        Err(VerifyError::Act)
    }
}

fn valid_contract_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn valid_app_key(s: &str) -> bool {
    s.len() == 35
        && s.starts_with("ap_")
        && s[3..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn check_app_claim(claims: &str, expected: &str) -> Result<(), VerifyError> {
    if claims.is_empty() || claims != expected || !valid_app_key(claims) {
        return Err(VerifyError::App);
    }
    Ok(())
}

fn valid_sha256(s: &str) -> bool {
    s.len() == 71
        && s.starts_with("sha256:")
        && s[7..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_crockford_ulid(s: &str) -> bool {
    s.len() == 26
        && s.bytes().all(|b| {
            b.is_ascii_digit()
                || matches!(b, b'A'..=b'H' | b'J'..=b'K' | b'M'..=b'N' | b'P'..=b'T' | b'V'..=b'Z')
        })
}

fn valid_agent_id(s: &str) -> bool {
    let Some((prefix, id)) = s.split_once('_') else {
        return false;
    };
    (2..=4).contains(&prefix.len())
        && prefix.bytes().all(|b| b.is_ascii_lowercase())
        && is_crockford_ulid(id)
}

fn valid_tool_leaf(s: &str) -> bool {
    let mut bytes = s.bytes();
    match bytes.next() {
        Some(first) if first.is_ascii_lowercase() || first.is_ascii_digit() => {}
        _ => return false,
    }
    (1..=63).contains(&s.len())
        && bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn valid_provider_name(s: &str) -> bool {
    if matches!(s, "app" | "builtin" | "mcp" | "local") {
        return false;
    }
    let mut bytes = s.bytes();
    matches!(bytes.next(), Some(first) if first.is_ascii_lowercase())
        && (2..=31).contains(&s.len())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn strip_ulid_segment<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(prefix)?;
    if rest.len() < 27 {
        return None;
    }
    let (id, tail) = rest.split_at(26);
    if !is_crockford_ulid(id) {
        return None;
    }
    tail.strip_prefix('/')
}

fn valid_skill_name(s: &str) -> bool {
    if s.len() > 128 {
        return false;
    }
    let tail = if let Some(t) = s.strip_prefix("platform/") {
        t
    } else if let Some(t) = s.strip_prefix("org/") {
        t
    } else if let Some(t) = strip_ulid_segment(s, "space/spc_") {
        t
    } else if let Some(t) = strip_ulid_segment(s, "personal/idn_") {
        t
    } else {
        return false;
    };
    valid_tool_leaf(tail)
}

fn valid_tool_name(s: &str) -> bool {
    if s.len() > 128 {
        return false;
    }
    let tail = if let Some(t) = s.strip_prefix("builtin/") {
        t
    } else if let Some(t) = s.strip_prefix("app/") {
        t
    } else if let Some(t) = strip_ulid_segment(s, "mcp/con_") {
        t
    } else if let Some((provider, t)) = s.split_once('/') {
        if !valid_provider_name(provider) {
            return false;
        }
        t
    } else {
        return false;
    };
    valid_tool_leaf(tail)
}

fn valid_label(label: &Label) -> bool {
    if !matches!(
        label.level.as_str(),
        "public" | "internal" | "confidential" | "restricted"
    ) {
        return false;
    }
    if label.compartments.len() > 32 {
        return false;
    }
    for pair in label.compartments.windows(2) {
        if pair[0] >= pair[1] {
            return false;
        }
    }
    label.compartments.iter().all(|c| {
        !c.is_empty()
            && c.len() <= 64
            && c.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !c.starts_with('-')
            && !c.ends_with('-')
            && !c.contains("--")
    })
}

/// The expected endpoint context for a `runtime-tool+jwt` (`tools/call`,
/// contract §12f.1). `arguments_json` is the call's arguments object exactly
/// as received; the verifier recomputes the action hash v1 over it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCallExpect {
    /// The runtime deployment id expected in the token's `iss`.
    pub iss: String,
    /// The verifying app's own `ap_` key, derived from its issuer URL by
    /// [`ToolCallExpect::new`] with the §12d.2 recipe.
    pub app: String,
    pub aud: String,
    pub scope: String,
    pub arguments_json: Vec<u8>,
}

impl ToolCallExpect {
    /// Build an expectation for a verifying app. `iss` is the runtime
    /// deployment id; `issuer` is the verifying app's own issuer URL, from
    /// which the expected `app` key is derived once.
    pub fn new(
        iss: impl Into<String>,
        issuer: impl Into<String>,
        aud: impl Into<String>,
        scope: impl Into<String>,
        arguments_json: impl Into<Vec<u8>>,
    ) -> Self {
        let iss = iss.into();
        let issuer = issuer.into();
        Self {
            iss,
            app: crate::keys::app_key(&issuer),
            aud: aud.into(),
            scope: scope.into(),
            arguments_json: arguments_json.into(),
        }
    }
}

/// The verified claims of `runtime-tool+jwt` (contract §12f.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCallClaims {
    pub iss: String,
    #[serde(default)]
    pub app: String,
    pub aud: String,
    pub sub: String,
    pub tenant: String,
    pub space: String,
    pub thread: String,
    pub mjti: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<String>,
    pub act: Actor,
    pub scope: String,
    pub args: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<String>,
    pub label: Label,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
}

/// Verify a `runtime-tool+jwt` for `tools/call` (contract §12f.1, §12f.3).
///
/// This function verifies what the token itself proves: the EdDSA signature
/// against `keys`, exact `typ`, `iss`, `aud`, `app`, `scope`, the qualified
/// tool `act`, the action-hash `args` against `expect.arguments_json`, claim
/// shapes, lifetime and `agent`/`grant` pairing.
///
/// The caller still owes the rest of §12f.3:
/// - bind the MCP method to this function (`tools/call`) and refuse every
///   other MCP method;
/// - consume each `jti` once through a replay store (kept until `exp` plus
///   the leeway);
/// - check that `mjti` names a run of a thread that has not ended;
/// - check that `sub` has the right to the tool in `tenant` and `space`;
/// - enforce the app's approval policy: when one is required, check that
///   `approval` names a decided approval for this run and action hash;
/// - check `label` against the tool's maximum sensitivity;
/// - label the results returned to the run per §11.2.
///
/// The caller also pins the runtime JWKS per deployment id from its own
/// configuration (`keys`) and supplies the expected deployment id, tools
/// audience, app key and tool name.
pub fn verify_tool_token(
    raw: &str,
    keys: &JwkSet,
    expect: &ToolCallExpect,
    now: i64,
) -> Result<ToolCallClaims, VerifyError> {
    let mut claims: ToolCallClaims = verify_eddsa(raw, keys, TYP_RUNTIME_TOOL)?;
    if claims.iss != expect.iss {
        return Err(VerifyError::Iss);
    }
    if claims.aud != expect.aud {
        return Err(VerifyError::Aud);
    }
    check_app_claim(&claims.app, &expect.app)?;
    if claims.scope != expect.scope {
        return Err(VerifyError::Scope);
    }
    for id in [
        &claims.iss,
        &claims.aud,
        &claims.app,
        &claims.sub,
        &claims.tenant,
        &claims.thread,
        &claims.mjti,
        &claims.jti,
    ] {
        if !valid_contract_id(id) {
            return Err(VerifyError::Claims);
        }
    }
    if !claims.space.is_empty() && !valid_contract_id(&claims.space) {
        return Err(VerifyError::Claims);
    }
    if !valid_tool_leaf(&claims.scope) {
        return Err(VerifyError::Scope);
    }
    if claims.act.kind != "tool"
        || !claims.act.hash.is_empty()
        || !valid_tool_name(&claims.act.name)
        || claims.act.name.rsplit_once('/').map(|(_, leaf)| leaf) != Some(claims.scope.as_str())
    {
        return Err(VerifyError::Act);
    }
    if !valid_sha256(&claims.args) {
        return Err(VerifyError::Args);
    }
    let expected_args = crate::digest::action_hash(&claims.act.name, &expect.arguments_json)
        .map_err(|_| VerifyError::Args)?;
    if expected_args != claims.args {
        return Err(VerifyError::Args);
    }
    if let Some(approval) = claims.approval.as_deref() {
        if !valid_contract_id(approval) {
            return Err(VerifyError::Claims);
        }
    }
    if !valid_label(&claims.label) {
        return Err(VerifyError::Claims);
    }
    check_time(claims.iat, claims.exp, now)?;
    let (agent, grant) = normalize_agent_grant(claims.agent, claims.grant)?;
    claims.agent = agent;
    claims.grant = grant;
    Ok(claims)
}

/// The expected endpoint context for a `runtime-tool-list+jwt` (`tools/list`,
/// contract §12f.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolListExpect {
    /// The runtime deployment id expected in the token's `iss`.
    pub iss: String,
    /// The verifying app's own `ap_` key, derived from its issuer URL by
    /// [`ToolListExpect::new`] with the §12d.2 recipe.
    pub app: String,
    pub aud: String,
    pub tenant: String,
}

impl ToolListExpect {
    /// Build an expectation for a verifying app. `iss` is the runtime
    /// deployment id; `issuer` is the verifying app's own issuer URL, from
    /// which the expected `app` key is derived once.
    pub fn new(
        iss: impl Into<String>,
        issuer: impl Into<String>,
        aud: impl Into<String>,
        tenant: impl Into<String>,
    ) -> Self {
        let iss = iss.into();
        let issuer = issuer.into();
        Self {
            iss,
            app: crate::keys::app_key(&issuer),
            aud: aud.into(),
            tenant: tenant.into(),
        }
    }
}

/// The verified claims of `runtime-tool-list+jwt` (contract §12f.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolListClaims {
    pub iss: String,
    #[serde(default)]
    pub app: String,
    pub aud: String,
    pub tenant: String,
    pub act: Actor,
    pub scope: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
}

/// Verify a `runtime-tool-list+jwt` for `tools/list` (contract §12f.2,
/// §12f.3).
///
/// This function verifies the EdDSA signature against `keys`, exact `typ`,
/// `iss`, `aud`, `app`, `tenant`, `act {runtime, toolgw}`, `scope`
/// `tools/list`, claim shapes and lifetime, and refuses every extra claim.
///
/// The caller still owes the rest of §12f.3:
/// - bind the MCP method to this function (`tools/list`) and refuse every
///   other MCP method;
/// - consume each `jti` once through a replay store (kept until `exp` plus
///   the leeway), for the list token too;
/// - check that `tenant` is a known, not suspended tenant of the app.
///
/// The `tools/call` duties do not apply to this token: it carries no run,
/// person, label, approval or result, so there is no `mjti`/thread live
/// check, no `sub` rights in `tenant` and `space`, no approval policy to
/// enforce, no `label` against the tool's maximum sensitivity, and no result
/// labelling (§11.2); `tools/list` answers the static tenant-wide catalogue
/// and every gate is applied at call time.
///
/// The caller also pins the runtime JWKS per deployment id from its own
/// configuration (`keys`) and supplies the expected deployment id, tools
/// audience, app key and tenant.
pub fn verify_tool_list_token(
    raw: &str,
    keys: &JwkSet,
    expect: &ToolListExpect,
    now: i64,
) -> Result<ToolListClaims, VerifyError> {
    let claims: ToolListClaims = verify_eddsa(raw, keys, TYP_RUNTIME_TOOL_LIST)?;
    if claims.iss != expect.iss {
        return Err(VerifyError::Iss);
    }
    if claims.aud != expect.aud {
        return Err(VerifyError::Aud);
    }
    check_app_claim(&claims.app, &expect.app)?;
    if claims.tenant != expect.tenant {
        return Err(VerifyError::Claims);
    }
    for id in [
        &claims.iss,
        &claims.aud,
        &claims.app,
        &claims.tenant,
        &claims.jti,
    ] {
        if !valid_contract_id(id) {
            return Err(VerifyError::Claims);
        }
    }
    validate_runtime_act(&claims.act, "toolgw")?;
    if claims.scope != METHOD_TOOLS_LIST {
        return Err(VerifyError::Scope);
    }
    check_time(claims.iat, claims.exp, now)?;
    Ok(claims)
}

/// The expected endpoint context for a `runtime-job-call+jwt` (contract §2.5,
/// §12b).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobCallExpect {
    /// The runtime deployment id expected in the token's `iss`.
    pub iss: String,
    /// The verifying app's own `ap_` key, derived from its issuer URL by
    /// [`JobCallExpect::new`] with the §12d.2 recipe.
    pub app: String,
    pub aud: String,
    pub tenant: String,
    pub job: String,
}

impl JobCallExpect {
    /// Build an expectation for a verifying app. `iss` is the runtime
    /// deployment id; `issuer` is the verifying app's own issuer URL, from
    /// which the expected `app` key is derived once.
    pub fn new(
        iss: impl Into<String>,
        issuer: impl Into<String>,
        aud: impl Into<String>,
        tenant: impl Into<String>,
        job: impl Into<String>,
    ) -> Self {
        let iss = iss.into();
        let issuer = issuer.into();
        Self {
            iss,
            app: crate::keys::app_key(&issuer),
            aud: aud.into(),
            tenant: tenant.into(),
            job: job.into(),
        }
    }
}

/// The verified claims of `runtime-job-call+jwt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobCallTokenClaims {
    pub iss: String,
    #[serde(default)]
    pub app: String,
    pub aud: String,
    pub tenant: String,
    pub job: String,
    pub act: Actor,
    pub scope: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
}

/// Verify a `runtime-job-call+jwt` for `jobs.report` (contract §2.5, §12b).
pub fn verify_job_call_token(
    raw: &str,
    keys: &JwkSet,
    expect: &JobCallExpect,
    now: i64,
) -> Result<JobCallTokenClaims, VerifyError> {
    let claims: JobCallTokenClaims = verify_eddsa(raw, keys, TYP_RUNTIME_JOB_CALL)?;
    if claims.iss != expect.iss {
        return Err(VerifyError::Iss);
    }
    if claims.aud != expect.aud {
        return Err(VerifyError::Aud);
    }
    check_app_claim(&claims.app, &expect.app)?;
    if claims.tenant != expect.tenant || claims.job != expect.job {
        return Err(VerifyError::Claims);
    }
    for id in [
        &claims.iss,
        &claims.aud,
        &claims.app,
        &claims.tenant,
        &claims.job,
        &claims.jti,
    ] {
        if !valid_contract_id(id) {
            return Err(VerifyError::Claims);
        }
    }
    validate_runtime_act(&claims.act, "agent-runtime")?;
    if claims.scope != SCOPE_JOBS_REPORT {
        return Err(VerifyError::Scope);
    }
    check_time(claims.iat, claims.exp, now)?;
    Ok(claims)
}

/// The expected endpoint context for a `runtime-connect-call+jwt` (contract
/// §2.5, §12d.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectCallExpect {
    /// The runtime deployment id expected in the token's `iss`.
    pub iss: String,
    /// The verifying app's own `ap_` key, derived from its issuer URL by
    /// [`ConnectCallExpect::new`] with the §12d.2 recipe.
    pub app: String,
    pub aud: String,
    pub tenant: String,
    pub intent: String,
}

impl ConnectCallExpect {
    /// Build an expectation for a verifying app. `iss` is the runtime
    /// deployment id; `issuer` is the verifying app's own issuer URL, from
    /// which the expected `app` key is derived once.
    pub fn new(
        iss: impl Into<String>,
        issuer: impl Into<String>,
        aud: impl Into<String>,
        tenant: impl Into<String>,
        intent: impl Into<String>,
    ) -> Self {
        let iss = iss.into();
        let issuer = issuer.into();
        Self {
            iss,
            app: crate::keys::app_key(&issuer),
            aud: aud.into(),
            tenant: tenant.into(),
            intent: intent.into(),
        }
    }
}

/// The verified claims of `runtime-connect-call+jwt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectCallTokenClaims {
    pub iss: String,
    #[serde(default)]
    pub app: String,
    pub aud: String,
    pub tenant: String,
    pub intent: String,
    pub act: Actor,
    pub scope: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
}

/// Verify a `runtime-connect-call+jwt` for `connect.report` (contract §2.5,
/// §12d.4).
pub fn verify_connect_call_token(
    raw: &str,
    keys: &JwkSet,
    expect: &ConnectCallExpect,
    now: i64,
) -> Result<ConnectCallTokenClaims, VerifyError> {
    let claims: ConnectCallTokenClaims = verify_eddsa(raw, keys, TYP_RUNTIME_CONNECT_CALL)?;
    if claims.iss != expect.iss {
        return Err(VerifyError::Iss);
    }
    if claims.aud != expect.aud {
        return Err(VerifyError::Aud);
    }
    check_app_claim(&claims.app, &expect.app)?;
    if claims.tenant != expect.tenant || claims.intent != expect.intent {
        return Err(VerifyError::Claims);
    }
    for id in [
        &claims.iss,
        &claims.aud,
        &claims.app,
        &claims.tenant,
        &claims.intent,
        &claims.jti,
    ] {
        if !valid_contract_id(id) {
            return Err(VerifyError::Claims);
        }
    }
    validate_runtime_act(&claims.act, "agent-runtime")?;
    if claims.scope != SCOPE_CONNECT_REPORT {
        return Err(VerifyError::Scope);
    }
    check_time(claims.iat, claims.exp, now)?;
    Ok(claims)
}

/// The expected endpoint context for a `runtime-sync-call+jwt` (contract
/// §2.5, §12d.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncCallExpect {
    /// The runtime deployment id expected in the token's `iss`.
    pub iss: String,
    /// The verifying app's own `ap_` key, derived from its issuer URL by
    /// [`SyncCallExpect::new`] with the §12d.2 recipe.
    pub app: String,
    pub aud: String,
    pub scope: String,
}

impl SyncCallExpect {
    /// Build an expectation for a verifying app. `iss` is the runtime
    /// deployment id; `issuer` is the verifying app's own issuer URL, from
    /// which the expected `app` key is derived once.
    pub fn new(
        iss: impl Into<String>,
        issuer: impl Into<String>,
        aud: impl Into<String>,
        scope: impl Into<String>,
    ) -> Self {
        let iss = iss.into();
        let issuer = issuer.into();
        Self {
            iss,
            app: crate::keys::app_key(&issuer),
            aud: aud.into(),
            scope: scope.into(),
        }
    }
}

/// The verified claims of `runtime-sync-call+jwt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncCallTokenClaims {
    pub iss: String,
    #[serde(default)]
    pub app: String,
    pub aud: String,
    pub act: Actor,
    pub scope: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
}

/// Verify a `runtime-sync-call+jwt` for `commands.sync` or
/// `connections.report` (contract §2.5, §12d.6).
pub fn verify_sync_call_token(
    raw: &str,
    keys: &JwkSet,
    expect: &SyncCallExpect,
    now: i64,
) -> Result<SyncCallTokenClaims, VerifyError> {
    let claims: SyncCallTokenClaims = verify_eddsa(raw, keys, TYP_RUNTIME_SYNC_CALL)?;
    if claims.iss != expect.iss {
        return Err(VerifyError::Iss);
    }
    if claims.aud != expect.aud {
        return Err(VerifyError::Aud);
    }
    check_app_claim(&claims.app, &expect.app)?;
    if claims.scope != expect.scope {
        return Err(VerifyError::Scope);
    }
    for id in [
        &claims.iss,
        &claims.aud,
        &claims.app,
        &claims.scope,
        &claims.jti,
    ] {
        if !valid_contract_id(id) {
            return Err(VerifyError::Claims);
        }
    }
    if !matches!(
        claims.scope.as_str(),
        SCOPE_COMMANDS_SYNC | SCOPE_CONNECTIONS_REPORT
    ) {
        return Err(VerifyError::Scope);
    }
    validate_runtime_act(&claims.act, "agent-runtime")?;
    check_time(claims.iat, claims.exp, now)?;
    Ok(claims)
}
