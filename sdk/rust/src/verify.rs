//! Verification of the runtime's `runtime-call+jwt` call tokens.

use serde::{Deserialize, Serialize};

use crate::jws::{Algorithm, JwkSet, JwsError, verify_compact};

pub const TYP_RUNTIME_CALL: &str = "runtime-call+jwt";
pub const LEEWAY_SECONDS: i64 = 60;
pub const CALL_MAX_LIFETIME_SECONDS: i64 = 60;
const MAX_TOKEN_BYTES: usize = 2048;

/// The expected endpoint context for a call token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallExpect {
    pub iss: String,
    pub aud: String,
    pub app: String,
    pub scope: String,
}

/// Refusals from call-token verification. Each names a rule, never a value.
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
    pub aud: String,
    pub app: String,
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
}

/// Verify a `runtime-call+jwt` against the runtime's key set and endpoint
/// expectations at Unix time `now`.
pub fn verify_call_token(
    raw: &str,
    keys: &JwkSet,
    expect: &CallExpect,
    now: i64,
) -> Result<CallTokenClaims, VerifyError> {
    if raw.len() > MAX_TOKEN_BYTES {
        return Err(VerifyError::Format);
    }
    let verified =
        verify_compact(raw, Algorithm::EdDsa, TYP_RUNTIME_CALL, keys).map_err(|e| match e {
            JwsError::Format => VerifyError::Format,
            JwsError::Header => VerifyError::Header,
            JwsError::Alg => VerifyError::Alg,
            JwsError::Kid => VerifyError::Kid,
            JwsError::Typ => VerifyError::Typ,
            JwsError::Signature => VerifyError::Signature,
            JwsError::Key => VerifyError::Claims,
            JwsError::RingUnavailable => VerifyError::RingUnavailable,
        })?;
    let mut claims: CallTokenClaims =
        serde_json::from_slice(&verified.payload).map_err(|_| VerifyError::Claims)?;

    if claims.iss != expect.iss {
        return Err(VerifyError::Iss);
    }
    if claims.aud != expect.aud {
        return Err(VerifyError::Aud);
    }
    if claims.app != expect.app {
        return Err(VerifyError::App);
    }
    if claims.scope != expect.scope {
        return Err(VerifyError::Scope);
    }

    for id in [
        &claims.iss,
        &claims.aud,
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
    if !claims.app.is_empty() && !valid_call_app(&claims.app) {
        return Err(VerifyError::Claims);
    }

    // Time rules of §2.7: ±60 s leeway, lifetime measured from iat.
    if claims.iat <= 0 || claims.exp <= 0 {
        return Err(VerifyError::Iat);
    }
    if claims.iat > now + LEEWAY_SECONDS {
        return Err(VerifyError::Iat);
    }
    if claims.exp <= claims.iat || claims.exp - claims.iat > CALL_MAX_LIFETIME_SECONDS {
        return Err(VerifyError::Exp);
    }
    if claims.exp > now + CALL_MAX_LIFETIME_SECONDS + LEEWAY_SECONDS {
        return Err(VerifyError::Exp);
    }
    if now > claims.exp + LEEWAY_SECONDS {
        return Err(VerifyError::Exp);
    }

    validate_act(&claims.scope, &claims.act)?;

    let agent = claims.agent.as_deref().filter(|s| !s.is_empty());
    let grant = claims.grant.as_deref().filter(|s| !s.is_empty());
    if let Some(agent) = agent {
        if !valid_agent_id(agent) {
            return Err(VerifyError::Claims);
        }
    }
    if let Some(grant) = grant {
        if agent.is_none() || !valid_agent_id(grant) {
            return Err(VerifyError::Claims);
        }
    }
    claims.agent = agent.map(ToOwned::to_owned);
    claims.grant = grant.map(ToOwned::to_owned);
    Ok(claims)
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
        | "run.signal"
        | "jobs.report"
        | "connect.report"
        | "commands.sync"
        | "connections.report" => &["runtime"][..],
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
        "runtime" => {
            if act.name != "agent-runtime" || !act.hash.is_empty() {
                return Err(VerifyError::Act);
            }
        }
        "skill" => {
            if !valid_qualified_name(&act.name) || !valid_sha256(&act.hash) {
                return Err(VerifyError::Act);
            }
        }
        "tool" => {
            if !valid_qualified_name(&act.name) || !act.hash.is_empty() {
                return Err(VerifyError::Act);
            }
        }
        _ => return Err(VerifyError::Act),
    }
    Ok(())
}

fn valid_contract_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn valid_call_app(s: &str) -> bool {
    // The app claim is the issuer id; issuers are URLs or ids.
    s.len() <= 2048 && !s.is_empty() && !s.chars().any(char::is_whitespace)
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

fn valid_qualified_name(s: &str) -> bool {
    if s == "agent-runtime" {
        return true;
    }
    let rest = if let Some(r) = s.strip_prefix("platform/") {
        r
    } else if let Some(r) = s.strip_prefix("org/") {
        r
    } else if let Some(r) = s.strip_prefix("builtin/") {
        r
    } else if let Some(r) = s.strip_prefix("app/") {
        r
    } else if let Some(r) = s.strip_prefix("space/spc_") {
        let Some((id, r)) = split_id_and_tail(r) else {
            return false;
        };
        if !is_crockford_ulid(id) {
            return false;
        }
        r
    } else if let Some(r) = s.strip_prefix("personal/idn_") {
        let Some((id, r)) = split_id_and_tail(r) else {
            return false;
        };
        if !is_crockford_ulid(id) {
            return false;
        }
        r
    } else if let Some(r) = s.strip_prefix("mcp/con_") {
        let Some((id, r)) = split_id_and_tail(r) else {
            return false;
        };
        if !is_crockford_ulid(id) {
            return false;
        }
        r
    } else {
        return false;
    };
    let Some(tail) = rest.strip_prefix('/') else {
        return false;
    };
    let mut bytes = tail.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    tail.len() >= 1
        && tail.len() <= 63
        && bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn split_id_and_tail(s: &str) -> Option<(&str, &str)> {
    if s.len() < 26 {
        return None;
    }
    Some((&s[..26], &s[26..]))
}
