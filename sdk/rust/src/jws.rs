//! Compact JWS signing and verification with the contract's header rules.
//!
//! ES256 signs app-signed objects. ES256 and EdDSA verify them against a key
//! set the caller already trusts. `jku`, `x5u`, `x5c` and `jwk` header members
//! are accepted and ignored; `crit`, unknown members, a wrong `alg` and a wrong
//! `typ` are refused. Errors never carry a token, key or claim value.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::jcs;
use crate::secret::SigningKey;

/// Supported JWS algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Es256,
    EdDsa,
}

impl Algorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::EdDsa => "EdDSA",
        }
    }
}

/// Refusals from compact JWS handling. Each names a rule, never a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JwsError {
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
    #[error("key")]
    Key,
    #[error("ring feature disabled")]
    RingUnavailable,
}

/// One public JWK. Extra JWK members are ignored on input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
}

/// A JWK set supplied by the caller.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct JwkSet {
    #[serde(default)]
    pub keys: Vec<Jwk>,
}

impl JwkSet {
    pub fn from_json(raw: &[u8]) -> Result<Self, JwsError> {
        serde_json::from_slice(raw).map_err(|_| JwsError::Format)
    }
}

/// The checked protected header of a verified compact JWS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHeader {
    pub alg: String,
    pub kid: String,
    pub typ: String,
}

/// A verified compact JWS and its decoded payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedJws {
    pub header: VerifiedHeader,
    pub payload: Vec<u8>,
}

/// Verify a compact JWS against a trusted key set.
pub fn verify_compact(
    raw: &str,
    expected_alg: Algorithm,
    expected_typ: &str,
    keys: &JwkSet,
) -> Result<VerifiedJws, JwsError> {
    let mut parts = raw.split('.');
    let (Some(h64), Some(p64), Some(s64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JwsError::Format);
    };
    if h64.is_empty() || p64.is_empty() || s64.is_empty() {
        return Err(JwsError::Format);
    }
    let header_bytes = URL_SAFE_NO_PAD.decode(h64).map_err(|_| JwsError::Format)?;
    let payload = URL_SAFE_NO_PAD.decode(p64).map_err(|_| JwsError::Format)?;
    let signature = URL_SAFE_NO_PAD.decode(s64).map_err(|_| JwsError::Format)?;

    // Canonicalizing also detects duplicate header members. Unknown members
    // risk being interpreted differently by two verifiers, so they are refused.
    let canonical_header = jcs::canonicalize(&header_bytes).map_err(|_| JwsError::Header)?;
    let header_value: Value =
        serde_json::from_slice(&canonical_header).map_err(|_| JwsError::Header)?;
    let header_obj = header_value.as_object().ok_or(JwsError::Header)?;
    for key in header_obj.keys() {
        match key.as_str() {
            "alg" | "kid" | "typ" | "jku" | "x5u" | "x5c" | "jwk" => {}
            "crit" => return Err(JwsError::Header),
            _ => return Err(JwsError::Header),
        }
    }
    let alg = header_obj
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(JwsError::Header)?;
    let kid = header_obj
        .get("kid")
        .and_then(Value::as_str)
        .ok_or(JwsError::Header)?;
    let typ = header_obj
        .get("typ")
        .and_then(Value::as_str)
        .ok_or(JwsError::Header)?;
    if kid.is_empty() {
        return Err(JwsError::Header);
    }
    if alg != expected_alg.as_str() {
        return Err(JwsError::Alg);
    }
    if typ != expected_typ {
        return Err(JwsError::Typ);
    }

    let signing_input = format!("{h64}.{p64}");
    let candidates: Vec<&Jwk> = keys
        .keys
        .iter()
        .filter(|k| k.kid.as_deref() == Some(kid))
        .collect();
    if candidates.is_empty() {
        return Err(JwsError::Kid);
    }
    let mut verified = false;
    for jwk in candidates {
        if let Some(jwk_alg) = jwk.alg.as_deref() {
            if jwk_alg != expected_alg.as_str() {
                continue;
            }
        }
        if verify_with_jwk(expected_alg, jwk, signing_input.as_bytes(), &signature)? {
            verified = true;
            break;
        }
    }
    if !verified {
        return Err(JwsError::Signature);
    }
    Ok(VerifiedJws {
        header: VerifiedHeader {
            alg: alg.to_string(),
            kid: kid.to_string(),
            typ: typ.to_string(),
        },
        payload,
    })
}

#[cfg(feature = "ring")]
fn verify_with_jwk(
    alg: Algorithm,
    jwk: &Jwk,
    signing_input: &[u8],
    signature: &[u8],
) -> Result<bool, JwsError> {
    use ring::signature::{ECDSA_P256_SHA256_FIXED, ED25519, UnparsedPublicKey};

    let x = jwk
        .x
        .as_deref()
        .ok_or(JwsError::Key)
        .and_then(|s| URL_SAFE_NO_PAD.decode(s).map_err(|_| JwsError::Key))?;
    match alg {
        Algorithm::Es256 => {
            if jwk.kty != "EC" || jwk.crv.as_deref() != Some("P-256") {
                return Err(JwsError::Key);
            }
            let y = jwk
                .y
                .as_deref()
                .ok_or(JwsError::Key)
                .and_then(|s| URL_SAFE_NO_PAD.decode(s).map_err(|_| JwsError::Key))?;
            if x.len() != 32 || y.len() != 32 || signature.len() != 64 {
                return Err(JwsError::Signature);
            }
            let mut point = Vec::with_capacity(65);
            point.push(4);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point);
            Ok(key.verify(signing_input, signature).is_ok())
        }
        Algorithm::EdDsa => {
            if jwk.kty != "OKP" || jwk.crv.as_deref() != Some("Ed25519") {
                return Err(JwsError::Key);
            }
            if x.len() != 32 || signature.len() != 64 {
                return Err(JwsError::Signature);
            }
            let key = UnparsedPublicKey::new(&ED25519, x);
            Ok(key.verify(signing_input, signature).is_ok())
        }
    }
}

#[cfg(not(feature = "ring"))]
fn verify_with_jwk(
    _alg: Algorithm,
    _jwk: &Jwk,
    _signing_input: &[u8],
    _signature: &[u8],
) -> Result<bool, JwsError> {
    Err(JwsError::RingUnavailable)
}

fn signing_header(alg: Algorithm, kid: &str, typ: &str) -> Result<Vec<u8>, JwsError> {
    let header_value = serde_json::json!({
        "alg": alg.as_str(),
        "kid": kid,
        "typ": typ,
    });
    serde_json::to_vec(&header_value).map_err(|_| JwsError::Header)
}

/// Sign payload bytes as a compact ES256 JWS with `typ`.
#[cfg(feature = "ring")]
pub fn sign_es256(key: &SigningKey, typ: &str, payload: &[u8]) -> Result<String, JwsError> {
    use ring::rand::SystemRandom;

    let pair = key.ecdsa_pair()?;
    let header = signing_header(Algorithm::Es256, key.kid(), typ)?;
    let h64 = URL_SAFE_NO_PAD.encode(&header);
    let p64 = URL_SAFE_NO_PAD.encode(payload);
    let signing_input = format!("{h64}.{p64}");
    let rng = SystemRandom::new();
    let sig = pair
        .sign(&rng, signing_input.as_bytes())
        .map_err(|_| JwsError::Signature)?;
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(sig.as_ref())
    ))
}

#[cfg(not(feature = "ring"))]
pub fn sign_es256(_key: &SigningKey, _typ: &str, _payload: &[u8]) -> Result<String, JwsError> {
    Err(JwsError::RingUnavailable)
}

/// Sign payload bytes as a compact EdDSA JWS with `typ`.
#[cfg(feature = "ring")]
pub fn sign_eddsa(key: &SigningKey, typ: &str, payload: &[u8]) -> Result<String, JwsError> {
    let pair = key.ed25519_pair()?;
    let header = signing_header(Algorithm::EdDsa, key.kid(), typ)?;
    let h64 = URL_SAFE_NO_PAD.encode(&header);
    let p64 = URL_SAFE_NO_PAD.encode(payload);
    let signing_input = format!("{h64}.{p64}");
    let sig = pair.sign(signing_input.as_bytes());
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(sig.as_ref())
    ))
}

#[cfg(not(feature = "ring"))]
pub fn sign_eddsa(_key: &SigningKey, _typ: &str, _payload: &[u8]) -> Result<String, JwsError> {
    Err(JwsError::RingUnavailable)
}
