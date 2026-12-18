//! Digest helpers of app-runtime-v1: messages, inputs, outputs and action hash.
//!
//! Every digest is `"sha256:"` plus lowercase hex of SHA-256 over the JCS form
//! of the contract's canonical object.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::jcs::{self, JcsError};

/// Refusals when building a contract digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DigestError {
    #[error("{0}")]
    Jcs(#[from] JcsError),
    #[error("invalid input entry")]
    InvalidInput,
    #[error("invalid output grant")]
    InvalidOutputGrant,
}

impl DigestError {
    /// The contract refusal code, when the failure is a JCS refusal.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Jcs(e) => e.code(),
            Self::InvalidInput => "invalid_input",
            Self::InvalidOutputGrant => "invalid_output_grant",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestToolCall {
    pub id: String,
    pub name: String,
    pub arguments_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestMessage {
    pub id: String,
    pub role: String,
    pub content: String,
    pub tool_calls: Vec<DigestToolCall>,
    pub tool_call_id: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputLabel {
    pub level: String,
    pub compartments: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputEntry {
    pub set: String,
    pub name: String,
    pub sha256: String,
    pub label: InputLabel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestFormField {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestOutputGrant {
    pub url: String,
    pub fields: Vec<DigestFormField>,
    pub max_bytes: i64,
    pub expires_unix: i64,
    pub recipient: String,
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let sum = Sha256::digest(bytes);
    let mut out = String::with_capacity(71);
    out.push_str("sha256:");
    for b in sum {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// `"sha256:"` + hex(SHA-256(JCS({"v":1,"messages":[...]}))).
pub fn messages_digest(messages: &[DigestMessage]) -> Result<String, DigestError> {
    let body = json!({
        "v": 1,
        "messages": messages.iter().map(|m| json!({
            "id": m.id,
            "role": m.role,
            "content": m.content,
            "tool_calls": m.tool_calls.iter().map(|c| json!({
                "id": c.id,
                "name": c.name,
                "arguments_json": c.arguments_json,
            })).collect::<Vec<_>>(),
            "tool_call_id": m.tool_call_id,
            "label": m.label,
        })).collect::<Vec<_>>(),
    });
    Ok(sha256_prefixed(&jcs::canonicalize_value(&body)?))
}

/// `"sha256:"` + hex(SHA-256(JCS(input manifest))) for README §11.1.
pub fn inputs_digest(entries: &[InputEntry]) -> Result<String, DigestError> {
    let mut sorted: Vec<&InputEntry> = entries.iter().collect();
    for e in &sorted {
        validate_input(e)?;
    }
    sorted.sort_by(|a, b| {
        a.set
            .as_bytes()
            .cmp(b.set.as_bytes())
            .then_with(|| a.name.as_bytes().cmp(b.name.as_bytes()))
    });
    for pair in sorted.windows(2) {
        if pair[0].set == pair[1].set && pair[0].name == pair[1].name {
            return Err(DigestError::InvalidInput);
        }
    }
    let body = json!({
        "v": 1,
        "inputs": sorted.iter().map(|e| json!({
            "set": e.set,
            "name": e.name,
            "sha256": e.sha256,
            "label": {
                "level": e.label.level,
                "compartments": e.label.compartments,
            },
        })).collect::<Vec<_>>(),
    });
    Ok(sha256_prefixed(&jcs::canonicalize_value(&body)?))
}

fn validate_input(e: &InputEntry) -> Result<(), DigestError> {
    if e.set != "input" && e.set != "dev" {
        return Err(DigestError::InvalidInput);
    }
    if e.name.is_empty() {
        return Err(DigestError::InvalidInput);
    }
    if !is_lower_hex(&e.sha256, 64) {
        return Err(DigestError::InvalidInput);
    }
    if !matches!(
        e.label.level.as_str(),
        "public" | "internal" | "confidential" | "restricted"
    ) {
        return Err(DigestError::InvalidInput);
    }
    if e.label.compartments.len() > 32 {
        return Err(DigestError::InvalidInput);
    }
    for pair in e.label.compartments.windows(2) {
        if pair[0] >= pair[1] {
            return Err(DigestError::InvalidInput);
        }
    }
    for c in &e.label.compartments {
        if c.is_empty() || c.len() > 64 || !valid_compartment(c) {
            return Err(DigestError::InvalidInput);
        }
    }
    Ok(())
}

fn is_lower_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_compartment(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("--")
        && s.bytes()
            .any(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// `"sha256:"` + hex(SHA-256(JCS(output grant manifest))) for README §2.4.
pub fn outputs_digest(grant: &DigestOutputGrant) -> Result<String, DigestError> {
    if grant.max_bytes <= 0 {
        return Err(DigestError::InvalidOutputGrant);
    }
    let body = json!({
        "v": 1,
        "url": grant.url,
        "fields": grant.fields.iter().map(|f| json!({
            "name": f.name,
            "value": f.value,
        })).collect::<Vec<_>>(),
        "max_bytes": grant.max_bytes,
        "expires_unix": grant.expires_unix,
        "recipient": grant.recipient,
    });
    Ok(sha256_prefixed(&jcs::canonicalize_value(&body)?))
}

/// Action hash v1: `sha256:` + hex(SHA-256(JCS({"v":1,"tool":...,"arguments":...}))).
pub fn action_hash(tool: &str, arguments_json: &[u8]) -> Result<String, DigestError> {
    let canonical_args = jcs::canonicalize(arguments_json)?;
    if canonical_args.first() != Some(&b'{') {
        return Err(DigestError::Jcs(JcsError::InvalidJson));
    }
    let args_value: Value =
        serde_json::from_slice(&canonical_args).map_err(|_| JcsError::InvalidJson)?;
    action_hash_value(tool, &args_value)
}

/// Action hash v1 over an already-parsed arguments object.
pub fn action_hash_value(tool: &str, arguments: &Value) -> Result<String, DigestError> {
    if !arguments.is_object() {
        return Err(DigestError::Jcs(JcsError::InvalidJson));
    }
    jcs::check_value_depth(arguments)?;
    let body = json!({
        "v": 1,
        "tool": tool,
        "arguments": arguments,
    });
    Ok(sha256_prefixed(&jcs::canonicalize_value(&body)?))
}
