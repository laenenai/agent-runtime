//! Owned claim structs and builders for the signed objects of app-runtime-v1.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::digest::{self, DigestError, DigestMessage, DigestOutputGrant, InputEntry};
use crate::jws::{self, JwsError};
use crate::secret::SigningKey;

pub const TYP_THREAD_SETTINGS: &str = "app-thread-settings+jwt";
pub const TYP_MESSAGE: &str = "app-message+jwt";
pub const TYP_APPROVAL: &str = "app-approval+jwt";
pub const TYP_CONTROL: &str = "app-control+jwt";
pub const TYP_WATCH: &str = "app-watch+jwt";

pub const MAX_TOKEN_BYTES: usize = 2048;
pub const MAX_SETTINGS_BYTES: usize = 8192;

pub const MESSAGE_MAX_LIFETIME_SECONDS: i64 = 900;
pub const COMMAND_MAX_LIFETIME_SECONDS: i64 = 300;
pub const WATCH_MAX_LIFETIME_SECONDS: i64 = 60;

/// Refusals when building or signing an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ObjectError {
    #[error("digest: {0}")]
    Digest(#[from] DigestError),
    #[error("signing: {0}")]
    Jws(#[from] JwsError),
    #[error("serialization")]
    Serialize,
    #[error("token exceeds size limit")]
    TooLarge,
    #[error("lifetime exceeds maximum")]
    Lifetime,
    #[error("invalid claim")]
    InvalidClaim,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Label {
    pub level: String,
    pub compartments: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub model_calls: u32,
    pub seconds: u32,
    pub max_approvals_per_run: u32,
    pub max_run_seconds: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelPolicy {
    pub allowed_classes: Vec<String>,
    #[serde(default)]
    pub allowed_models: Vec<String>,
}

/// The payload of `app-thread-settings+jwt` (contract §2.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadSettings {
    pub iss: String,
    pub aud: String,
    pub iat: i64,
    pub thread: String,
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<String>,
    pub owner: String,
    pub settings_version: u64,
    pub ceiling: Label,
    pub limits: Limits,
    pub approval_wait_seconds: u32,
    pub approval_hold_seconds: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctx: Option<BTreeMap<String, String>>,
    pub model_policy: ModelPolicy,
}

impl ThreadSettings {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        iss: impl Into<String>,
        aud: impl Into<String>,
        iat: i64,
        thread: impl Into<String>,
        tenant: impl Into<String>,
        owner: impl Into<String>,
        settings_version: u64,
        ceiling: Label,
        limits: Limits,
        approval_wait_seconds: u32,
        approval_hold_seconds: u32,
        model_policy: ModelPolicy,
    ) -> Self {
        Self {
            iss: iss.into(),
            aud: aud.into(),
            iat,
            thread: thread.into(),
            tenant: tenant.into(),
            space: None,
            owner: owner.into(),
            settings_version,
            ceiling,
            limits,
            approval_wait_seconds,
            approval_hold_seconds,
            ctx: None,
            model_policy,
        }
    }

    pub fn with_space(mut self, space: impl Into<String>) -> Self {
        self.space = Some(space.into());
        self
    }

    pub fn with_ctx(mut self, ctx: BTreeMap<String, String>) -> Self {
        self.ctx = Some(ctx);
        self
    }

    /// Sign as `app-thread-settings+jwt` (at most 8 KiB encoded, no `exp`).
    pub fn sign(&self, key: &SigningKey) -> Result<String, ObjectError> {
        sign_object(key, TYP_THREAD_SETTINGS, self, MAX_SETTINGS_BYTES)
    }
}

/// The payload of `app-message+jwt` (contract §2.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageToken {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub tenant: String,
    pub thread: String,
    pub settings_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inputs: Option<String>,
    pub messages: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outputs: Option<String>,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctx: Option<BTreeMap<String, String>>,
}

impl MessageToken {
    /// Build a message token over the request's messages with `exp = iat + 900`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        iss: impl Into<String>,
        aud: impl Into<String>,
        sub: impl Into<String>,
        tenant: impl Into<String>,
        thread: impl Into<String>,
        settings_version: u64,
        jti: impl Into<String>,
        iat: i64,
        messages: &[DigestMessage],
    ) -> Result<Self, ObjectError> {
        Ok(Self {
            iss: iss.into(),
            aud: aud.into(),
            sub: sub.into(),
            tenant: tenant.into(),
            thread: thread.into(),
            settings_version,
            inputs: None,
            messages: digest::messages_digest(messages)?,
            outputs: None,
            jti: jti.into(),
            iat,
            exp: iat + MESSAGE_MAX_LIFETIME_SECONDS,
            agent: None,
            grant: None,
            ctx: None,
        })
    }

    /// Attach the inputs digest when the request carries input or dev files.
    pub fn with_inputs(mut self, entries: &[InputEntry]) -> Result<Self, ObjectError> {
        self.inputs = if entries.is_empty() {
            None
        } else {
            Some(digest::inputs_digest(entries)?)
        };
        Ok(self)
    }

    /// Attach the outputs digest when the request carries an output grant.
    pub fn with_outputs(mut self, grant: &DigestOutputGrant) -> Result<Self, ObjectError> {
        self.outputs = Some(digest::outputs_digest(grant)?);
        Ok(self)
    }

    /// Attach an agent and, optionally, its standing grant.
    pub fn with_agent(mut self, agent: impl Into<String>, grant: Option<&str>) -> Self {
        self.agent = Some(agent.into());
        self.grant = grant.map(ToOwned::to_owned);
        self
    }

    pub fn with_ctx(mut self, ctx: BTreeMap<String, String>) -> Self {
        self.ctx = Some(ctx);
        self
    }

    /// Sign as `app-message+jwt` (lifetime <= 15 minutes, <= 2 KiB encoded).
    pub fn sign(&self, key: &SigningKey) -> Result<String, ObjectError> {
        check_lifetime(self.iat, self.exp, MESSAGE_MAX_LIFETIME_SECONDS)?;
        sign_object(key, TYP_MESSAGE, self, MAX_TOKEN_BYTES)
    }
}

/// The payload of `app-approval+jwt` (contract §9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalCommand {
    pub iss: String,
    pub aud: String,
    pub tenant: String,
    pub thread: String,
    pub mjti: String,
    pub run: String,
    pub approval: String,
    pub action_hash: String,
    pub approver: String,
    pub decision: String,
    #[serde(default)]
    pub confirmation: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
}

impl ApprovalCommand {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        iss: impl Into<String>,
        aud: impl Into<String>,
        tenant: impl Into<String>,
        thread: impl Into<String>,
        mjti: impl Into<String>,
        run: impl Into<String>,
        approval: impl Into<String>,
        action_hash: impl Into<String>,
        approver: impl Into<String>,
        decision: impl Into<String>,
        jti: impl Into<String>,
        iat: i64,
    ) -> Self {
        Self {
            iss: iss.into(),
            aud: aud.into(),
            tenant: tenant.into(),
            thread: thread.into(),
            mjti: mjti.into(),
            run: run.into(),
            approval: approval.into(),
            action_hash: action_hash.into(),
            approver: approver.into(),
            decision: decision.into(),
            confirmation: String::new(),
            jti: jti.into(),
            iat,
            exp: iat + COMMAND_MAX_LIFETIME_SECONDS,
        }
    }

    pub fn with_confirmation(mut self, confirmation: impl Into<String>) -> Self {
        self.confirmation = confirmation.into();
        self
    }

    /// Sign as `app-approval+jwt` (lifetime <= 300 s, <= 2 KiB).
    pub fn sign(&self, key: &SigningKey) -> Result<String, ObjectError> {
        check_lifetime(self.iat, self.exp, COMMAND_MAX_LIFETIME_SECONDS)?;
        sign_object(key, TYP_APPROVAL, self, MAX_TOKEN_BYTES)
    }
}

/// The control target of `app-control+jwt` (contract §10).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlTarget {
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub space: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mjti: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub person: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub connection_id: String,
}

/// The payload of `app-control+jwt` (contract §10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlCommand {
    pub iss: String,
    pub aud: String,
    pub tenant: String,
    pub action: String,
    pub target: ControlTarget,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    pub seq: u64,
    pub decided: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_seconds: Option<u32>,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
}

impl ControlCommand {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        iss: impl Into<String>,
        aud: impl Into<String>,
        tenant: impl Into<String>,
        action: impl Into<String>,
        target: ControlTarget,
        reason: impl Into<String>,
        seq: u64,
        decided: i64,
        jti: impl Into<String>,
        iat: i64,
    ) -> Self {
        Self {
            iss: iss.into(),
            aud: aud.into(),
            tenant: tenant.into(),
            action: action.into(),
            target,
            reason: reason.into(),
            seq,
            decided,
            duration_seconds: None,
            jti: jti.into(),
            iat,
            exp: iat + COMMAND_MAX_LIFETIME_SECONDS,
        }
    }

    pub fn with_duration_seconds(mut self, seconds: u32) -> Self {
        self.duration_seconds = Some(seconds);
        self
    }

    /// Sign as `app-control+jwt` (lifetime <= 300 s, <= 2 KiB).
    pub fn sign(&self, key: &SigningKey) -> Result<String, ObjectError> {
        check_lifetime(self.iat, self.exp, COMMAND_MAX_LIFETIME_SECONDS)?;
        sign_object(key, TYP_CONTROL, self, MAX_TOKEN_BYTES)
    }
}

/// The payload of `app-watch+jwt` (contract §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchToken {
    pub iss: String,
    pub aud: String,
    pub tenant: String,
    pub run: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
}

impl WatchToken {
    pub fn new(
        iss: impl Into<String>,
        aud: impl Into<String>,
        tenant: impl Into<String>,
        run: impl Into<String>,
        jti: impl Into<String>,
        iat: i64,
    ) -> Self {
        Self {
            iss: iss.into(),
            aud: aud.into(),
            tenant: tenant.into(),
            run: run.into(),
            jti: jti.into(),
            iat,
            exp: iat + WATCH_MAX_LIFETIME_SECONDS,
        }
    }

    /// Sign as `app-watch+jwt` (lifetime <= 60 s, <= 2 KiB).
    pub fn sign(&self, key: &SigningKey) -> Result<String, ObjectError> {
        check_lifetime(self.iat, self.exp, WATCH_MAX_LIFETIME_SECONDS)?;
        sign_object(key, TYP_WATCH, self, MAX_TOKEN_BYTES)
    }
}

fn check_lifetime(iat: i64, exp: i64, max: i64) -> Result<(), ObjectError> {
    if exp <= iat || exp - iat > max {
        return Err(ObjectError::Lifetime);
    }
    Ok(())
}

fn sign_object<T: Serialize>(
    key: &SigningKey,
    typ: &str,
    value: &T,
    max_bytes: usize,
) -> Result<String, ObjectError> {
    let payload = serde_json::to_vec(value).map_err(|_| ObjectError::Serialize)?;
    let raw = jws::sign_es256(key, typ, &payload)?;
    if raw.len() > max_bytes {
        return Err(ObjectError::TooLarge);
    }
    Ok(raw)
}
