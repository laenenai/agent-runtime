//! Typed Connect client for the app-runtime-v1 API.
//!
//! The client sends app-signed objects (or signs them with the core's
//! [`SigningKey`]) and supports the app's mTLS client certificate. Signing
//! stays in the core: this module only maps Protobuf requests to the core's
//! digests and attaches the resulting compact JWS tokens.
//!
//! Invariant: no private key, token, presigned URL or response body appears
//! in an error string. Errors name a rule or a Connect code only.
//! `GetRunStatus` arrives with the contract protos.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use prost::Message as _;
use serde_json::Value;

use crate::connect::{
    ConnectCode, FLAG_COMPRESSED, FLAG_END_STREAM, encode_envelope, parse_error_code,
};
use crate::digest::{
    DigestFormField, DigestMessage, DigestOutputGrant, DigestToolCall, InputEntry, InputLabel,
};
use crate::objects::{
    ApprovalCommand, ControlCommand, MESSAGE_MAX_LIFETIME_SECONDS, MessageToken, ThreadSettings,
    WatchToken,
};
use crate::proto::laenenai::agentruntime::threads::v1::{
    Continuation, CreateThreadRequest, CreateThreadResponse, OutputGrant,
    SendMessageRequest as ProtoSendMessageRequest, SendMessageResponse,
    UpdateThreadSettingsRequest, UpdateThreadSettingsResponse,
};
use crate::proto::laenenai::agentruntime::v1::{
    ApplyAppControlRequest, ApplyAppControlResponse, ApproveRequest as ProtoApproveRequest,
    ApproveResponse, InputFile, Message, RunEvent, WatchRunRequest,
};
use crate::secret::SigningKey;

/// A client failure. No variant carries a token, key, URL or response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientError {
    Config,
    Request,
    Signing,
    Transport,
    Response,
    Connect(ConnectCode),
}

impl ClientError {
    /// The Connect code when the server refused the call.
    pub fn connect_code(self) -> Option<ConnectCode> {
        match self {
            Self::Connect(code) => Some(code),
            _ => None,
        }
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config => f.write_str("invalid configuration"),
            Self::Request => f.write_str("invalid request"),
            Self::Signing => f.write_str("signing failed"),
            Self::Transport => f.write_str("transport failed"),
            Self::Response => f.write_str("invalid response"),
            Self::Connect(code) => write!(f, "{code}"),
        }
    }
}

impl std::error::Error for ClientError {}

/// Options for [`Client`]. The client certificate PEM holds secret key
/// material and is redacted from `Debug`.
#[derive(Clone, Default)]
pub struct ClientOptions {
    /// PEM containing the app's mTLS client certificate chain and private key.
    pub client_certificate_pem: Option<Vec<u8>>,
    /// PEM of an additional trusted root certificate.
    pub root_certificate_pem: Option<Vec<u8>>,
    /// Overall request timeout. A streaming call may outlive this only when
    /// unset; the default has no overall timeout.
    pub timeout: Option<Duration>,
}

impl ClientOptions {
    pub fn with_client_certificate_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.client_certificate_pem = Some(pem.into());
        self
    }

    pub fn with_root_certificate_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.root_certificate_pem = Some(pem.into());
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }
}

impl fmt::Debug for ClientOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientOptions")
            .field(
                "client_certificate_pem",
                &self.client_certificate_pem.as_ref().map(|_| "[redacted]"),
            )
            .field(
                "root_certificate_pem",
                &self.root_certificate_pem.as_ref().map(|_| "[redacted]"),
            )
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// The typed app-runtime client. It is safe for concurrent use.
pub struct Client {
    base_url: String,
    http: reqwest::Client,
}

impl Client {
    /// Create a client for an http(s) base URL. TLS 1.3 is enforced and
    /// redirects are refused.
    pub fn new(base_url: impl AsRef<str>) -> Result<Self, ClientError> {
        Self::with_options(base_url, ClientOptions::default())
    }

    /// Create a client with TLS and timeout options.
    pub fn with_options(
        base_url: impl AsRef<str>,
        options: ClientOptions,
    ) -> Result<Self, ClientError> {
        let base_url = base_url.as_ref().trim_end_matches('/').to_string();
        let parsed = reqwest::Url::parse(&base_url).map_err(|_| ClientError::Config)?;
        if !matches!(parsed.scheme(), "https" | "http")
            || parsed.host_str().is_none_or(str::is_empty)
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(ClientError::Config);
        }

        let mut builder = reqwest::Client::builder()
            .use_rustls_tls()
            .http1_only()
            .min_tls_version(reqwest::tls::Version::TLS_1_3)
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none());
        if let Some(timeout) = options.timeout {
            builder = builder.timeout(timeout);
        }
        if let Some(ca) = options.root_certificate_pem.as_deref() {
            let cert = reqwest::Certificate::from_pem(ca).map_err(|_| ClientError::Config)?;
            builder = builder.add_root_certificate(cert);
        }
        if let Some(identity) = options.client_certificate_pem.as_deref() {
            let identity =
                reqwest::Identity::from_pem(identity).map_err(|_| ClientError::Config)?;
            builder = builder.identity(identity);
        }
        let http = builder.build().map_err(|_| ClientError::Config)?;
        Ok(Self { base_url, http })
    }

    fn url(&self, procedure: &str) -> String {
        format!("{}{}", self.base_url, procedure)
    }

    async fn unary<Req, Resp>(
        &self,
        procedure: &str,
        bearer: Option<&str>,
        request: &Req,
    ) -> Result<Resp, ClientError>
    where
        Req: prost::Message,
        Resp: prost::Message + Default,
    {
        let mut builder = self
            .http
            .post(self.url(procedure))
            .header("Content-Type", "application/proto")
            .header("Connect-Protocol-Version", "1")
            .body(request.encode_to_vec());
        if let Some(token) = bearer {
            builder = builder.header("Authorization", format!("Bearer {token}"));
        }
        let response = builder.send().await.map_err(|_| ClientError::Transport)?;
        let status = response.status();
        if !status.is_success() {
            let body = response.bytes().await.map_err(|_| ClientError::Transport)?;
            return Err(ClientError::Connect(parse_error_code(
                &body,
                status.as_u16(),
            )));
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        if !content_type.starts_with("application/proto") {
            return Err(ClientError::Response);
        }
        let body = response.bytes().await.map_err(|_| ClientError::Transport)?;
        Resp::decode(body.as_ref()).map_err(|_| ClientError::Response)
    }

    /// Create a thread from an already-signed app-thread-settings+jwt.
    pub async fn create_thread(
        &self,
        signed_settings: &str,
    ) -> Result<CreateThreadResponse, ClientError> {
        if signed_settings.is_empty() {
            return Err(ClientError::Request);
        }
        self.unary(
            "/laenenai.agentruntime.threads.v1.ThreadService/CreateThread",
            None,
            &CreateThreadRequest {
                settings: signed_settings.to_string(),
            },
        )
        .await
    }

    /// Sign settings with `key` and create the thread.
    pub async fn create_thread_with_signer(
        &self,
        key: &SigningKey,
        settings: &ThreadSettings,
    ) -> Result<CreateThreadResponse, ClientError> {
        let token = settings.sign(key).map_err(|_| ClientError::Signing)?;
        self.create_thread(&token).await
    }

    /// Update a thread's settings with an already-signed document.
    pub async fn update_thread_settings(
        &self,
        signed_settings: &str,
    ) -> Result<UpdateThreadSettingsResponse, ClientError> {
        if signed_settings.is_empty() {
            return Err(ClientError::Request);
        }
        self.unary(
            "/laenenai.agentruntime.threads.v1.ThreadService/UpdateThreadSettings",
            None,
            &UpdateThreadSettingsRequest {
                settings: signed_settings.to_string(),
            },
        )
        .await
    }

    /// Sign settings with `key` and update the thread.
    pub async fn update_thread_settings_with_signer(
        &self,
        key: &SigningKey,
        settings: &ThreadSettings,
    ) -> Result<UpdateThreadSettingsResponse, ClientError> {
        let token = settings.sign(key).map_err(|_| ClientError::Signing)?;
        self.update_thread_settings(&token).await
    }

    /// Sign an app-message+jwt over exactly the request's messages, input
    /// files and output grant, then start the run.
    pub async fn send_message(
        &self,
        key: &SigningKey,
        request: SendMessageRequest,
    ) -> Result<SendMessageResponse, ClientError> {
        let token = build_message_token(key, &request)?;
        self.send_message_with_token(&token, request).await
    }

    /// Start a run with an already-signed app-message+jwt.
    pub async fn send_message_with_token(
        &self,
        token: &str,
        request: SendMessageRequest,
    ) -> Result<SendMessageResponse, ClientError> {
        if token.is_empty() {
            return Err(ClientError::Request);
        }
        let proto = ProtoSendMessageRequest {
            thread_id: request.thread_id,
            messages: request.messages,
            input_files: request.input_files,
            continuation: request.continuation,
            output_grant: request.output_grant,
        };
        self.unary(
            "/laenenai.agentruntime.threads.v1.ThreadService/SendMessage",
            Some(token),
            &proto,
        )
        .await
    }
}

/// The input of one SendMessage call. The token claim fields build the
/// message token whose digests are derived from exactly `messages`,
/// `input_files` and `output_grant`.
#[derive(Debug, Clone, Default)]
pub struct SendMessageRequest {
    pub thread_id: String,
    pub messages: Vec<Message>,
    pub input_files: Vec<InputFile>,
    pub continuation: Option<Continuation>,
    pub output_grant: Option<OutputGrant>,
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub tenant: String,
    pub settings_version: u64,
    pub agent: Option<String>,
    pub grant: Option<String>,
    pub ctx: Option<BTreeMap<String, String>>,
    /// Lifetime in seconds; `None` uses the contract's 900 s maximum.
    pub lifetime_seconds: Option<i64>,
    /// The message token's one-time jti; generated when empty.
    pub jti: String,
    /// Unix seconds; `None` uses the system clock.
    pub now: Option<i64>,
}

fn now_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn random_jti() -> String {
    #[cfg(feature = "ring")]
    {
        use ring::rand::{SecureRandom, SystemRandom};
        let mut bytes = [0u8; 16];
        if SystemRandom::new().fill(&mut bytes).is_ok() {
            use std::fmt::Write;
            let mut out = String::with_capacity(32);
            for byte in bytes {
                let _ = write!(&mut out, "{byte:02x}");
            }
            return out;
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!("{nanos:032x}")
}

fn valid_contract_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn sorted_unique(values: &[String]) -> Vec<String> {
    let mut out: Vec<String> = values.to_vec();
    out.sort();
    out.dedup();
    out
}

fn digest_messages(messages: &[Message]) -> Vec<DigestMessage> {
    messages
        .iter()
        .map(|message| DigestMessage {
            id: message.id.clone(),
            role: message.role.clone(),
            content: message.content.clone(),
            tool_calls: message
                .tool_calls
                .iter()
                .map(|call| DigestToolCall {
                    id: call.id.clone(),
                    name: call.name.clone(),
                    arguments_json: call.arguments_json.clone(),
                })
                .collect(),
            tool_call_id: message.tool_call_id.clone(),
            label: message.label.clone(),
        })
        .collect()
}

fn digest_inputs(files: &[InputFile]) -> Vec<InputEntry> {
    files
        .iter()
        .map(|file| InputEntry {
            set: "input".to_string(),
            name: file.name.clone(),
            sha256: file.sha256.clone(),
            label: InputLabel {
                level: file.level.clone(),
                compartments: sorted_unique(&file.compartments),
            },
        })
        .collect()
}

fn digest_output_grant(
    raw: Option<&OutputGrant>,
) -> Result<Option<DigestOutputGrant>, ClientError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let Some(expires) = raw.expires.as_ref() else {
        return Err(ClientError::Request);
    };
    if expires.nanos != 0 {
        return Err(ClientError::Request);
    }
    let mut seen = std::collections::HashSet::new();
    let mut fields = Vec::with_capacity(raw.fields.len());
    for field in &raw.fields {
        if !seen.insert(field.name.as_str()) {
            return Err(ClientError::Request);
        }
        fields.push(DigestFormField {
            name: field.name.clone(),
            value: field.value.clone(),
        });
    }
    Ok(Some(DigestOutputGrant {
        url: raw.url.clone(),
        fields,
        max_bytes: raw.max_bytes,
        expires_unix: expires.seconds,
        recipient: raw.recipient.clone(),
    }))
}

fn build_message_token(
    key: &SigningKey,
    request: &SendMessageRequest,
) -> Result<String, ClientError> {
    if request.iss.is_empty()
        || request.aud.is_empty()
        || request.sub.is_empty()
        || request.tenant.is_empty()
        || request.thread_id.is_empty()
        || request.settings_version == 0
    {
        return Err(ClientError::Request);
    }
    let lifetime = request
        .lifetime_seconds
        .unwrap_or(MESSAGE_MAX_LIFETIME_SECONDS);
    if lifetime <= 0 || lifetime > MESSAGE_MAX_LIFETIME_SECONDS {
        return Err(ClientError::Request);
    }
    let grant = request.grant.as_deref().filter(|value| !value.is_empty());
    let agent = request.agent.as_deref().filter(|value| !value.is_empty());
    if grant.is_some() && agent.is_none() {
        return Err(ClientError::Request);
    }
    let jti = if request.jti.is_empty() {
        random_jti()
    } else {
        request.jti.clone()
    };
    if !valid_contract_id(&jti) {
        return Err(ClientError::Request);
    }
    let iat = request.now.unwrap_or_else(now_seconds);
    let messages = digest_messages(&request.messages);
    let mut token = MessageToken::new(
        request.iss.clone(),
        request.aud.clone(),
        request.sub.clone(),
        request.tenant.clone(),
        request.thread_id.clone(),
        request.settings_version,
        jti,
        iat,
        &messages,
    )
    .map_err(|_| ClientError::Signing)?;
    if !request.input_files.is_empty() {
        let inputs = digest_inputs(&request.input_files);
        token = token
            .with_inputs(&inputs)
            .map_err(|_| ClientError::Signing)?;
    }
    if let Some(output_grant) = digest_output_grant(request.output_grant.as_ref())? {
        token = token
            .with_outputs(&output_grant)
            .map_err(|_| ClientError::Signing)?;
    }
    if let Some(agent) = agent {
        token = token.with_agent(agent, grant);
    }
    if let Some(ctx) = &request.ctx {
        token = token.with_ctx(ctx.clone());
    }
    token.iat = iat;
    token.exp = iat + lifetime;
    token.sign(key).map_err(|_| ClientError::Signing)
}

/// One approval answer. RunID, ApprovalID and Approved must match the signed
/// app-approval+jwt.
#[derive(Debug, Clone, Default)]
pub struct ApproveRequest {
    pub run_id: String,
    pub approval_id: String,
    pub approved: bool,
    pub confirmation: String,
}

impl Client {
    /// Send an already-signed app-approval+jwt command.
    pub async fn approve(
        &self,
        signed_approval: &str,
        request: ApproveRequest,
    ) -> Result<ApproveResponse, ClientError> {
        if signed_approval.is_empty() {
            return Err(ClientError::Request);
        }
        self.unary(
            "/laenenai.agentruntime.v1.RunService/Approve",
            None,
            &ProtoApproveRequest {
                run_id: request.run_id,
                approval_id: request.approval_id,
                approved: request.approved,
                confirmation: request.confirmation,
                app_approval: signed_approval.to_string(),
            },
        )
        .await
    }

    /// Sign approval with `key` and send the matching Approve request.
    pub async fn approve_with_signer(
        &self,
        key: &SigningKey,
        approval: &ApprovalCommand,
    ) -> Result<ApproveResponse, ClientError> {
        let approved = match approval.decision.as_str() {
            "approve" => true,
            "reject" => false,
            _ => return Err(ClientError::Request),
        };
        let token = approval.sign(key).map_err(|_| ClientError::Signing)?;
        self.approve(
            &token,
            ApproveRequest {
                run_id: approval.run.clone(),
                approval_id: approval.approval.clone(),
                approved,
                confirmation: approval.confirmation.clone(),
            },
        )
        .await
    }

    /// Send an already-signed app-control+jwt command.
    pub async fn apply_app_control(
        &self,
        signed_command: &str,
    ) -> Result<ApplyAppControlResponse, ClientError> {
        if signed_command.is_empty() {
            return Err(ClientError::Request);
        }
        self.unary(
            "/laenenai.agentruntime.v1.ControlService/ApplyAppControl",
            None,
            &ApplyAppControlRequest {
                command: signed_command.to_string(),
            },
        )
        .await
    }

    /// Sign control with `key` and apply it.
    pub async fn apply_app_control_with_signer(
        &self,
        key: &SigningKey,
        control: &ControlCommand,
    ) -> Result<ApplyAppControlResponse, ClientError> {
        let token = control.sign(key).map_err(|_| ClientError::Signing)?;
        self.apply_app_control(&token).await
    }

    /// Open the run's event stream with an already-signed app-watch+jwt.
    pub async fn watch_run(
        &self,
        watch_token: &str,
        run_id: &str,
        after_seq: u64,
    ) -> Result<WatchRunStream, ClientError> {
        if watch_token.is_empty() || run_id.is_empty() {
            return Err(ClientError::Request);
        }
        let request = WatchRunRequest {
            run_id: run_id.to_string(),
            after_seq,
        };
        let body = encode_envelope(0, &request.encode_to_vec());
        let response = self
            .http
            .post(self.url("/laenenai.agentruntime.v1.RunService/WatchRun"))
            .header("Content-Type", "application/connect+proto")
            .header("Connect-Protocol-Version", "1")
            .header("Connect-Accept-Encoding", "identity")
            .header("Accept-Encoding", "identity")
            .header("Authorization", format!("Bearer {watch_token}"))
            .body(body)
            .send()
            .await
            .map_err(|_| ClientError::Transport)?;
        let status = response.status();
        if !status.is_success() {
            let body = response.bytes().await.map_err(|_| ClientError::Transport)?;
            return Err(ClientError::Connect(parse_error_code(
                &body,
                status.as_u16(),
            )));
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        if !content_type.starts_with("application/connect+proto") {
            return Err(ClientError::Response);
        }
        Ok(WatchRunStream {
            response,
            buffer: Vec::new(),
            ended: false,
        })
    }

    /// Sign a watch token with `key` and open the stream for `watch.run`.
    pub async fn watch_run_with_signer(
        &self,
        key: &SigningKey,
        watch: &WatchToken,
        after_seq: u64,
    ) -> Result<WatchRunStream, ClientError> {
        let token = watch.sign(key).map_err(|_| ClientError::Signing)?;
        self.watch_run(&token, &watch.run, after_seq).await
    }
}

/// A server stream of run events over the Connect streaming envelope.
pub struct WatchRunStream {
    response: reqwest::Response,
    buffer: Vec<u8>,
    ended: bool,
}

impl WatchRunStream {
    /// Read the next event. `Ok(None)` means the server ended the stream
    /// without an error.
    pub async fn next_event(&mut self) -> Result<Option<RunEvent>, ClientError> {
        loop {
            if self.ended {
                return Ok(None);
            }
            if let Some((flags, payload)) = take_envelope(&mut self.buffer)? {
                if flags & FLAG_COMPRESSED != 0 {
                    return Err(ClientError::Response);
                }
                if flags & FLAG_END_STREAM != 0 {
                    self.ended = true;
                    if let Some(error) = end_stream_error(&payload)? {
                        return Err(ClientError::Connect(error));
                    }
                    return Ok(None);
                }
                if flags != 0 {
                    return Err(ClientError::Response);
                }
                let event =
                    RunEvent::decode(payload.as_slice()).map_err(|_| ClientError::Response)?;
                return Ok(Some(event));
            }
            match self
                .response
                .chunk()
                .await
                .map_err(|_| ClientError::Transport)?
            {
                Some(chunk) => self.buffer.extend_from_slice(&chunk),
                None => return Err(ClientError::Response),
            }
        }
    }
}

fn take_envelope(buffer: &mut Vec<u8>) -> Result<Option<(u8, Vec<u8>)>, ClientError> {
    if buffer.len() < 5 {
        return Ok(None);
    }
    let flags = buffer[0];
    let length = u32::from_be_bytes([buffer[1], buffer[2], buffer[3], buffer[4]]) as usize;
    if length > 16 * 1024 * 1024 {
        return Err(ClientError::Response);
    }
    if buffer.len() < 5 + length {
        return Ok(None);
    }
    let payload = buffer[5..5 + length].to_vec();
    buffer.drain(..5 + length);
    Ok(Some((flags, payload)))
}

fn end_stream_error(payload: &[u8]) -> Result<Option<ConnectCode>, ClientError> {
    let value: Value = serde_json::from_slice(payload).map_err(|_| ClientError::Response)?;
    let Some(error) = value.get("error") else {
        return Ok(None);
    };
    if error.is_null() {
        return Ok(None);
    }
    let code = error
        .get("code")
        .and_then(Value::as_str)
        .map(ConnectCode::from_wire)
        .unwrap_or(ConnectCode::Unknown);
    Ok(Some(code))
}
