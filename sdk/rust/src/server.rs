//! Callback traits and a small hyper 1 Connect server for app callbacks.
//!
//! Every callback call is verified through the core against the pinned
//! runtime key set before any application code runs. A refusal is one generic
//! unauthenticated error: no token, key or claim value appears in it.
//! The `RunSignals` callback arrives with the contract protos.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::Service;
use hyper::{Method, Request, Response, StatusCode};
use serde_json::Value;

use crate::connect::error_json;
pub use crate::connect::{ConnectCode, ConnectError};
use crate::jws::{Algorithm, JwkSet, verify_compact};
use crate::objects::MAX_TOKEN_BYTES;
use crate::proto::app::agents::v1 as agents;
use crate::proto::app::connections::v1 as connections;
use crate::proto::app::files::v1 as files;
use crate::proto::app::memory::v1 as memory;
use crate::proto::app::skills::v1 as skills;
use crate::proto::app::threads::v1 as threads;
use crate::verify::{
    Actor, CallExpect, ConnectCallExpect, JobCallExpect, SyncCallExpect, TYP_RUNTIME_CONNECT_CALL,
    TYP_RUNTIME_JOB_CALL, VerifyError, verify_call_token, verify_connect_call_token,
    verify_job_call_token, verify_sync_call_token,
};

/// Refusals when configuring the callback server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ServerError {
    #[error("invalid configuration")]
    Config,
}

/// The token values a callback implementation may read after verification.
/// Fields the token kind does not carry are empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Claims {
    pub issuer: String,
    pub app: String,
    pub sub: String,
    pub tenant: String,
    pub space: String,
    pub thread: String,
    pub mjti: String,
    pub scope: String,
    pub jti: String,
    pub agent: Option<String>,
    pub grant: Option<String>,
    pub job: Option<String>,
    pub intent: Option<String>,
    pub act: Option<Actor>,
    pub iat: i64,
    pub exp: i64,
}

/// Which runtime-minted token a callback method requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Call,
    JobCall,
    ConnectCall,
    SyncCall,
}

/// What the verifier needs to know about the runtime and the app.
#[derive(Debug, Clone)]
pub struct VerifierConfig {
    /// The app's own issuer id; the expected `app` claim is its `ap_` key.
    pub issuer: String,
    /// The runtime deployment id expected in the token's `iss`.
    pub deployment_id: String,
    /// The runtime's pinned JWK set.
    pub keys: JwkSet,
}

/// Verifies runtime call tokens against a pinned key set.
#[derive(Clone)]
pub struct Verifier {
    issuer: String,
    deployment_id: String,
    keys: JwkSet,
    now: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier")
            .field("issuer", &self.issuer)
            .field("deployment_id", &self.deployment_id)
            .finish()
    }
}

impl Verifier {
    pub fn new(config: VerifierConfig) -> Result<Self, ServerError> {
        if config.issuer.is_empty()
            || config.deployment_id.is_empty()
            || config.keys.keys.is_empty()
        {
            return Err(ServerError::Config);
        }
        Ok(Self {
            issuer: config.issuer,
            deployment_id: config.deployment_id,
            keys: config.keys,
            now: Arc::new(system_now),
        })
    }

    /// Override the verifier clock (Unix seconds). Useful for tests.
    pub fn with_now<F>(mut self, now: F) -> Self
    where
        F: Fn() -> i64 + Send + Sync + 'static,
    {
        self.now = Arc::new(now);
        self
    }

    /// Verify a runtime token for one callback method.
    pub fn verify(
        &self,
        raw: &str,
        kind: TokenKind,
        audience: &str,
        scope: &str,
    ) -> Result<Claims, VerifyError> {
        let now = (self.now)();
        match kind {
            TokenKind::Call => {
                let expect = CallExpect::new(&self.deployment_id, &self.issuer, audience, scope);
                verify_call_token(raw, &self.keys, &expect, now).map(claims_from_call)
            }
            TokenKind::SyncCall => {
                let expect =
                    SyncCallExpect::new(&self.deployment_id, &self.issuer, audience, scope);
                verify_sync_call_token(raw, &self.keys, &expect, now).map(claims_from_sync)
            }
            TokenKind::JobCall => {
                let payload = verified_payload(raw, TYP_RUNTIME_JOB_CALL, &self.keys)?;
                let tenant = payload_str(&payload, "tenant")?;
                let job = payload_str(&payload, "job")?;
                let expect =
                    JobCallExpect::new(&self.deployment_id, &self.issuer, audience, tenant, job);
                verify_job_call_token(raw, &self.keys, &expect, now).map(claims_from_job)
            }
            TokenKind::ConnectCall => {
                let payload = verified_payload(raw, TYP_RUNTIME_CONNECT_CALL, &self.keys)?;
                let tenant = payload_str(&payload, "tenant")?;
                let intent = payload_str(&payload, "intent")?;
                let expect = ConnectCallExpect::new(
                    &self.deployment_id,
                    &self.issuer,
                    audience,
                    tenant,
                    intent,
                );
                verify_connect_call_token(raw, &self.keys, &expect, now).map(claims_from_connect)
            }
        }
    }
}

fn system_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn verified_payload(raw: &str, typ: &str, keys: &JwkSet) -> Result<Value, VerifyError> {
    if raw.len() > MAX_TOKEN_BYTES {
        return Err(VerifyError::Format);
    }
    let verified =
        verify_compact(raw, Algorithm::EdDsa, typ, keys).map_err(|_| VerifyError::Signature)?;
    serde_json::from_slice(&verified.payload).map_err(|_| VerifyError::Claims)
}

fn payload_str(payload: &Value, key: &str) -> Result<String, VerifyError> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .ok_or(VerifyError::Claims)
}

fn claims_from_call(claims: crate::verify::CallTokenClaims) -> Claims {
    Claims {
        issuer: claims.iss,
        app: claims.app,
        sub: claims.sub,
        tenant: claims.tenant,
        space: claims.space,
        thread: claims.thread,
        mjti: claims.mjti,
        scope: claims.scope,
        jti: claims.jti,
        agent: claims.agent,
        grant: claims.grant,
        job: None,
        intent: None,
        act: Some(claims.act),
        iat: claims.iat,
        exp: claims.exp,
    }
}

fn claims_from_job(claims: crate::verify::JobCallTokenClaims) -> Claims {
    Claims {
        issuer: claims.iss,
        app: claims.app,
        tenant: claims.tenant,
        scope: claims.scope,
        jti: claims.jti,
        job: Some(claims.job),
        act: Some(claims.act),
        iat: claims.iat,
        exp: claims.exp,
        ..Claims::default()
    }
}

fn claims_from_connect(claims: crate::verify::ConnectCallTokenClaims) -> Claims {
    Claims {
        issuer: claims.iss,
        app: claims.app,
        tenant: claims.tenant,
        scope: claims.scope,
        jti: claims.jti,
        intent: Some(claims.intent),
        act: Some(claims.act),
        iat: claims.iat,
        exp: claims.exp,
        ..Claims::default()
    }
}

fn claims_from_sync(claims: crate::verify::SyncCallTokenClaims) -> Claims {
    Claims {
        issuer: claims.iss,
        app: claims.app,
        scope: claims.scope,
        jti: claims.jti,
        act: Some(claims.act),
        iat: claims.iat,
        exp: claims.exp,
        ..Claims::default()
    }
}

/// `app.threads.v1.ThreadSettingsDelivery.GetThreadSettings`.
pub trait ThreadSettingsDelivery: Send + Sync {
    fn get_thread_settings(
        &self,
        req: threads::GetThreadSettingsRequest,
        claims: &Claims,
    ) -> Result<threads::GetThreadSettingsResponse, ConnectError>;
}

/// `app.agents.v1.AgentContext.GetRunContext`.
pub trait AgentContext: Send + Sync {
    fn get_run_context(
        &self,
        req: agents::GetRunContextRequest,
        claims: &Claims,
    ) -> Result<agents::GetRunContextResponse, ConnectError>;
}

/// `app.agents.v1.RunLanding`: `LandRun` and `GetTranscriptGrant`.
pub trait RunLanding: Send + Sync {
    fn land_run(
        &self,
        req: agents::LandRunRequest,
        claims: &Claims,
    ) -> Result<agents::LandRunResponse, ConnectError>;

    fn get_transcript_grant(
        &self,
        req: agents::GetTranscriptGrantRequest,
        claims: &Claims,
    ) -> Result<agents::GetTranscriptGrantResponse, ConnectError>;
}

/// `app.skills.v1.SkillDelivery`.
pub trait SkillDelivery: Send + Sync {
    fn get_suggested_skills(
        &self,
        req: skills::GetSuggestedSkillsRequest,
        claims: &Claims,
    ) -> Result<skills::GetSuggestedSkillsResponse, ConnectError>;

    fn get_status(
        &self,
        req: skills::GetStatusRequest,
        claims: &Claims,
    ) -> Result<skills::GetStatusResponse, ConnectError>;

    fn search_skills(
        &self,
        req: skills::SearchSkillsRequest,
        claims: &Claims,
    ) -> Result<skills::SearchSkillsResponse, ConnectError>;
}

/// `app.memory.v1.MemoryTools`.
pub trait MemoryTools: Send + Sync {
    fn search_memory(
        &self,
        req: memory::SearchMemoryRequest,
        claims: &Claims,
    ) -> Result<memory::SearchMemoryResponse, ConnectError>;

    fn write_memory(
        &self,
        req: memory::WriteMemoryRequest,
        claims: &Claims,
    ) -> Result<memory::WriteMemoryResponse, ConnectError>;

    fn forget_memory(
        &self,
        req: memory::ForgetMemoryRequest,
        claims: &Claims,
    ) -> Result<memory::ForgetMemoryResponse, ConnectError>;
}

/// `app.memory.v1.DataTools`.
pub trait DataTools: Send + Sync {
    fn document_search(
        &self,
        req: memory::DocumentSearchRequest,
        claims: &Claims,
    ) -> Result<memory::DocumentSearchResponse, ConnectError>;

    fn document_read(
        &self,
        req: memory::DocumentReadRequest,
        claims: &Claims,
    ) -> Result<memory::DocumentReadResponse, ConnectError>;

    fn space_search(
        &self,
        req: memory::SpaceSearchRequest,
        claims: &Claims,
    ) -> Result<memory::SpaceSearchResponse, ConnectError>;
}

/// `app.files.v1.FileAccess`.
pub trait FileAccess: Send + Sync {
    fn get_file_link(
        &self,
        req: files::GetFileLinkRequest,
        claims: &Claims,
    ) -> Result<files::GetFileLinkResponse, ConnectError>;

    fn get_output_grant(
        &self,
        req: files::GetOutputGrantRequest,
        claims: &Claims,
    ) -> Result<files::GetOutputGrantResponse, ConnectError>;
}

/// `app.files.v1.JobReports.ReportJobResult`.
pub trait JobReports: Send + Sync {
    fn report_job_result(
        &self,
        req: files::ReportJobResultRequest,
        claims: &Claims,
    ) -> Result<files::ReportJobResultResponse, ConnectError>;
}

/// `app.connections.v1.ConnectReports`.
pub trait ConnectReports: Send + Sync {
    fn report_connect_completed(
        &self,
        req: connections::ReportConnectCompletedRequest,
        claims: &Claims,
    ) -> Result<connections::ReportConnectCompletedResponse, ConnectError>;

    fn report_secret_outdated(
        &self,
        req: connections::ReportSecretOutdatedRequest,
        claims: &Claims,
    ) -> Result<connections::ReportSecretOutdatedResponse, ConnectError>;
}

/// `app.threads.v1.CommandLog.ListCommandsSince`.
pub trait CommandLog: Send + Sync {
    fn list_commands_since(
        &self,
        req: threads::ListCommandsSinceRequest,
        claims: &Claims,
    ) -> Result<threads::ListCommandsSinceResponse, ConnectError>;
}

/// Builds the callback service. Each capability is registered with the
/// audience configured for it in the app's issuer entry.
pub struct CallbackServer {
    verifier: Verifier,
    thread_settings: Option<(Arc<dyn ThreadSettingsDelivery>, String)>,
    agent_context: Option<(Arc<dyn AgentContext>, String)>,
    run_landing: Option<(Arc<dyn RunLanding>, String)>,
    skill_delivery: Option<(Arc<dyn SkillDelivery>, String)>,
    memory_tools: Option<(Arc<dyn MemoryTools>, String)>,
    data_tools: Option<(Arc<dyn DataTools>, String)>,
    file_access: Option<(Arc<dyn FileAccess>, String)>,
    job_reports: Option<(Arc<dyn JobReports>, String)>,
    connect_reports: Option<(Arc<dyn ConnectReports>, String)>,
    command_log: Option<(Arc<dyn CommandLog>, String)>,
}

impl CallbackServer {
    pub fn new(verifier: Verifier) -> Self {
        Self {
            verifier,
            thread_settings: None,
            agent_context: None,
            run_landing: None,
            skill_delivery: None,
            memory_tools: None,
            data_tools: None,
            file_access: None,
            job_reports: None,
            connect_reports: None,
            command_log: None,
        }
    }

    pub fn thread_settings<H>(mut self, handler: H, audience: impl Into<String>) -> Self
    where
        H: ThreadSettingsDelivery + 'static,
    {
        self.thread_settings = Some((Arc::new(handler), audience.into()));
        self
    }

    pub fn agent_context<H>(mut self, handler: H, audience: impl Into<String>) -> Self
    where
        H: AgentContext + 'static,
    {
        self.agent_context = Some((Arc::new(handler), audience.into()));
        self
    }

    pub fn run_landing<H>(mut self, handler: H, audience: impl Into<String>) -> Self
    where
        H: RunLanding + 'static,
    {
        self.run_landing = Some((Arc::new(handler), audience.into()));
        self
    }

    pub fn skill_delivery<H>(mut self, handler: H, audience: impl Into<String>) -> Self
    where
        H: SkillDelivery + 'static,
    {
        self.skill_delivery = Some((Arc::new(handler), audience.into()));
        self
    }

    pub fn memory_tools<H>(mut self, handler: H, audience: impl Into<String>) -> Self
    where
        H: MemoryTools + 'static,
    {
        self.memory_tools = Some((Arc::new(handler), audience.into()));
        self
    }

    pub fn data_tools<H>(mut self, handler: H, audience: impl Into<String>) -> Self
    where
        H: DataTools + 'static,
    {
        self.data_tools = Some((Arc::new(handler), audience.into()));
        self
    }

    pub fn file_access<H>(mut self, handler: H, audience: impl Into<String>) -> Self
    where
        H: FileAccess + 'static,
    {
        self.file_access = Some((Arc::new(handler), audience.into()));
        self
    }

    pub fn job_reports<H>(mut self, handler: H, audience: impl Into<String>) -> Self
    where
        H: JobReports + 'static,
    {
        self.job_reports = Some((Arc::new(handler), audience.into()));
        self
    }

    pub fn connect_reports<H>(mut self, handler: H, audience: impl Into<String>) -> Self
    where
        H: ConnectReports + 'static,
    {
        self.connect_reports = Some((Arc::new(handler), audience.into()));
        self
    }

    pub fn command_log<H>(mut self, handler: H, audience: impl Into<String>) -> Self
    where
        H: CommandLog + 'static,
    {
        self.command_log = Some((Arc::new(handler), audience.into()));
        self
    }

    /// Freeze the registered handlers into a hyper service.
    pub fn into_service(self) -> CallbackService {
        CallbackService {
            inner: Arc::new(self),
        }
    }
}

/// A cloneable hyper 1 service for the registered app callbacks.
#[derive(Clone)]
pub struct CallbackService {
    inner: Arc<CallbackServer>,
}

#[derive(Clone, Copy)]
enum CallbackMethod {
    GetThreadSettings,
    GetRunContext,
    LandRun,
    GetTranscriptGrant,
    GetSuggestedSkills,
    GetStatus,
    SearchSkills,
    SearchMemory,
    WriteMemory,
    ForgetMemory,
    DocumentSearch,
    DocumentRead,
    SpaceSearch,
    GetFileLink,
    GetOutputGrant,
    ReportJobResult,
    ReportConnectCompleted,
    ReportSecretOutdated,
    ListCommandsSince,
}

impl CallbackMethod {
    fn from_path(path: &str) -> Option<Self> {
        Some(match path {
            "/app.threads.v1.ThreadSettingsDelivery/GetThreadSettings" => Self::GetThreadSettings,
            "/app.agents.v1.AgentContext/GetRunContext" => Self::GetRunContext,
            "/app.agents.v1.RunLanding/LandRun" => Self::LandRun,
            "/app.agents.v1.RunLanding/GetTranscriptGrant" => Self::GetTranscriptGrant,
            "/app.skills.v1.SkillDelivery/GetSuggestedSkills" => Self::GetSuggestedSkills,
            "/app.skills.v1.SkillDelivery/GetStatus" => Self::GetStatus,
            "/app.skills.v1.SkillDelivery/SearchSkills" => Self::SearchSkills,
            "/app.memory.v1.MemoryTools/SearchMemory" => Self::SearchMemory,
            "/app.memory.v1.MemoryTools/WriteMemory" => Self::WriteMemory,
            "/app.memory.v1.MemoryTools/ForgetMemory" => Self::ForgetMemory,
            "/app.memory.v1.DataTools/DocumentSearch" => Self::DocumentSearch,
            "/app.memory.v1.DataTools/DocumentRead" => Self::DocumentRead,
            "/app.memory.v1.DataTools/SpaceSearch" => Self::SpaceSearch,
            "/app.files.v1.FileAccess/GetFileLink" => Self::GetFileLink,
            "/app.files.v1.FileAccess/GetOutputGrant" => Self::GetOutputGrant,
            "/app.files.v1.JobReports/ReportJobResult" => Self::ReportJobResult,
            "/app.connections.v1.ConnectReports/ReportConnectCompleted" => {
                Self::ReportConnectCompleted
            }
            "/app.connections.v1.ConnectReports/ReportSecretOutdated" => Self::ReportSecretOutdated,
            "/app.threads.v1.CommandLog/ListCommandsSince" => Self::ListCommandsSince,
            _ => return None,
        })
    }

    fn expectation(self) -> (TokenKind, &'static str) {
        match self {
            Self::GetThreadSettings => (TokenKind::Call, "threads.settings"),
            Self::GetRunContext => (TokenKind::Call, "run.context"),
            Self::LandRun => (TokenKind::Call, "run.land"),
            Self::GetTranscriptGrant => (TokenKind::Call, "run.transcript_grant"),
            Self::GetSuggestedSkills | Self::GetStatus => (TokenKind::Call, "skills.status"),
            Self::SearchSkills => (TokenKind::Call, "skills.search"),
            Self::SearchMemory => (TokenKind::Call, "memory.search"),
            Self::WriteMemory => (TokenKind::Call, "memory.write"),
            Self::ForgetMemory => (TokenKind::Call, "memory.forget"),
            Self::DocumentSearch => (TokenKind::Call, "data.document_search"),
            Self::DocumentRead => (TokenKind::Call, "data.document_read"),
            Self::SpaceSearch => (TokenKind::Call, "data.space_search"),
            Self::GetFileLink => (TokenKind::Call, "files.read"),
            Self::GetOutputGrant => (TokenKind::Call, "files.write"),
            Self::ReportJobResult => (TokenKind::JobCall, "jobs.report"),
            Self::ReportConnectCompleted => (TokenKind::ConnectCall, "connect.report"),
            Self::ReportSecretOutdated => (TokenKind::SyncCall, "connections.report"),
            Self::ListCommandsSince => (TokenKind::SyncCall, "commands.sync"),
        }
    }

    fn audience<'a>(self, server: &'a CallbackServer) -> Option<&'a str> {
        match self {
            Self::GetThreadSettings => server
                .thread_settings
                .as_ref()
                .map(|(_, audience)| audience.as_str()),
            Self::GetRunContext => server
                .agent_context
                .as_ref()
                .map(|(_, audience)| audience.as_str()),
            Self::LandRun | Self::GetTranscriptGrant => server
                .run_landing
                .as_ref()
                .map(|(_, audience)| audience.as_str()),
            Self::GetSuggestedSkills | Self::GetStatus | Self::SearchSkills => server
                .skill_delivery
                .as_ref()
                .map(|(_, audience)| audience.as_str()),
            Self::SearchMemory | Self::WriteMemory | Self::ForgetMemory => server
                .memory_tools
                .as_ref()
                .map(|(_, audience)| audience.as_str()),
            Self::DocumentSearch | Self::DocumentRead | Self::SpaceSearch => server
                .data_tools
                .as_ref()
                .map(|(_, audience)| audience.as_str()),
            Self::GetFileLink | Self::GetOutputGrant => server
                .file_access
                .as_ref()
                .map(|(_, audience)| audience.as_str()),
            Self::ReportJobResult => server
                .job_reports
                .as_ref()
                .map(|(_, audience)| audience.as_str()),
            Self::ReportConnectCompleted | Self::ReportSecretOutdated => server
                .connect_reports
                .as_ref()
                .map(|(_, audience)| audience.as_str()),
            Self::ListCommandsSince => server
                .command_log
                .as_ref()
                .map(|(_, audience)| audience.as_str()),
        }
    }
}

impl CallbackService {
    /// Handle one HTTP request without a hyper server; useful for tests and
    /// for embedding in another HTTP stack.
    pub async fn handle_request(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        self.inner.handle(request).await
    }
}

impl Service<Request<Incoming>> for CallbackService {
    type Response = Response<Full<Bytes>>;
    type Error = std::convert::Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn call(&self, request: Request<Incoming>) -> Self::Future {
        let inner = self.inner.clone();
        Box::pin(async move { Ok(inner.handle(request).await) })
    }
}

impl CallbackServer {
    async fn handle(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        if request.method() != Method::POST {
            return error_response(&ConnectError::invalid_argument("POST only"));
        }
        let Some(method) = CallbackMethod::from_path(request.uri().path()) else {
            return error_response(&ConnectError::unimplemented("unknown method"));
        };
        let Some(audience) = method.audience(self) else {
            return error_response(&ConnectError::unimplemented("callback not registered"));
        };
        let auth = request
            .headers()
            .get(hyper::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok());
        let Some(token) = bearer_token(auth) else {
            return error_response(&ConnectError::unauthenticated("the call token was refused"));
        };
        let (kind, scope) = method.expectation();
        let Ok(claims) = self.verifier.verify(token, kind, audience, scope) else {
            return error_response(&ConnectError::unauthenticated("the call token was refused"));
        };
        let content_type = request
            .headers()
            .get(hyper::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        if !content_type.starts_with("application/proto") {
            return error_response(&ConnectError::invalid_argument("unsupported content type"));
        }
        let body = match request.into_body().collect().await {
            Ok(collected) => collected.to_bytes(),
            Err(_) => {
                return error_response(&ConnectError::invalid_argument("invalid request"));
            }
        };
        self.dispatch(method, &body, &claims)
    }
}

fn bearer_token(value: Option<&str>) -> Option<&str> {
    let (scheme, token) = value?.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    let token = token.trim();
    (!token.is_empty()).then_some(token)
}

fn decode<M: prost::Message + Default>(body: &[u8]) -> Result<M, Response<Full<Bytes>>> {
    M::decode(body).map_err(|_| error_response(&ConnectError::invalid_argument("invalid request")))
}

fn proto_response<M: prost::Message>(message: &M) -> Response<Full<Bytes>> {
    let bytes = Bytes::from(message.encode_to_vec());
    let mut response = Response::new(Full::new(bytes));
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/proto"),
    );
    response
}

fn error_response(error: &ConnectError) -> Response<Full<Bytes>> {
    let body = Bytes::from(error_json(error));
    let mut response = Response::new(Full::new(body));
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    let status =
        StatusCode::from_u16(error.code.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    *response.status_mut() = status;
    response
}

fn dispatch_unary<H, Req, Resp>(
    handler: Option<&(Arc<H>, String)>,
    body: &[u8],
    claims: &Claims,
    call: impl FnOnce(&H, Req, &Claims) -> Result<Resp, ConnectError>,
) -> Response<Full<Bytes>>
where
    H: ?Sized,
    Req: prost::Message + Default,
    Resp: prost::Message,
{
    let Some((handler, _)) = handler else {
        return error_response(&ConnectError::unimplemented("callback not registered"));
    };
    let req: Req = match decode(body) {
        Ok(req) => req,
        Err(response) => return response,
    };
    match call(handler.as_ref(), req, claims) {
        Ok(response) => proto_response(&response),
        Err(error) => error_response(&error),
    }
}

impl CallbackServer {
    fn dispatch(
        &self,
        method: CallbackMethod,
        body: &[u8],
        claims: &Claims,
    ) -> Response<Full<Bytes>> {
        match method {
            CallbackMethod::GetThreadSettings => dispatch_unary(
                self.thread_settings.as_ref(),
                body,
                claims,
                |handler, req, claims| handler.get_thread_settings(req, claims),
            ),
            CallbackMethod::GetRunContext => dispatch_unary(
                self.agent_context.as_ref(),
                body,
                claims,
                |handler, req, claims| handler.get_run_context(req, claims),
            ),
            CallbackMethod::LandRun => dispatch_unary(
                self.run_landing.as_ref(),
                body,
                claims,
                |handler, req, claims| handler.land_run(req, claims),
            ),
            CallbackMethod::GetTranscriptGrant => dispatch_unary(
                self.run_landing.as_ref(),
                body,
                claims,
                |handler, req, claims| handler.get_transcript_grant(req, claims),
            ),
            CallbackMethod::GetSuggestedSkills => dispatch_unary(
                self.skill_delivery.as_ref(),
                body,
                claims,
                |handler, req, claims| handler.get_suggested_skills(req, claims),
            ),
            CallbackMethod::GetStatus => dispatch_unary(
                self.skill_delivery.as_ref(),
                body,
                claims,
                |handler, req, claims| handler.get_status(req, claims),
            ),
            CallbackMethod::SearchSkills => dispatch_unary(
                self.skill_delivery.as_ref(),
                body,
                claims,
                |handler, req, claims| handler.search_skills(req, claims),
            ),
            CallbackMethod::SearchMemory => dispatch_unary(
                self.memory_tools.as_ref(),
                body,
                claims,
                |handler, req, claims| handler.search_memory(req, claims),
            ),
            CallbackMethod::WriteMemory => dispatch_unary(
                self.memory_tools.as_ref(),
                body,
                claims,
                |handler, req, claims| handler.write_memory(req, claims),
            ),
            CallbackMethod::ForgetMemory => dispatch_unary(
                self.memory_tools.as_ref(),
                body,
                claims,
                |handler, req, claims| handler.forget_memory(req, claims),
            ),
            CallbackMethod::DocumentSearch => dispatch_unary(
                self.data_tools.as_ref(),
                body,
                claims,
                |handler, req, claims| handler.document_search(req, claims),
            ),
            CallbackMethod::DocumentRead => dispatch_unary(
                self.data_tools.as_ref(),
                body,
                claims,
                |handler, req, claims| handler.document_read(req, claims),
            ),
            CallbackMethod::SpaceSearch => dispatch_unary(
                self.data_tools.as_ref(),
                body,
                claims,
                |handler, req, claims| handler.space_search(req, claims),
            ),
            CallbackMethod::GetFileLink => dispatch_unary(
                self.file_access.as_ref(),
                body,
                claims,
                |handler, req, claims| handler.get_file_link(req, claims),
            ),
            CallbackMethod::GetOutputGrant => dispatch_unary(
                self.file_access.as_ref(),
                body,
                claims,
                |handler, req, claims| handler.get_output_grant(req, claims),
            ),
            CallbackMethod::ReportJobResult => dispatch_unary(
                self.job_reports.as_ref(),
                body,
                claims,
                |handler, req, claims| handler.report_job_result(req, claims),
            ),
            CallbackMethod::ReportConnectCompleted => dispatch_unary(
                self.connect_reports.as_ref(),
                body,
                claims,
                |handler, req, claims| handler.report_connect_completed(req, claims),
            ),
            CallbackMethod::ReportSecretOutdated => dispatch_unary(
                self.connect_reports.as_ref(),
                body,
                claims,
                |handler, req, claims| handler.report_secret_outdated(req, claims),
            ),
            CallbackMethod::ListCommandsSince => dispatch_unary(
                self.command_log.as_ref(),
                body,
                claims,
                |handler, req, claims| handler.list_commands_since(req, claims),
            ),
        }
    }
}

/// Serve the callback service over HTTP/1.1 until the listener errors. Run it
/// on a Tokio runtime and abort the task to stop it.
pub async fn serve(
    listener: tokio::net::TcpListener,
    service: CallbackService,
) -> std::io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let service = service.clone();
        tokio::spawn(async move {
            let io = hyper_util::rt::TokioIo::new(stream);
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, service)
                .await;
        });
    }
}
