#![cfg(all(feature = "server", feature = "ring"))]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_runtime_sdk::jws::JwkSet;
use agent_runtime_sdk::keys::app_key;
use agent_runtime_sdk::proto::app::agents::v1::{GetRunContextRequest, GetRunContextResponse};
use agent_runtime_sdk::secret::SigningKey;
use agent_runtime_sdk::server::{
    AgentContext, CallbackServer, Claims, ConnectError, Verifier, VerifierConfig, serve,
};
use agent_runtime_sdk::verify::TYP_RUNTIME_CALL;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const TEST_ISSUER: &str = "https://app.example";
const TEST_DEPLOYMENT: &str = "agent-runtime:test";
const TEST_AUDIENCE: &str = "test-audience";
const TEST_SUB: &str = "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3";
const TEST_TENANT: &str = "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3";
const TEST_SPACE: &str = "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3";
const TEST_THREAD: &str = "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3";
const TEST_MJTI: &str = "msg_01JFQ7Z8K3M9X2C4V6B8N0P1R3";
const TEST_NOW: i64 = 1_700_000_000;

fn call_claims() -> serde_json::Value {
    json!({
        "iss": TEST_DEPLOYMENT,
        "aud": TEST_AUDIENCE,
        "app": app_key(TEST_ISSUER),
        "sub": TEST_SUB,
        "tenant": TEST_TENANT,
        "space": TEST_SPACE,
        "thread": TEST_THREAD,
        "mjti": TEST_MJTI,
        "act": {"kind": "runtime", "name": "agent-runtime", "hash": ""},
        "scope": "run.context",
        "jti": "call-jti-1",
        "iat": TEST_NOW,
        "exp": TEST_NOW + 60
    })
}

fn signed_call_token(key: &SigningKey) -> String {
    let payload = serde_json::to_vec(&call_claims()).expect("claims json");
    key.sign_raw(TYP_RUNTIME_CALL, &payload).expect("sign")
}

struct FakeAgentContext {
    calls: Arc<AtomicUsize>,
    last_claims: Arc<Mutex<Option<Claims>>>,
}

impl AgentContext for FakeAgentContext {
    fn get_run_context(
        &self,
        _req: GetRunContextRequest,
        claims: &Claims,
    ) -> Result<GetRunContextResponse, ConnectError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.last_claims.lock().expect("claims lock") = Some(claims.clone());
        Ok(GetRunContextResponse::default())
    }
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

async fn post_connect(
    addr: std::net::SocketAddr,
    path: &str,
    token: Option<&str>,
    body: &[u8],
) -> HttpResponse {
    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .expect("connect timed out")
        .expect("connect");
    let auth = token
        .map(|token| format!("Authorization: Bearer {token}\r\n"))
        .unwrap_or_default();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/proto\r\nConnect-Protocol-Version: 1\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.expect("write head");
    stream.write_all(body).await.expect("write body");
    stream.flush().await.expect("flush");
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .expect("read timed out")
        .expect("read response");
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response headers");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse::<u16>()
        .expect("status number");
    let headers = lines
        .filter_map(|line| {
            line.split_once(':')
                .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_string()))
        })
        .collect();
    HttpResponse {
        status,
        headers,
        body: raw[split + 4..].to_vec(),
    }
}

#[tokio::test]
async fn server_refuses_bad_call_token() {
    let runtime_key = SigningKey::generate_ed25519("runtime-kid").expect("runtime key");
    let bad_key = SigningKey::generate_ed25519("runtime-kid").expect("bad key");
    let keys = JwkSet {
        keys: vec![runtime_key.public_jwk().expect("public jwk")],
    };
    let verifier = Verifier::new(VerifierConfig {
        issuer: TEST_ISSUER.to_string(),
        deployment_id: TEST_DEPLOYMENT.to_string(),
        keys,
    })
    .expect("verifier")
    .with_now(|| TEST_NOW);

    let calls = Arc::new(AtomicUsize::new(0));
    let last_claims = Arc::new(Mutex::new(None));
    let fake = FakeAgentContext {
        calls: calls.clone(),
        last_claims: last_claims.clone(),
    };
    let service = CallbackServer::new(verifier)
        .agent_context(fake, TEST_AUDIENCE)
        .into_service();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let server = tokio::spawn(async move {
        let _ = serve(listener, service).await;
    });

    let path = "/app.agents.v1.AgentContext/GetRunContext";
    let body = GetRunContextRequest::default();

    // A token signed by another key with the same kid is refused before dispatch.
    let bad_token = signed_call_token(&bad_key);
    let response = post_connect(addr, path, Some(&bad_token), &encode(&body)).await;
    assert_eq!(response.status, 401);
    let error: serde_json::Value = serde_json::from_slice(&response.body).expect("json error body");
    assert_eq!(error["code"], "unauthenticated");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(last_claims.lock().expect("claims lock").is_none());

    // A missing token is refused the same way.
    let response = post_connect(addr, path, None, &encode(&body)).await;
    assert_eq!(response.status, 401);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // A valid token from the pinned runtime key reaches the implementation.
    let good_token = signed_call_token(&runtime_key);
    let response = post_connect(addr, path, Some(&good_token), &encode(&body)).await;
    assert_eq!(response.status, 200);
    assert_eq!(response.header("content-type"), Some("application/proto"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let claims = last_claims
        .lock()
        .expect("claims lock")
        .clone()
        .expect("claims passed to handler");
    assert_eq!(claims.scope, "run.context");
    assert_eq!(claims.thread, TEST_THREAD);
    assert_eq!(claims.tenant, TEST_TENANT);

    server.abort();
}

fn encode<M: prost::Message>(message: &M) -> Vec<u8> {
    message.encode_to_vec()
}
