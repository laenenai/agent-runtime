#![cfg(all(feature = "client", feature = "ring"))]

use std::time::Duration;

use agent_runtime_sdk::client::{Client, ClientOptions, SendMessageRequest};
use agent_runtime_sdk::digest::{self, DigestMessage, DigestToolCall};
use agent_runtime_sdk::objects::{TYP_MESSAGE, WatchToken};
use agent_runtime_sdk::proto::laenenai::agentruntime::threads::v1::SendMessageRequest as ProtoSendMessageRequest;
use agent_runtime_sdk::proto::laenenai::agentruntime::threads::v1::SendMessageResponse as ProtoSendMessageResponse;
use agent_runtime_sdk::proto::laenenai::agentruntime::v1::{
    Message, RunEvent, ToolCall, WatchRunRequest,
};
use agent_runtime_sdk::secret::SigningKey;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use prost::Message as _;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

const TEST_ISS: &str = "https://app.example";
const TEST_AUD: &str = "agent-runtime:test";
const TEST_SUB: &str = "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3";
const TEST_TENANT: &str = "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3";
const TEST_THREAD: &str = "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3";
const TEST_NOW: i64 = 1_700_000_000;

struct Captured {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Captured {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

struct RawResponse {
    status: u16,
    content_type: String,
    body: Vec<u8>,
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

async fn read_http(stream: &mut TcpStream) -> Captured {
    let mut buf = Vec::new();
    let header_end = loop {
        let mut chunk = [0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .expect("read timed out")
            .expect("read request");
        assert!(n > 0, "connection closed before request headers");
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next().expect("request line").split_whitespace();
    let method = request_line.next().expect("method").to_string();
    let path = request_line.next().expect("path").to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    let content_length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let mut chunk = [0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .expect("read timed out")
            .expect("read body");
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    Captured {
        method,
        path,
        headers,
        body,
    }
}

async fn start_one_shot_server<F>(handler: F) -> (String, JoinHandle<Captured>)
where
    F: FnOnce(&Captured) -> RawResponse + Send + 'static,
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test server");
    let addr = listener.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let captured = read_http(&mut stream).await;
        let response = handler(&captured);
        let reason = match response.status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            404 => "Not Found",
            500 => "Internal Server Error",
            _ => "Status",
        };
        let head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            response.status,
            reason,
            response.content_type,
            response.body.len()
        );
        stream.write_all(head.as_bytes()).await.expect("write head");
        stream.write_all(&response.body).await.expect("write body");
        stream.flush().await.expect("flush");
        captured
    });
    (format!("http://{addr}"), handle)
}

fn decode_jwt_part(token: &str, index: usize) -> Value {
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3, "token has {} parts, want 3", parts.len());
    let raw = URL_SAFE_NO_PAD
        .decode(parts[index])
        .expect("decode token part");
    serde_json::from_slice(&raw).expect("parse token part")
}

fn digest_messages(messages: &[Message]) -> String {
    let mapped: Vec<DigestMessage> = messages
        .iter()
        .map(|m| DigestMessage {
            id: m.id.clone(),
            role: m.role.clone(),
            content: m.content.clone(),
            tool_calls: m
                .tool_calls
                .iter()
                .map(|c| DigestToolCall {
                    id: c.id.clone(),
                    name: c.name.clone(),
                    arguments_json: c.arguments_json.clone(),
                })
                .collect(),
            tool_call_id: m.tool_call_id.clone(),
            label: m.label.clone(),
        })
        .collect();
    digest::messages_digest(&mapped).expect("messages digest")
}

#[test]
fn client_options_debug_redacts_identity() {
    let options = ClientOptions::default()
        .with_client_certificate_pem(b"-----BEGIN PRIVATE KEY-----\ncanary-key\n".to_vec())
        .with_root_certificate_pem(b"root-canary".to_vec());
    let rendered = format!("{options:?}");
    assert!(!rendered.contains("canary"));
    assert!(!rendered.contains("PRIVATE KEY"));
    assert!(rendered.contains("redacted"));
}

#[tokio::test]
async fn client_send_message_signs_digests() {
    let key = SigningKey::generate("app-signing-kid").expect("generate key");
    let (base_url, server) = start_one_shot_server(|_| {
        let response = ProtoSendMessageResponse {
            run_id: "run_1".to_string(),
        };
        RawResponse {
            status: 200,
            content_type: "application/proto".to_string(),
            body: response.encode_to_vec(),
        }
    })
    .await;

    let client = Client::new(&base_url).expect("client");
    let messages = vec![
        Message {
            id: "m1".to_string(),
            role: "assistant".to_string(),
            content: "calling a tool".to_string(),
            tool_calls: vec![ToolCall {
                id: "call_1".to_string(),
                name: "write_file".to_string(),
                arguments_json: "{\"path\":\"report.md\"}".to_string(),
            }],
            tool_call_id: String::new(),
            label: String::new(),
        },
        Message {
            id: "m2".to_string(),
            role: "tool".to_string(),
            content: "ok".to_string(),
            tool_calls: Vec::new(),
            tool_call_id: "call_1".to_string(),
            label: "internal".to_string(),
        },
        Message {
            id: "m3".to_string(),
            role: "user".to_string(),
            content: "and now summarise".to_string(),
            tool_calls: Vec::new(),
            tool_call_id: String::new(),
            label: String::new(),
        },
    ];
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        client.send_message(
            &key,
            SendMessageRequest {
                thread_id: TEST_THREAD.to_string(),
                messages: messages.clone(),
                iss: TEST_ISS.to_string(),
                aud: TEST_AUD.to_string(),
                sub: TEST_SUB.to_string(),
                tenant: TEST_TENANT.to_string(),
                settings_version: 3,
                jti: "msg_jti_1".to_string(),
                now: Some(TEST_NOW),
                ..SendMessageRequest::default()
            },
        ),
    )
    .await
    .expect("send timed out")
    .expect("send_message");
    assert_eq!(response.run_id, "run_1");

    let captured = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("server timed out")
        .expect("server join");
    assert_eq!(captured.method, "POST");
    assert_eq!(
        captured.path,
        "/laenenai.agentruntime.threads.v1.ThreadService/SendMessage"
    );
    let proto_req = ProtoSendMessageRequest::decode(captured.body.as_slice()).expect("decode");
    assert_eq!(proto_req.thread_id, TEST_THREAD);
    assert_eq!(proto_req.messages.len(), messages.len());
    for (got, want) in proto_req.messages.iter().zip(messages.iter()) {
        assert_eq!(got.id, want.id);
        assert_eq!(got.role, want.role);
        assert_eq!(got.content, want.content);
        assert_eq!(got.tool_call_id, want.tool_call_id);
        assert_eq!(got.label, want.label);
        assert_eq!(got.tool_calls.len(), want.tool_calls.len());
    }

    let auth = captured.header("authorization").expect("authorization");
    let token = auth
        .strip_prefix("Bearer ")
        .expect("Bearer authorization scheme");
    let header = decode_jwt_part(token, 0);
    assert_eq!(header["typ"], TYP_MESSAGE);
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["kid"], "app-signing-kid");
    let claims = decode_jwt_part(token, 1);
    assert_eq!(claims["iss"], TEST_ISS);
    assert_eq!(claims["aud"], TEST_AUD);
    assert_eq!(claims["sub"], TEST_SUB);
    assert_eq!(claims["tenant"], TEST_TENANT);
    assert_eq!(claims["thread"], TEST_THREAD);
    assert_eq!(claims["settings_version"], 3);
    assert_eq!(claims["jti"], "msg_jti_1");
    assert_eq!(claims["iat"], TEST_NOW);
    assert_eq!(claims["exp"], TEST_NOW + 900);
    assert_eq!(claims["messages"], digest_messages(&proto_req.messages));
    assert!(claims.get("inputs").is_none());
    assert!(claims.get("outputs").is_none());
}

fn envelope(flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(flags);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

#[tokio::test]
async fn client_watch_run_streams_events() {
    let key = SigningKey::generate("app-signing-kid").expect("generate key");
    let watch = WatchToken::new(
        TEST_ISS,
        TEST_AUD,
        TEST_TENANT,
        "run_1",
        "watch_jti_1",
        TEST_NOW,
    );
    let watch_token = watch.sign(&key).expect("sign watch token");

    let first = RunEvent {
        seq: 1,
        r#type: "RUN_STARTED".to_string(),
        step_id: String::new(),
        attempt: String::new(),
        payload_json: "{}".to_string(),
        ts: None,
    };
    let second = RunEvent {
        seq: 2,
        r#type: "RUN_FINISHED".to_string(),
        step_id: "step_1".to_string(),
        attempt: "1".to_string(),
        payload_json: "{\"ok\":true}".to_string(),
        ts: None,
    };
    let mut stream_body = Vec::new();
    stream_body.extend(envelope(0, &first.encode_to_vec()));
    stream_body.extend(envelope(0, &second.encode_to_vec()));
    stream_body.extend(envelope(0x02, b"{}"));

    let (base_url, server) = start_one_shot_server(move |_| RawResponse {
        status: 200,
        content_type: "application/connect+proto".to_string(),
        body: stream_body,
    })
    .await;

    let client = Client::new(&base_url).expect("client");
    let mut stream = tokio::time::timeout(
        Duration::from_secs(5),
        client.watch_run(&watch_token, "run_1", 0),
    )
    .await
    .expect("watch open timed out")
    .expect("watch_run");

    let event = tokio::time::timeout(Duration::from_secs(5), stream.next_event())
        .await
        .expect("event 1 timed out")
        .expect("event 1")
        .expect("event 1 present");
    assert_eq!(event.seq, 1);
    assert_eq!(event.r#type, "RUN_STARTED");

    let event = tokio::time::timeout(Duration::from_secs(5), stream.next_event())
        .await
        .expect("event 2 timed out")
        .expect("event 2")
        .expect("event 2 present");
    assert_eq!(event.seq, 2);
    assert_eq!(event.r#type, "RUN_FINISHED");
    assert_eq!(event.step_id, "step_1");

    let end = tokio::time::timeout(Duration::from_secs(5), stream.next_event())
        .await
        .expect("end timed out")
        .expect("end");
    assert!(end.is_none());

    let captured = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("server timed out")
        .expect("server join");
    assert_eq!(captured.method, "POST");
    assert_eq!(
        captured.path,
        "/laenenai.agentruntime.v1.RunService/WatchRun"
    );
    assert_eq!(
        captured.header("content-type"),
        Some("application/connect+proto")
    );
    assert_eq!(captured.header("connect-protocol-version"), Some("1"));
    assert_eq!(
        captured.header("authorization"),
        Some(format!("Bearer {watch_token}").as_str())
    );
    assert_eq!(captured.body[0], 0);
    let len = u32::from_be_bytes([
        captured.body[1],
        captured.body[2],
        captured.body[3],
        captured.body[4],
    ]) as usize;
    let request = WatchRunRequest::decode(&captured.body[5..5 + len]).expect("decode watch");
    assert_eq!(request.run_id, "run_1");
    assert_eq!(request.after_seq, 0);
}
