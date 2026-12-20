//! HTTP routing, `AxumHttpBridge` for `mcp-adapter`, and `/memory/sessions/v1` mount.
//!
//! Owner: `S-A3`.

use std::convert::Infallible;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use axum::http::{Request, Response, StatusCode, request::Parts};
use axum::response::IntoResponse;
use axum::routing::any;
use bytes::{Bytes, BytesMut};
use contracts::identity::HEADER_PROXY_SECRET;
use contracts::mcp::MCP_PATH;
use contracts::sessions::{MOUNT as SESSIONS_PREFIX, WIRE_MAX};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use mcp_adapter::{HttpBridge, McpAdapterConfig, McpBackend, McpShutdownHandle, mcp_service};
use memory_core::identity::{Headers, IdentityGate};
use memory_core::policy::ClientPolicyState;
use sessions::seam::{SessionsRequest, SessionsService};

pub type McpBoxBody = BoxBody<Bytes, Infallible>;
pub type McpHttpRequest = Request<Body>;
pub type McpHttpResponse = Response<McpBoxBody>;

/// Extract `memory_core::identity::Headers` from `axum::http::request::Parts`.
pub fn extract_headers_from_parts(parts: &Parts) -> Headers {
    parts
        .headers
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|v| (name.as_str().to_owned(), v.to_owned()))
        })
        .collect()
}

/// Bridge between `axum::http` types and `mcp_adapter::SessionLimitService`.
#[derive(Clone, Default)]
pub struct AxumHttpBridge;

struct DropGuard(Option<Box<dyn FnOnce() + Send + Sync>>);

impl Drop for DropGuard {
    fn drop(&mut self) {
        if let Some(cb) = self.0.take() {
            cb();
        }
    }
}

impl HttpBridge<McpHttpRequest, McpHttpResponse> for AxumHttpBridge {
    fn method<'a>(&self, req: &'a McpHttpRequest) -> &'a str {
        req.method().as_str()
    }

    fn header<'a>(&self, req: &'a McpHttpRequest, name: &str) -> Option<&'a str> {
        req.headers().get(name).and_then(|v| v.to_str().ok())
    }

    fn response_status(&self, resp: &McpHttpResponse) -> u16 {
        resp.status().as_u16()
    }

    fn response_header<'a>(&self, resp: &'a McpHttpResponse, name: &str) -> Option<&'a str> {
        resp.headers().get(name).and_then(|v| v.to_str().ok())
    }

    fn service_unavailable(&self, message: &'static str) -> McpHttpResponse {
        Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header(CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Full::new(Bytes::from_static(message.as_bytes())).boxed())
            .expect("valid 503 response")
    }

    fn wrap_response_body(
        &self,
        resp: McpHttpResponse,
        on_drop: Box<dyn FnOnce() + Send + Sync>,
    ) -> McpHttpResponse {
        let (parts, inner) = resp.into_parts();
        let guard = DropGuard(Some(on_drop));
        let wrapped = inner
            .map_frame(move |frame| {
                let _ = &guard;
                frame
            })
            .boxed();
        Response::from_parts(parts, wrapped)
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_query_pairs(query: Option<&str>) -> Vec<(String, String)> {
    let Some(q) = query else {
        return Vec::new();
    };
    if q.is_empty() {
        return Vec::new();
    }
    q.split('&')
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(part), String::new()),
        })
        .collect()
}

async fn read_bounded_body(body: Body, max_bytes: usize) -> Vec<u8> {
    let mut out = BytesMut::new();
    let mut stream = body.into_data_stream();
    while let Some(Ok(frame)) = stream.frame().await {
        if let Some(bytes) = frame.data_ref() {
            let remaining = max_bytes.saturating_sub(out.len());
            if remaining == 0 {
                break;
            }
            if bytes.len() >= remaining {
                out.extend_from_slice(&bytes[..remaining]);
                break;
            }
            out.extend_from_slice(bytes);
        }
    }
    out.to_vec()
}

async fn handle_sessions<S: SessionsService + 'static>(
    State(svc): State<Arc<S>>,
    req: Request<Body>,
) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let raw_path = parts
        .uri
        .path()
        .strip_prefix(SESSIONS_PREFIX)
        .unwrap_or_else(|| parts.uri.path());
    let raw_path = if raw_path.is_empty() {
        "/".to_owned()
    } else if raw_path.starts_with('/') {
        raw_path.to_owned()
    } else {
        format!("/{raw_path}")
    };
    let query = parse_query_pairs(parts.uri.query());
    let headers = extract_headers_from_parts(&parts);
    let body_bytes = read_bounded_body(body, WIRE_MAX + 1).await;

    let seam_req = SessionsRequest {
        method: parts.method.as_str().to_owned(),
        raw_path,
        query,
        headers,
        body: body_bytes,
    };

    let seam_resp = svc.handle(seam_req).await;
    let status =
        StatusCode::from_u16(seam_resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = Response::builder().status(status);
    for (k, v) in seam_resp.headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            builder = builder.header(name, val);
        }
    }
    builder
        .body(Body::from(seam_resp.body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Build the combined `axum::Router` with `/memory/sessions/v1` mounted ahead of `/memory/mcp`.
pub fn build_router<B, S>(
    backend: Arc<B>,
    gate: Arc<IdentityGate>,
    policy: Arc<ClientPolicyState>,
    mcp_config: McpAdapterConfig,
    sessions: Option<Arc<S>>,
) -> (Router, McpShutdownHandle)
where
    B: McpBackend,
    S: SessionsService + 'static,
{
    let (mcp_svc, shutdown) = mcp_service(
        backend,
        gate,
        policy,
        mcp_config,
        extract_headers_from_parts,
        AxumHttpBridge,
    );

    let mut router = Router::new();
    if let Some(svc) = sessions {
        let sessions_prefix_wildcard = format!("{SESSIONS_PREFIX}/{{*rest}}");
        let sessions_router = Router::new()
            .route(SESSIONS_PREFIX, any(handle_sessions::<S>))
            .route(&sessions_prefix_wildcard, any(handle_sessions::<S>))
            .with_state(svc);
        router = router.merge(sessions_router);
    }

    // Keep route_service for /memory/mcp after /memory/sessions/v1.
    let router = router
        .route_service(MCP_PATH, mcp_svc)
        .layer(tower_http::trace::TraceLayer::new_for_http());

    let _ = HEADER_PROXY_SECRET;
    (router, shutdown)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use mcp_adapter::{
        BrowseArgs, ForgetArgs, GetArgs, IngestArgs, RecallArgs, RememberArgs, ReviseArgs,
        ToolCallContext, ToolExecError,
    };
    use memory_core::policy::load_client_policy;
    use serde_json::{Value, json};
    use sessions::seam::{IndexError, SessionsResponse};
    use std::collections::BTreeMap;
    use std::time::Duration;
    use tower::ServiceExt;

    #[derive(Default)]
    struct MockBackend;

    impl McpBackend for MockBackend {
        async fn recall(
            &self,
            _ctx: ToolCallContext,
            args: RecallArgs,
        ) -> Result<Value, ToolExecError> {
            Ok(json!({"hits": [], "query": args.query, "top_k": args.top_k}))
        }
        async fn remember(
            &self,
            _ctx: ToolCallContext,
            _args: RememberArgs,
        ) -> Result<Value, ToolExecError> {
            Ok(json!({"action": "added"}))
        }
        async fn ingest(
            &self,
            ctx: ToolCallContext,
            args: IngestArgs,
        ) -> Result<Value, ToolExecError> {
            Ok(json!({"dataset": args.dataset, "restricted": ctx.allowed_datasets.is_some()}))
        }
        async fn revise(
            &self,
            _ctx: ToolCallContext,
            _args: ReviseArgs,
        ) -> Result<Value, ToolExecError> {
            Ok(json!({"new_id": "2"}))
        }
        async fn forget(
            &self,
            _ctx: ToolCallContext,
            _args: ForgetArgs,
        ) -> Result<Value, ToolExecError> {
            Err(ToolExecError::PolicyDenied)
        }
        async fn get(&self, _ctx: ToolCallContext, args: GetArgs) -> Result<Value, ToolExecError> {
            Err(ToolExecError::Execution(format!(
                "id {} not found",
                args.id
            )))
        }
        async fn browse(
            &self,
            _ctx: ToolCallContext,
            _args: BrowseArgs,
        ) -> Result<Value, ToolExecError> {
            Ok(json!({"items": [], "total": 0}))
        }
        async fn memory_stats(&self, _ctx: ToolCallContext) -> Result<Value, ToolExecError> {
            Ok(json!({"counts": {}}))
        }
    }

    struct MockSessions;
    impl SessionsService for MockSessions {
        async fn handle(&self, req: SessionsRequest) -> SessionsResponse {
            SessionsResponse {
                status: 200,
                headers: vec![("content-type".into(), "application/json".into())],
                body: serde_json::to_vec(&json!({"raw_path": req.raw_path, "q": req.query}))
                    .unwrap(),
            }
        }
        fn index_definitions(&self, _replicas: u32) -> BTreeMap<String, (Value, String)> {
            BTreeMap::new()
        }
        async fn ensure_session_indices(&self) -> Result<(), IndexError> {
            Ok(())
        }
        fn start_background(&self) {}
    }

    fn parse_sse_json(body: &[u8]) -> Value {
        let text = std::str::from_utf8(body).unwrap();
        for line in text.lines().rev() {
            if let Some(data) = line.strip_prefix("data:") {
                let trimmed = data.trim();
                if !trimmed.is_empty()
                    && let Ok(v) = serde_json::from_str::<Value>(trimmed)
                {
                    return v;
                }
            }
        }
        serde_json::from_slice(body).unwrap()
    }

    async fn mcp_post(
        app: &Router,
        session_id: Option<&str>,
        headers: &[(&str, &str)],
        payload: Value,
    ) -> (StatusCode, Option<String>, Value) {
        let mut builder = Request::builder()
            .method("POST")
            .uri(MCP_PATH)
            .header("host", "127.0.0.1:8010")
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream");
        if let Some(sid) = session_id {
            builder = builder.header("mcp-session-id", sid);
        }
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        let req = builder
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let sid = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let body = if status == StatusCode::OK && !bytes.is_empty() {
            parse_sse_json(&bytes)
        } else {
            Value::String(String::from_utf8_lossy(&bytes).into_owned())
        };
        (status, sid, body)
    }

    #[tokio::test]
    async fn mcp_roundtrip_tools_list_authz_coercion_and_session_limits() {
        let gate = Arc::new(IdentityGate::new(
            "secret-123",
            memory_core::policy::SessionScopePolicy::default(),
        ));
        let policy = Arc::new(load_client_policy(Some("bot=ingest@notes")));
        let (app, shutdown) = build_router(
            Arc::new(MockBackend),
            gate,
            policy,
            McpAdapterConfig {
                idle_timeout: Duration::from_secs(60),
                max_sessions: 1,
            },
            Some(Arc::new(MockSessions)),
        );

        // 1. Sessions mount precedes /memory/mcp and preserves raw_path encoding.
        let s_req = Request::builder()
            .method("GET")
            .uri("/memory/sessions/v1/ingest%2Ftest?a=1%202")
            .body(Body::empty())
            .unwrap();
        let s_resp = app.clone().oneshot(s_req).await.unwrap();
        assert_eq!(s_resp.status(), StatusCode::OK);
        let s_bytes = to_bytes(s_resp.into_body(), 1024 * 1024).await.unwrap();
        let s_json: Value = serde_json::from_slice(&s_bytes).unwrap();
        assert_eq!(s_json["raw_path"], "/ingest%2Ftest");

        // 1b. Non-loopback Host is rejected by rmcp's default allowlist (403).
        let evil_req = Request::builder()
            .method("POST")
            .uri(MCP_PATH)
            .header("host", "evil.example")
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "evil", "version": "1"}
                    }
                }))
                .unwrap(),
            ))
            .unwrap();
        let evil_resp = app.clone().oneshot(evil_req).await.unwrap();
        assert_eq!(evil_resp.status(), StatusCode::FORBIDDEN);

        // 2. Non-initialize without session ID -> 400.
        let (status, _, _) = mcp_post(
            &app,
            None,
            &[],
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // 3. Initialize with 2024-11-05 -> 200 + Mcp-Session-Id.
        let (status, sid, init_body) = mcp_post(
            &app,
            None,
            &[],
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1"}
                }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let sid = sid.expect("Mcp-Session-Id");
        assert_eq!(init_body["result"]["protocolVersion"], "2024-11-05");

        // 4. Second initialize exceeds max_sessions=1 -> 503.
        let (status, _, _) = mcp_post(
            &app,
            None,
            &[],
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "test2", "version": "1"}
                }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

        // Send notifications/initialized.
        let notif_req = Request::builder()
            .method("POST")
            .uri(MCP_PATH)
            .header("host", "127.0.0.1:8010")
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("mcp-session-id", &sid)
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/initialized"
                }))
                .unwrap(),
            ))
            .unwrap();
        let notif_resp = app.clone().oneshot(notif_req).await.unwrap();
        assert_eq!(notif_resp.status(), StatusCode::ACCEPTED);

        // 5. Missing X-Proxy-Secret on tools/call -> fail closed with exact message.
        let (_, _, bad_secret) = mcp_post(
            &app,
            Some(&sid),
            &[("x-proxy-secret", "wrong")],
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "recall", "arguments": {"query": "tea"}}
            }),
        )
        .await;
        assert_eq!(bad_secret["result"]["isError"], true);
        assert_eq!(
            bad_secret["result"]["content"][0]["text"],
            "request did not come through the auth proxy"
        );

        // 6. CLIENT_POLICY denies client_credentials calling recall.
        let (_, _, denied) = mcp_post(
            &app,
            Some(&sid),
            &[
                ("x-proxy-secret", "secret-123"),
                ("x-verified-sub", "bot"),
                ("x-verified-client-id", "bot"),
                ("x-verified-grant", "client_credentials"),
            ],
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "recall", "arguments": {"query": "tea"}}
            }),
        )
        .await;
        assert_eq!(denied["result"]["isError"], true);
        assert_eq!(
            denied["result"]["content"][0]["text"],
            contracts::mcp::POLICY_DENIED_MESSAGE
        );

        // 7. authorization_code bypasses CLIENT_POLICY and coerces top_k="3".
        let (_, _, ok_recall) = mcp_post(
            &app,
            Some(&sid),
            &[
                ("x-proxy-secret", "secret-123"),
                ("x-verified-sub", "alice"),
                ("x-verified-client-id", "claude"),
                ("x-verified-grant", "authorization_code"),
            ],
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "recall", "arguments": {"query": "tea", "top_k": "3"}}
            }),
        )
        .await;
        assert_eq!(ok_recall["result"]["isError"], false);
        assert_eq!(ok_recall["result"]["structuredContent"]["top_k"], 3);

        // 7b. C-MCP-9: float string / null top_k refused with tool error prefix.
        let (_, _, bad_top_k) = mcp_post(
            &app,
            Some(&sid),
            &[
                ("x-proxy-secret", "secret-123"),
                ("x-verified-sub", "alice"),
                ("x-verified-client-id", "claude"),
                ("x-verified-grant", "authorization_code"),
            ],
            json!({
                "jsonrpc": "2.0",
                "id": 51,
                "method": "tools/call",
                "params": {"name": "recall", "arguments": {"query": "tea", "top_k": "3.5"}}
            }),
        )
        .await;
        assert_eq!(bad_top_k["result"]["isError"], true);
        assert!(
            bad_top_k["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .starts_with("Error executing tool recall: ")
        );

        // 7c. C-MCP-6 (#48): forget post-lookup PolicyDenied returns exact POLICY_DENIED_MESSAGE.
        let (_, _, forget_denied) = mcp_post(
            &app,
            Some(&sid),
            &[
                ("x-proxy-secret", "secret-123"),
                ("x-verified-sub", "alice"),
                ("x-verified-client-id", "claude"),
                ("x-verified-grant", "authorization_code"),
            ],
            json!({
                "jsonrpc": "2.0",
                "id": 52,
                "method": "tools/call",
                "params": {"name": "forget", "arguments": {"id": "1"}}
            }),
        )
        .await;
        assert_eq!(forget_denied["result"]["isError"], true);
        assert_eq!(
            forget_denied["result"]["content"][0]["text"],
            contracts::mcp::POLICY_DENIED_MESSAGE
        );

        // 7d. C-MCP-6: normal tool error carries "Error executing tool <name>: " prefix.
        let (_, _, get_err) = mcp_post(
            &app,
            Some(&sid),
            &[
                ("x-proxy-secret", "secret-123"),
                ("x-verified-sub", "alice"),
                ("x-verified-client-id", "claude"),
                ("x-verified-grant", "authorization_code"),
            ],
            json!({
                "jsonrpc": "2.0",
                "id": 53,
                "method": "tools/call",
                "params": {"name": "get", "arguments": {"id": "123"}}
            }),
        )
        .await;
        assert_eq!(get_err["result"]["isError"], true);
        assert_eq!(
            get_err["result"]["content"][0]["text"],
            "Error executing tool get: id 123 not found"
        );

        // 8. DELETE ends session -> subsequent request returns 404.
        let del_req = Request::builder()
            .method("DELETE")
            .uri(MCP_PATH)
            .header("host", "127.0.0.1:8010")
            .header("mcp-session-id", &sid)
            .body(Body::empty())
            .unwrap();
        let del_resp = app.clone().oneshot(del_req).await.unwrap();
        assert!(del_resp.status().is_success());

        let (after_del_status, _, _) = mcp_post(
            &app,
            Some(&sid),
            &[],
            json!({"jsonrpc": "2.0", "id": 6, "method": "tools/list"}),
        )
        .await;
        assert_eq!(after_del_status, StatusCode::NOT_FOUND);

        shutdown.shutdown();
    }
}
