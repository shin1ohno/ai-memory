//! `rmcp::ServerHandler` implementation isolated inside `mcp-adapter`.
//!
//! Enforces:
//! - `C-MCP-1`: `tools/list` returns the exact frozen `contracts/mcp-tools.json`.
//! - `C-MCP-2`: accepts `2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25` (fallback `2025-11-25`).
//! - `C-MCP-6`, `C-MCP-7`, `C-MCP-9`: every `tools/call` runs `IdentityGate::parse_mcp_identity`
//!   and `authorize_tool_and_audit` on the raw arguments before coercion; fails closed.

use std::borrow::Cow;
use std::collections::HashSet;
use std::future::Future;
use std::sync::{Arc, OnceLock};

use contracts::identity::HEADER_PROXY_SECRET;
use contracts::mcp::{POLICY_DENIED_MESSAGE, tool_error_prefix, unknown_tool_message};
use memory_core::identity::{Headers, Identity, IdentityGate};
use memory_core::policy::{ClientPolicyState, allowed_datasets, authorize_tool_and_audit};
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    ListToolsResult, PaginatedRequestParams, ProtocolVersion, ServerCapabilities, ServerConfig,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer};
use serde_json::Value;

use crate::coercion::{
    BrowseArgs, ForgetArgs, GetArgs, IngestArgs, RecallArgs, RememberArgs, ReviseArgs,
    parse_browse, parse_forget, parse_get, parse_ingest, parse_memory_stats, parse_recall,
    parse_remember, parse_revise,
};

const FROZEN_TOOLS_JSON: &str = include_str!("../../../../contracts/mcp-tools.json");

fn frozen_tools() -> &'static ListToolsResult {
    static TOOLS: OnceLock<ListToolsResult> = OnceLock::new();
    TOOLS.get_or_init(|| {
        serde_json::from_str::<ListToolsResult>(FROZEN_TOOLS_JSON)
            .expect("contracts/mcp-tools.json must deserialize into rmcp ListToolsResult")
    })
}

/// Caller context passed to [`McpBackend`] after authz and argument coercion.
#[derive(Clone, Debug)]
pub struct ToolCallContext {
    pub identity: Identity,
    pub session_id: String,
    pub allowed_datasets: Option<HashSet<String>>,
}

/// Error returned by [`McpBackend`] tool execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolExecError {
    /// Post-lookup dataset-scope refusal (`C-MCP-6`, `#48`): emits `POLICY_DENIED_MESSAGE`
    /// without the `Error executing tool <name>: ` prefix.
    PolicyDenied,
    /// Normal tool failure (`C-MCP-6`): emits `Error executing tool <name>: <msg>`.
    Execution(String),
}

/// Backend trait implemented by `ai-memory-server` without any `rmcp` types.
pub trait McpBackend: Send + Sync + 'static {
    fn recall(
        &self,
        ctx: ToolCallContext,
        args: RecallArgs,
    ) -> impl Future<Output = Result<Value, ToolExecError>> + Send;

    fn remember(
        &self,
        ctx: ToolCallContext,
        args: RememberArgs,
    ) -> impl Future<Output = Result<Value, ToolExecError>> + Send;

    fn ingest(
        &self,
        ctx: ToolCallContext,
        args: IngestArgs,
    ) -> impl Future<Output = Result<Value, ToolExecError>> + Send;

    fn revise(
        &self,
        ctx: ToolCallContext,
        args: ReviseArgs,
    ) -> impl Future<Output = Result<Value, ToolExecError>> + Send;

    fn forget(
        &self,
        ctx: ToolCallContext,
        args: ForgetArgs,
    ) -> impl Future<Output = Result<Value, ToolExecError>> + Send;

    fn get(
        &self,
        ctx: ToolCallContext,
        args: GetArgs,
    ) -> impl Future<Output = Result<Value, ToolExecError>> + Send;

    fn browse(
        &self,
        ctx: ToolCallContext,
        args: BrowseArgs,
    ) -> impl Future<Output = Result<Value, ToolExecError>> + Send;

    fn memory_stats(
        &self,
        ctx: ToolCallContext,
    ) -> impl Future<Output = Result<Value, ToolExecError>> + Send;
}

pub(crate) struct McpServerHandler<B, P> {
    backend: Arc<B>,
    gate: Arc<IdentityGate>,
    policy: Arc<ClientPolicyState>,
    extract_headers: fn(&P) -> Headers,
    _parts: std::marker::PhantomData<fn(&P)>,
}

impl<B, P> Clone for McpServerHandler<B, P> {
    fn clone(&self) -> Self {
        Self {
            backend: Arc::clone(&self.backend),
            gate: Arc::clone(&self.gate),
            policy: Arc::clone(&self.policy),
            extract_headers: self.extract_headers,
            _parts: std::marker::PhantomData,
        }
    }
}

impl<B, P> McpServerHandler<B, P> {
    pub(crate) fn new(
        backend: Arc<B>,
        gate: Arc<IdentityGate>,
        policy: Arc<ClientPolicyState>,
        extract_headers: fn(&P) -> Headers,
    ) -> Self {
        Self {
            backend,
            gate,
            policy,
            extract_headers,
            _parts: std::marker::PhantomData,
        }
    }
}

fn tool_error_result(msg: impl Into<String>) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(msg.into())])
}

fn tool_success_result(val: Value) -> CallToolResult {
    let text = serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_owned());
    let mut res = CallToolResult::success(vec![ContentBlock::text(text)]);
    res.structured_content = Some(val);
    res
}

fn map_exec_result(tool: &str, res: Result<Value, ToolExecError>) -> CallToolResult {
    match res {
        Ok(val) => tool_success_result(val),
        Err(ToolExecError::PolicyDenied) => tool_error_result(POLICY_DENIED_MESSAGE),
        Err(ToolExecError::Execution(msg)) => {
            tool_error_result(format!("{}{msg}", tool_error_prefix(tool)))
        }
    }
}

fn session_id_from_headers(headers: &Headers) -> String {
    memory_core::identity::get_header(headers, "mcp-session-id").to_owned()
}

impl<B, P> ServerHandler for McpServerHandler<B, P>
where
    B: McpBackend,
    P: Send + Sync + 'static,
{
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::new(ServerCapabilities::builder().enable_tools().build());
        info.protocol_version = ProtocolVersion::V_2025_11_25;
        info.server_info = Implementation::new("memory", env!("CARGO_PKG_VERSION"));
        info
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(&[
            ProtocolVersion::V_2024_11_05,
            ProtocolVersion::V_2025_03_26,
            ProtocolVersion::V_2025_06_18,
            ProtocolVersion::V_2025_11_25,
        ])
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(frozen_tools().clone())
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let headers = context
            .extensions
            .get::<P>()
            .map(self.extract_headers)
            .unwrap_or_default();

        // Fail closed if HTTP headers were not attached when proxy secret or policy is active.
        if context.extensions.get::<P>().is_none()
            && (self.gate.proxy_secret_configured()
                || !matches!(*self.policy, ClientPolicyState::Unset))
        {
            tracing::warn!(
                has_proxy_secret =
                    !memory_core::identity::get_header(&headers, HEADER_PROXY_SECRET).is_empty(),
                "tools/call missing HTTP request parts; failing closed"
            );
            return Ok(tool_error_result(POLICY_DENIED_MESSAGE).into());
        }

        let ident = match self.gate.parse_mcp_identity(&headers) {
            Ok(ident) => ident,
            Err(err) => return Ok(tool_error_result(err.to_string()).into()),
        };

        let raw_args = request.arguments.map(Value::Object);
        let tool_name = request.name.as_ref();

        if let Err(reason) =
            authorize_tool_and_audit(&self.policy, &ident, Some(tool_name), raw_args.as_ref())
        {
            return Ok(tool_error_result(reason).into());
        }

        let ctx = ToolCallContext {
            allowed_datasets: allowed_datasets(&self.policy, &ident),
            session_id: session_id_from_headers(&headers),
            identity: ident,
        };

        let raw_ref = raw_args.as_ref();
        let result = match tool_name {
            "recall" => match parse_recall(raw_ref) {
                Ok(args) => map_exec_result(tool_name, self.backend.recall(ctx, args).await),
                Err(e) => tool_error_result(format!("{}{e}", tool_error_prefix(tool_name))),
            },
            "remember" => match parse_remember(raw_ref) {
                Ok(args) => map_exec_result(tool_name, self.backend.remember(ctx, args).await),
                Err(e) => tool_error_result(format!("{}{e}", tool_error_prefix(tool_name))),
            },
            "ingest" => match parse_ingest(raw_ref) {
                Ok(args) => map_exec_result(tool_name, self.backend.ingest(ctx, args).await),
                Err(e) => tool_error_result(format!("{}{e}", tool_error_prefix(tool_name))),
            },
            "revise" => match parse_revise(raw_ref) {
                Ok(args) => map_exec_result(tool_name, self.backend.revise(ctx, args).await),
                Err(e) => tool_error_result(format!("{}{e}", tool_error_prefix(tool_name))),
            },
            "forget" => match parse_forget(raw_ref) {
                Ok(args) => map_exec_result(tool_name, self.backend.forget(ctx, args).await),
                Err(e) => tool_error_result(format!("{}{e}", tool_error_prefix(tool_name))),
            },
            "get" => match parse_get(raw_ref) {
                Ok(args) => map_exec_result(tool_name, self.backend.get(ctx, args).await),
                Err(e) => tool_error_result(format!("{}{e}", tool_error_prefix(tool_name))),
            },
            "browse" => match parse_browse(raw_ref) {
                Ok(args) => map_exec_result(tool_name, self.backend.browse(ctx, args).await),
                Err(e) => tool_error_result(format!("{}{e}", tool_error_prefix(tool_name))),
            },
            "memory_stats" => match parse_memory_stats(raw_ref) {
                Ok(()) => map_exec_result(tool_name, self.backend.memory_stats(ctx).await),
                Err(e) => tool_error_result(format!("{}{e}", tool_error_prefix(tool_name))),
            },
            other => tool_error_result(unknown_tool_message(other)),
        };

        Ok(result.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::mcp::TOOL_NAMES;

    #[test]
    fn frozen_tools_deserialize_all_eight_tools() {
        let list = frozen_tools();
        let names: Vec<&str> = list.tools.iter().map(|t| t.name.as_ref()).collect();
        assert_eq!(names, TOOL_NAMES);
        let recall = &list.tools[0];
        let meta = recall.meta.as_ref().expect("recall _meta");
        assert_eq!(meta.get("anthropic/alwaysLoad"), Some(&Value::Bool(true)));
    }
}
