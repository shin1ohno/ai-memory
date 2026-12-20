//! `rmcp`-isolated MCP Streamable HTTP adapter (`C-MCP-1`..`C-MCP-3`, `C-MCP-9`, `C-MCP-10`).
//!
//! No `rmcp` type appears in any public signature of this crate.

#![forbid(unsafe_code)]

pub mod coercion;
mod handler;
mod session_limit;

use std::sync::Arc;
use std::time::Duration;

use contracts::mcp::{DEFAULT_SESSION_IDLE_TIMEOUT_SECS, MAX_SESSIONS};
use memory_core::identity::{Headers, IdentityGate};
use memory_core::policy::ClientPolicyState;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use tokio::sync::watch;

pub use coercion::{
    BrowseArgs, ForgetArgs, GetArgs, IngestArgs, RecallArgs, RememberArgs, ReviseArgs,
};
pub use handler::{McpBackend, ToolCallContext, ToolExecError};
pub use session_limit::{HttpBridge, SessionLimitService};

use handler::McpServerHandler;
use session_limit::{SessionTracker, spawn_session_reaper};

/// Configuration for the MCP Streamable HTTP adapter (`C-MCP-10`).
#[derive(Clone, Debug)]
pub struct McpAdapterConfig {
    pub idle_timeout: Duration,
    pub max_sessions: usize,
}

impl Default for McpAdapterConfig {
    fn default() -> Self {
        Self {
            idle_timeout: Duration::from_secs(DEFAULT_SESSION_IDLE_TIMEOUT_SECS),
            max_sessions: MAX_SESSIONS,
        }
    }
}

impl McpAdapterConfig {
    pub fn from_env() -> Self {
        let idle_timeout = std::env::var("MCP_SESSION_IDLE_TIMEOUT")
            .ok()
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v > 0.0)
            .map(Duration::from_secs_f64)
            .unwrap_or_else(|| Duration::from_secs(DEFAULT_SESSION_IDLE_TIMEOUT_SECS));
        let max_sessions = std::env::var("MCP_MAX_SESSIONS")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|v| *v > 0)
            .unwrap_or(MAX_SESSIONS);
        Self {
            idle_timeout,
            max_sessions,
        }
    }
}

/// Handle for shutting down background session-reaping tasks cleanly.
#[derive(Clone)]
pub struct McpShutdownHandle {
    cancel_tx: watch::Sender<bool>,
}

impl McpShutdownHandle {
    pub fn shutdown(&self) {
        let _ = self.cancel_tx.send(true);
    }
}

/// Construct the stateful Streamable HTTP service (`C-MCP-1`..`C-MCP-3`, `C-MCP-9`, `C-MCP-10`),
/// keeping `rmcp` private to this crate.
#[allow(private_bounds)]
pub fn mcp_service<B, P, Req, Resp, Br>(
    backend: Arc<B>,
    gate: Arc<IdentityGate>,
    policy: Arc<ClientPolicyState>,
    config: McpAdapterConfig,
    extract_headers: fn(&P) -> Headers,
    bridge: Br,
) -> (
    impl tower::Service<Req, Response = Resp, Error = std::convert::Infallible, Future: Send + 'static>
    + Clone
    + Send
    + Sync
    + 'static,
    McpShutdownHandle,
)
where
    B: McpBackend,
    P: Send + Sync + 'static,
    Req: Send + 'static,
    Resp: Send + 'static,
    Br: HttpBridge<Req, Resp>,
    StreamableHttpService<McpServerHandler<B, P>, LocalSessionManager>: tower::Service<
            Req,
            Response = Resp,
            Error = std::convert::Infallible,
            Future: Send + 'static,
        >,
{
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let session_manager = Arc::new(LocalSessionManager::default());
    let tracker = Arc::new(SessionTracker::new(
        config.max_sessions,
        config.idle_timeout,
    ));
    spawn_session_reaper(
        Arc::clone(&tracker),
        Arc::clone(&session_manager),
        cancel_rx,
    );

    let mut http_config = StreamableHttpServerConfig::default().disable_allowed_hosts();
    http_config.legacy_session_mode = true;

    let inner = StreamableHttpService::new(
        move || {
            Ok(McpServerHandler::new(
                Arc::clone(&backend),
                Arc::clone(&gate),
                Arc::clone(&policy),
                extract_headers,
            ))
        },
        session_manager,
        http_config,
    );

    let service = SessionLimitService::new(inner, tracker, bridge);
    (service, McpShutdownHandle { cancel_tx })
}
