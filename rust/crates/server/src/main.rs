//! `ai-memory-server`: MCP tools and session search behind the auth proxy.
//!
//! Owner: `S-A3`.

#![forbid(unsafe_code)]

mod backend;
mod claude;
mod clients;
mod http;
mod sessions_gate;

use std::collections::BTreeMap;
use std::io::Read;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use contracts::identity::{Grant, authorize_supersede};
use contracts::mcp::TOOL_NAMES;
use mcp_adapter::McpAdapterConfig;
use memory_core::es::{EsConfig, ensure_indices};
use memory_core::identity::IdentityGate;
use memory_core::policy::{ClientPolicyState, check_client_policy};
use memory_core::voyage::{EmbeddingConfig, VoyageClient};
use serde::Deserialize;
use serde_json::{Value, json};
use sessions::seam::{IndexError, SessionsRequest, SessionsResponse, SessionsService};
use telemetry::{Component, Metrics, try_init_tracing};
use tokio::net::TcpListener;
use tokio::signal;

use crate::backend::ServerMcpBackend;
use crate::claude::ReqwestClaudeClient;
use crate::clients::{ReqwestEmbeddingTransport, ReqwestEsBackend};
use crate::http::build_router;
use crate::sessions_gate::CoreSessionsGate;

/// Placeholder `SessionsService` type until `INT-RUST` wires `sessions::archive` (`S-B2`)
/// into `sessions::app::DefaultSessionsService`.
struct UnwiredSessions;

impl SessionsService for UnwiredSessions {
    async fn handle(&self, _req: SessionsRequest) -> SessionsResponse {
        SessionsResponse {
            status: 503,
            headers: vec![("content-type".into(), "application/json".into())],
            body: br#"{"error":"sessions_unwired"}"#.to_vec(),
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

#[derive(Deserialize)]
struct CheckSupersedeInput {
    grant: Option<String>,
    agent: String,
    target_source_class: Option<String>,
    target_agent: Option<String>,
}

fn run_check_supersede() -> ExitCode {
    let mut buf = String::new();
    if let Err(err) = std::io::stdin().read_to_string(&mut buf) {
        eprintln!("failed to read stdin: {err}");
        return ExitCode::FAILURE;
    }
    let input: CheckSupersedeInput = match serde_json::from_str(&buf) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("invalid JSON input: {err}");
            return ExitCode::FAILURE;
        }
    };
    let grant = input.grant.as_deref().and_then(Grant::from_header);
    let allowed = authorize_supersede(
        grant,
        &input.agent,
        input.target_source_class.as_deref(),
        input.target_agent.as_deref(),
    );
    println!("{}", json!({ "allowed": allowed }));
    if allowed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn parse_shadow_readonly(raw: Option<&str>) -> Result<bool, String> {
    match raw {
        None => Ok(false),
        Some(v) => match v.trim().to_ascii_lowercase().as_str() {
            "" | "0" | "false" => Ok(false),
            "1" | "true" => Ok(true),
            _ => Err(format!("invalid SHADOW_READONLY value: {v:?}")),
        },
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--check-supersede") {
        return run_check_supersede();
    }

    let _otel_guard = match try_init_tracing("ai-memory-server") {
        Ok(g) => Some(g),
        Err(err) => {
            eprintln!("TELEMETRY init warning: {err}");
            None
        }
    };

    let es = match ReqwestEsBackend::from_env() {
        Ok(c) => Arc::new(c),
        Err(err) => {
            eprintln!("startup error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let embed_cfg = match EmbeddingConfig::from_env() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("startup error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let embed_transport = match ReqwestEmbeddingTransport::new() {
        Ok(t) => t,
        Err(err) => {
            eprintln!("startup error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let embedder = Arc::new(VoyageClient::new(
        embed_cfg,
        embed_transport,
        tokio::time::sleep,
    ));
    let claude = match ReqwestClaudeClient::from_env() {
        Ok(c) => Some(Arc::new(c)),
        Err(err) => {
            eprintln!("startup error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let shadow_readonly =
        match parse_shadow_readonly(std::env::var("SHADOW_READONLY").ok().as_deref()) {
            Ok(v) => v,
            Err(err) => {
                eprintln!("startup error: {err}");
                return ExitCode::FAILURE;
            }
        };

    let es_config = EsConfig::from_env();
    if !shadow_readonly
        && let Err(err) = ensure_indices(
            es.as_ref(),
            &es_config,
            10,
            Duration::from_secs(3),
            tokio::time::sleep,
        )
        .await
    {
        eprintln!("startup error ensuring ES indices: {err}");
        return ExitCode::FAILURE;
    }

    let identity_gate = IdentityGate::from_env();
    let _sessions_gate = CoreSessionsGate::new(identity_gate.clone());
    let gate = Arc::new(identity_gate);

    let mut policy_state = ClientPolicyState::from_env();
    check_client_policy(&mut policy_state, &TOOL_NAMES);
    let policy = Arc::new(policy_state);

    let metrics = Arc::new(Metrics::from_env(Component::Mcp));
    let mcp_config = McpAdapterConfig::from_env();

    let backend = Arc::new(ServerMcpBackend::new(
        es,
        embedder,
        claude,
        es_config,
        shadow_readonly,
        Arc::clone(&metrics),
    ));

    let (router, mcp_shutdown) = build_router(
        backend,
        gate,
        policy,
        mcp_config,
        None::<Arc<UnwiredSessions>>,
    );

    let host = std::env::var("HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8010);
    let addr: SocketAddr = match format!("{host}:{port}").parse() {
        Ok(a) => a,
        Err(err) => {
            eprintln!("invalid bind address {host}:{port}: {err}");
            return ExitCode::FAILURE;
        }
    };

    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("failed to bind {addr}: {err}");
            return ExitCode::FAILURE;
        }
    };

    eprintln!("ai-memory-server listening on {addr} (shadow_readonly={shadow_readonly})");

    let shutdown_for_signal = mcp_shutdown.clone();
    let res = axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            shutdown_for_signal.shutdown();
        })
        .await;

    mcp_shutdown.shutdown();
    metrics.flush_logging_errors();

    if let Err(err) = res {
        eprintln!("server exited with error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) = signal::unix::signal(signal::unix::SignalKind::terminate()) {
            sigterm.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_readonly_rejects_unrecognised_values() {
        assert_eq!(parse_shadow_readonly(None), Ok(false));
        assert_eq!(parse_shadow_readonly(Some("")), Ok(false));
        assert_eq!(parse_shadow_readonly(Some("0")), Ok(false));
        assert_eq!(parse_shadow_readonly(Some("false")), Ok(false));
        assert_eq!(parse_shadow_readonly(Some("1")), Ok(true));
        assert_eq!(parse_shadow_readonly(Some(" TRUE ")), Ok(true));
        assert!(parse_shadow_readonly(Some("maybe")).is_err());
    }
}
