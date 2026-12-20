#![forbid(unsafe_code)]

mod config;
mod jwks;
mod jwt;
mod proxy;
#[cfg(test)]
mod tests;

use std::fmt;
use std::io::Write;
use std::net::SocketAddr;
use std::process::ExitCode;

use tokio::net::TcpListener;
use tokio::signal;
use tracing::{Event, Level, Metadata, Subscriber};

use crate::config::Config;
use crate::jwks::JwksCache;
use crate::jwt::TokenVerifier;
use crate::proxy::{AppState, build_router};

struct StderrSubscriber;

impl Subscriber for StderrSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= Level::INFO
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &Event<'_>) {
        if !self.enabled(event.metadata()) {
            return;
        }
        let mut fields = Vec::new();
        event.record(&mut FieldCollector(&mut fields));
        let line = format!(
            "{} {} {}",
            event.metadata().level(),
            event.metadata().target(),
            fields.join(" ")
        );
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "{line}");
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

struct FieldCollector<'a>(&'a mut Vec<String>);

impl tracing::field::Visit for FieldCollector<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
        self.0.push(format!("{}={value:?}", field.name()));
    }
}

/// Handle `--version` before loading config or binding a listener (`release.yml`, `ai-memory-bin.sh`).
pub(crate) fn handle_cli_args<I, S, W>(args: I, out: &mut W) -> Option<ExitCode>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
    W: std::io::Write,
{
    if args.into_iter().skip(1).any(|a| a.as_ref() == "--version") {
        let _ = writeln!(
            out,
            "{} {}",
            env!("CARGO_PKG_NAME"),
            env!("CARGO_PKG_VERSION")
        );
        return Some(ExitCode::SUCCESS);
    }
    None
}

#[tokio::main]
async fn main() -> ExitCode {
    if let Some(code) = handle_cli_args(std::env::args(), &mut std::io::stdout()) {
        return code;
    }
    let _ = tracing::subscriber::set_global_default(StderrSubscriber);

    let config = match Config::from_env() {
        Ok(c) => c,
        Err(err) => {
            tracing::error!(error = %err, "Invalid auth-proxy configuration");
            return ExitCode::FAILURE;
        }
    };

    let jwks = match JwksCache::new(config.oidc_jwks_url.clone()) {
        Ok(j) => j,
        Err(err) => {
            tracing::error!(error = %err, "Failed to initialize JWKS HTTP client");
            return ExitCode::FAILURE;
        }
    };
    let verifier = TokenVerifier::new(jwks, config.oidc_issuer.clone());
    let bind_addr = SocketAddr::from(([0, 0, 0, 0], config.port));

    let state = match AppState::new(config, verifier) {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(error = %err, "Failed to initialize upstream HTTP client");
            return ExitCode::FAILURE;
        }
    };

    let listener = match TcpListener::bind(bind_addr).await {
        Ok(l) => l,
        Err(err) => {
            tracing::error!(addr = %bind_addr, error = %err, "Failed to bind TCP listener");
            return ExitCode::FAILURE;
        }
    };

    tracing::info!(
        addr = %bind_addr,
        prefix = %state.config.path_prefix,
        upstream = %state.config.upstream_url,
        has_sessions_upstream = state.config.upstream_sessions_url.is_some(),
        "ai-memory-auth-proxy listening"
    );

    let app = build_router(state).into_make_service_with_connect_info::<SocketAddr>();
    if let Err(err) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        tracing::error!(error = %err, "HTTP server exited with error");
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
