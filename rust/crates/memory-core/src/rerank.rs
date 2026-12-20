//! Claude recall reranking and the [`ClaudeClient`] seam (`rerank.py`).
//!
//! Owner: `S-A2` (rerank logic and egress guard). `S-A3` implements
//! [`ClaudeClient`] in `server/src/claude.rs`.

use std::fmt;
use std::future::Future;
use std::time::Duration;

use serde_json::Value;

/// Input to [`ClaudeClient::ask`], matching `rerank.ask_claude` (`rerank.py:93`).
#[derive(Clone, Debug)]
pub struct ClaudeRequest<'a> {
    pub model: &'a str,
    pub system: &'a str,
    pub payload: &'a Value,
    pub schema: &'a Value,
    pub timeout: Duration,
}

/// Failure from [`ClaudeClient::ask`]. Error text must never carry secrets,
/// request/response bodies, queries, or memory content (`rerank.py:16-18`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaudeError(pub String);

impl fmt::Display for ClaudeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "claude request failed: {}", self.0)
    }
}

impl std::error::Error for ClaudeError {}

/// Minimal Messages API client seam shared by `rerank` and `enrich`.
///
/// Owner of impl: `S-A3` (`server/src/claude.rs`). Consumer: `S-A2`.
pub trait ClaudeClient: Send + Sync {
    fn ask(
        &self,
        request: ClaudeRequest<'_>,
    ) -> impl Future<Output = Result<Value, ClaudeError>> + Send;
}
