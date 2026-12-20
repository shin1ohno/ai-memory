#![forbid(unsafe_code)]

pub mod config;
pub mod lock;
pub mod maint;
pub mod util;

#[cfg(test)]
mod tests;

use std::process::ExitCode;

use contracts::maint as contract_maint;
use serde_json::{Value, json};
use sessions::seam::{MAINT_ONLY_ARG, RunSummary};

/// Format a [`RunSummary`] as the JSON object logged by `sessions_maint.py`.
pub fn summary_json(summary: &RunSummary) -> Value {
    match summary {
        RunSummary::Locked => json!({ "status": "locked" }),
        RunSummary::Done(c) => json!({
            "status": if c.errors == 0 { "ok" } else { "errors" },
            "errors": c.errors,
            "expired_sessions": c.expired_sessions,
            "expired_messages": c.expired_messages,
            "expired_objects": c.expired_objects,
            "markers_swept": c.markers_swept,
            "markers_removed": c.markers_removed,
            "straggler_objects": c.straggler_objects,
            "straggler_messages": c.straggler_messages,
            "embed_attempted": c.embed_attempted,
            "remasked_sessions": c.remasked_sessions,
            "remasked_messages": c.remasked_messages,
            "remasked_objects": c.remasked_objects,
            "remask_skipped": c.remask_skipped,
        }),
    }
}

/// Validate CLI arguments (`C-MAINT-1`: `run` is the only accepted invocation).
pub fn parse_args(args: &[String]) -> Result<(), i32> {
    if args.len() == 2 && args[1] == MAINT_ONLY_ARG {
        Ok(())
    } else {
        Err(contract_maint::EXIT_USAGE)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if let Err(code) = parse_args(&args) {
        eprintln!("usage: ai-memory-session-maint run");
        return ExitCode::from(code as u8);
    }

    // Concrete S-B2 (archive) and S-A2 (ES client) implementations are wired in INT-RUST.
    eprintln!("SESSION-MAINT error binary wiring awaits INT-RUST (S-B2/S-A2)");
    ExitCode::from(contract_maint::EXIT_ERRORS as u8)
}
