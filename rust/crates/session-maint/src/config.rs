//! Configuration for `ai-memory-session-maint`, parsed from `sessions::seam::Env`.

use contracts::{es as contract_es, maint as contract_maint};
use sessions::seam::Env;

const DEFAULT_EMBED_BATCHES: i64 = 50;
const DEFAULT_KEEPER_HOST: &str = "es-memory";

/// Explicit configuration for a maintenance run (no implicit `std::env` reads in core logic).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaintConfig {
    pub session_index: String,
    pub message_index: String,
    pub stats_index: String,
    pub keeper_host: String,
    pub lock_path: String,
    pub retention_days: i64,
    pub marker_days: i64,
    pub embed_batches: i64,
    pub redact_key_file: Option<String>,
}

impl MaintConfig {
    pub fn from_env(env: &Env) -> Self {
        Self {
            session_index: env_str(env, "SESSION_INDEX", contract_es::SESSION_INDEX),
            message_index: env_str(
                env,
                "SESSION_MESSAGE_INDEX",
                contract_es::SESSION_MESSAGE_INDEX,
            ),
            stats_index: env_str(env, "STATS_INDEX", contract_es::STATS_INDEX),
            keeper_host: env_str(env, "KEEPER_HOST", DEFAULT_KEEPER_HOST),
            lock_path: env_str(env, "SESSION_MAINT_LOCK", contract_maint::DEFAULT_LOCK),
            retention_days: env_i64(
                env,
                "SESSION_RETENTION_DAYS",
                contract_maint::RETENTION_DAYS,
            ),
            marker_days: env_i64(env, "SESSION_MARKER_DAYS", contract_maint::MARKER_DAYS),
            embed_batches: env_i64(env, "SESSION_MAINT_EMBED_BATCHES", DEFAULT_EMBED_BATCHES),
            redact_key_file: env
                .get("SESSION_REDACT_KEY_FILE")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
        }
    }
}

impl Default for MaintConfig {
    fn default() -> Self {
        Self::from_env(&Env::new())
    }
}

fn env_str(env: &Env, key: &str, default: &str) -> String {
    env.get(key)
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| default.to_owned())
}

fn env_i64(env: &Env, key: &str, default: i64) -> i64 {
    env.get(key)
        .and_then(|s| parse_python_int(s))
        .unwrap_or(default)
}

/// Parse an integer string following Python `int()` rules (whitespace, optional sign,
/// single underscores between digits).
fn parse_python_int(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let (sign, digits) = if let Some(rest) = s.strip_prefix('+') {
        ("", rest)
    } else if let Some(rest) = s.strip_prefix('-') {
        ("-", rest)
    } else {
        ("", s)
    };
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') {
        return None;
    }
    let mut cleaned = String::with_capacity(sign.len() + digits.len());
    cleaned.push_str(sign);
    let mut prev_underscore = false;
    for b in digits.bytes() {
        if b == b'_' {
            if prev_underscore {
                return None;
            }
            prev_underscore = true;
        } else if b.is_ascii_digit() {
            prev_underscore = false;
            cleaned.push(b as char);
        } else {
            return None;
        }
    }
    cleaned.parse::<i64>().ok()
}
