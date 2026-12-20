//! Rust-only session write journal (`/var/lib/ai-memory/session-writes.jsonl`).
//!
//! Owner: `S-B3` (implements [`crate::seam::WriteJournal`]; consumed by `S-B3` and `S-B4`).

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::seam::{Env, JournalError, WriteJournal, WriteOp};

/// Default path for the Rust-only session write journal (plan 4.6).
pub const DEFAULT_JOURNAL_PATH: &str = "/var/lib/ai-memory/session-writes.jsonl";

/// Environment variable overriding [`DEFAULT_JOURNAL_PATH`].
pub const JOURNAL_PATH_ENV: &str = "SESSION_WRITE_JOURNAL";

/// Process identifier recorded in each journal line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalProc {
    Server,
    Maint,
}

impl JournalProc {
    pub fn as_str(self) -> &'static str {
        match self {
            JournalProc::Server => "server",
            JournalProc::Maint => "maint",
        }
    }
}

#[derive(Serialize)]
struct JournalLine<'a> {
    ts: String,
    proc: &'static str,
    op: &'static str,
    session_key: &'a str,
}

/// Appends one JSONL line per write operation and fsyncs, reopening the path on every call.
///
/// Reopening on every append allows fault-injection tests to swap the path to `/dev/full`
/// between operations.
pub struct FileWriteJournal {
    path: PathBuf,
    proc: JournalProc,
    lock: Mutex<()>,
}

impl FileWriteJournal {
    pub fn new(path: impl Into<PathBuf>, proc: JournalProc) -> Self {
        Self {
            path: path.into(),
            proc,
            lock: Mutex::new(()),
        }
    }

    /// Resolve the journal path from `SESSION_WRITE_JOURNAL` in `env`, falling back to
    /// [`DEFAULT_JOURNAL_PATH`].
    pub fn from_env(env: &Env, proc: JournalProc) -> Self {
        let path = env
            .get(JOURNAL_PATH_ENV)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_JOURNAL_PATH);
        Self::new(path, proc)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl WriteJournal for FileWriteJournal {
    fn record(&self, op: WriteOp, session_key: &str) -> Result<(), JournalError> {
        let line = JournalLine {
            ts: now_utc_iso_millis(),
            proc: self.proc.as_str(),
            op: op.as_str(),
            session_key,
        };
        let mut bytes = serde_json::to_vec(&line)
            .map_err(|e| JournalError(format!("serialize failed: {e}")))?;
        bytes.push(b'\n');

        let _guard = self
            .lock
            .lock()
            .map_err(|_| JournalError("journal lock poisoned".to_owned()))?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| JournalError(format!("open {}: {e}", self.path.display())))?;
        file.write_all(&bytes)
            .map_err(|e| JournalError(format!("write {}: {e}", self.path.display())))?;
        file.sync_all()
            .map_err(|e| JournalError(format!("fsync {}: {e}", self.path.display())))?;
        Ok(())
    }
}

/// No-op journal for unit tests that do not inspect journal output.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopWriteJournal;

impl WriteJournal for NoopWriteJournal {
    fn record(&self, _op: WriteOp, _session_key: &str) -> Result<(), JournalError> {
        Ok(())
    }
}

/// Format current UTC time as `YYYY-MM-DDTHH:MM:SS.fffZ`.
pub(crate) fn now_utc_iso_millis() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs() as i64;
    let millis = dur.subsec_millis();
    format_unix_secs_millis(total_secs, millis)
}

pub(crate) fn format_unix_secs_millis(total_secs: i64, millis: u32) -> String {
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_path(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "ai-memory-journal-{name}-{}-{nanos}.jsonl",
            std::process::id()
        ))
    }

    #[test]
    fn appends_all_twelve_ops_with_four_fields_only() {
        let path = temp_path("all-ops");
        let journal = FileWriteJournal::new(&path, JournalProc::Server);
        let ops = [
            WriteOp::Ingest,
            WriteOp::Blob,
            WriteOp::State,
            WriteOp::MarkIncomplete,
            WriteOp::Purge,
            WriteOp::ClearPurged,
            WriteOp::Expire,
            WriteOp::Sweep,
            WriteOp::Embed,
            WriteOp::Remask,
            WriteOp::Rollback,
            WriteOp::Discard,
        ];
        for op in ops {
            journal.record(op, "sk_abc").unwrap();
        }
        let body = fs::read_to_string(&path).unwrap();
        let _ = fs::remove_file(&path);
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 12);
        for (line, op) in lines.iter().zip(ops) {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            let obj = v.as_object().unwrap();
            assert_eq!(obj.len(), 4);
            assert_eq!(obj["proc"], "server");
            assert_eq!(obj["op"], op.as_str());
            assert_eq!(obj["session_key"], "sk_abc");
            let ts = obj["ts"].as_str().unwrap();
            assert!(ts.ends_with('Z'));
        }
    }

    #[test]
    fn from_env_respects_override_and_default() {
        let mut env = Env::new();
        let j_default = FileWriteJournal::from_env(&env, JournalProc::Maint);
        assert_eq!(j_default.path(), Path::new(DEFAULT_JOURNAL_PATH));

        env.insert(JOURNAL_PATH_ENV.to_owned(), "/tmp/custom.jsonl".to_owned());
        let j_custom = FileWriteJournal::from_env(&env, JournalProc::Maint);
        assert_eq!(j_custom.path(), Path::new("/tmp/custom.jsonl"));
    }

    #[test]
    fn reopens_path_and_fails_on_unwritable_target() {
        let path = temp_path("reopen");
        let journal = FileWriteJournal::new(&path, JournalProc::Server);
        journal.record(WriteOp::Ingest, "sk_1").unwrap();
        let _ = fs::remove_file(&path);

        // Create a directory at the journal path so reopening fails.
        fs::create_dir(&path).unwrap();
        let err = journal.record(WriteOp::Blob, "sk_1").unwrap_err();
        let _ = fs::remove_dir(&path);
        assert!(err.0.contains("open"));
    }

    #[test]
    fn unix_epoch_formats_correctly() {
        assert_eq!(format_unix_secs_millis(0, 42), "1970-01-01T00:00:00.042Z");
        assert_eq!(
            format_unix_secs_millis(1_700_000_000, 5),
            "2023-11-14T22:13:20.005Z"
        );
    }
}
