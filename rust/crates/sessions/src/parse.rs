//! Transcript parsing and session-doc folding (`sessions_parse.py`).
//!
//! Owner: `S-B1` (implements [`crate::seam::Parser`]).

use std::collections::HashSet;
use std::sync::LazyLock;

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use regex::Regex;
use serde_json::{Map, Value, json};

use crate::codex::DefaultCodexNormalizer;
use crate::seam::{
    AgyValidationError, CodexIndex, CodexNormalizer, Json, ParseCounters, ParseOutput,
    ParseRequest, Parser, SessionDelta, Source,
};

pub const PARSER_VERSION: &str = "p3";
pub const AGY_FORMAT: &str = "agy-text/1";

pub const TOOL_INPUT_FIELDS: &[&str] = &[
    "command",
    "file_path",
    "path",
    "pattern",
    "url",
    "query",
    "description",
];
pub const TOOL_INPUT_CAP: usize = 2048;
pub const TOOL_RESULT_HEAD: usize = 1536;
pub const TOOL_RESULT_TAIL: usize = 512;
pub const TITLE_MAX: usize = 120;

const NOISE_TAGS: &[&str] = &[
    "system-reminder",
    "command-name",
    "command-message",
    "command-args",
    "local-command-stdout",
    "local-command-stderr",
    "task-notification",
    "bash-stdout",
    "bash-stderr",
];

static AGY_UUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z").unwrap()
});

static AGY_TIMESTAMP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})\z",
    )
    .unwrap()
});

static ENCODE_CWD_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^A-Za-z0-9-]").unwrap());

/// Transcript parser implementing [`Parser`].
#[derive(Clone, Debug)]
pub struct DefaultParser<C = DefaultCodexNormalizer> {
    codex: C,
}

impl Default for DefaultParser<DefaultCodexNormalizer> {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultParser<DefaultCodexNormalizer> {
    pub fn new() -> Self {
        Self {
            codex: DefaultCodexNormalizer::new(),
        }
    }
}

impl<C: CodexNormalizer> DefaultParser<C> {
    pub fn with_codex(codex: C) -> Self {
        Self { codex }
    }

    fn is_interactive(&self, entrypoint: Option<&str>) -> bool {
        let Some(ep) = entrypoint else {
            return false;
        };
        matches!(ep, "cli" | "claude-desktop") || self.codex.interactive_entrypoints().contains(&ep)
    }
}

fn is_indexed_type(t: &str) -> bool {
    matches!(t, "user" | "assistant")
}

fn is_known_other_type(t: &str) -> bool {
    matches!(
        t,
        "attachment"
            | "ai-title"
            | "custom-title"
            | "summary"
            | "system"
            | "relocated"
            | "file-history-snapshot"
            | "queue-operation"
            | "progress"
            | "result"
            | "session-search-tombstone"
    )
}

fn is_known_block_type(t: &str) -> bool {
    matches!(
        t,
        "text"
            | "thinking"
            | "redacted_thinking"
            | "tool_use"
            | "tool_result"
            | "image"
            | "document"
    )
}

fn title_priority(src: &str) -> u8 {
    match src {
        "custom-title" => 4,
        "ai-title" => 3,
        "summary" => 2,
        "first-user" => 1,
        _ => 0,
    }
}

fn posix_normpath(path: &str) -> String {
    if path.is_empty() {
        return ".".to_owned();
    }
    let initial_slashes = path.starts_with('/');
    let mut comps: Vec<&str> = Vec::new();
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp != ".." || (!initial_slashes && (comps.is_empty() || comps.last() == Some(&".."))) {
            comps.push(comp);
        } else if !comps.is_empty() {
            comps.pop();
        }
    }
    if initial_slashes {
        format!("/{}", comps.join("/"))
    } else if comps.is_empty() {
        ".".to_owned()
    } else {
        comps.join("/")
    }
}

fn agy_path(val: Option<&Value>) -> bool {
    let Some(s) = val.and_then(Value::as_str) else {
        return false;
    };
    if !s.starts_with('/') || s.starts_with("//") {
        return false;
    }
    let mut count = 0usize;
    for ch in s.chars() {
        count += 1;
        if count > 4096 {
            return false;
        }
        let code = ch as u32;
        if code <= 0x1f || code == 0x7f {
            return false;
        }
    }
    posix_normpath(s) == s
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m_i = m as i64;
    let doy = (153 * (m_i + if m_i > 2 { -3 } else { 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's days-to-civil algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    (y, m as u32, d as u32)
}

fn parse_agy_timestamp_utc(s: &str) -> Option<String> {
    if !AGY_TIMESTAMP_RE.is_match(s) {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let minute: i64 = s[14..16].parse().ok()?;
    let second: i64 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=59).contains(&second) {
        return None;
    }

    let rest = &s[19..];
    let (frac_us, tz_part) = if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_end = after_dot
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after_dot.len());
        let frac_str = &after_dot[..digits_end];
        if frac_str.len() > 6 {
            // Python 3.11+ fromisoformat accepts arbitrary fractional digits, truncating/rounding;
            // keep microsecond precision (6 digits) for isoformat().
        }
        let mut padded = [b'0'; 6];
        for (i, b) in frac_str.bytes().take(6).enumerate() {
            padded[i] = b;
        }
        let us: u32 = std::str::from_utf8(&padded).ok()?.parse().ok()?;
        (us, &after_dot[digits_end..])
    } else {
        (0, rest)
    };

    let offset_secs: i64 = if tz_part == "Z" {
        0
    } else {
        let sign = if tz_part.starts_with('+') {
            1i64
        } else if tz_part.starts_with('-') {
            -1i64
        } else {
            return None;
        };
        let off_h: i64 = tz_part[1..3].parse().ok()?;
        let off_m: i64 = tz_part[4..6].parse().ok()?;
        if !(0..=23).contains(&off_h) || !(0..=59).contains(&off_m) {
            return None;
        }
        sign * (off_h * 3600 + off_m * 60)
    };

    let days = days_from_civil(year, month, day);
    let total_secs = days * 86_400 + hour * 3600 + minute * 60 + second - offset_secs;
    let utc_days = total_secs.div_euclid(86_400);
    let rem = total_secs.rem_euclid(86_400);
    let (uy, um, ud) = civil_from_days(utc_days);
    let uh = rem / 3600;
    let umin = (rem % 3600) / 60;
    let usec = rem % 60;

    if !(0..=9999).contains(&uy) {
        return None;
    }
    if frac_us > 0 {
        Some(format!(
            "{uy:04}-{um:02}-{ud:02}T{uh:02}:{umin:02}:{usec:02}.{frac_us:06}Z"
        ))
    } else {
        Some(format!(
            "{uy:04}-{um:02}-{ud:02}T{uh:02}:{umin:02}:{usec:02}Z"
        ))
    }
}

fn agy_timestamp(val: Option<&Value>) -> bool {
    val.and_then(Value::as_str)
        .and_then(parse_agy_timestamp_utc)
        .is_some()
}

fn json_type_name(v: Option<&Value>) -> &'static str {
    match v {
        None | Some(Value::Null) => "NoneType",
        Some(Value::Bool(_)) => "bool",
        Some(Value::Number(n)) => {
            if n.is_i64() || n.is_u64() {
                "int"
            } else {
                "float"
            }
        }
        Some(Value::String(_)) => "str",
        Some(Value::Array(_)) => "list",
        Some(Value::Object(_)) => "dict",
    }
}

fn non_neg_int(v: Option<&Value>) -> Option<i64> {
    let v = v?;
    if let Some(i) = v.as_i64()
        && i >= 0
    {
        return Some(i);
    }
    if let Some(u) = v.as_u64() {
        return i64::try_from(u).ok();
    }
    None
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

pub fn strip_noise(text: &str) -> (String, bool) {
    let mut cur = text;
    let mut stripped = false;
    loop {
        let trimmed = cur.trim_start();
        let Some(after_lt) = trimmed.strip_prefix('<') else {
            break;
        };
        let mut matched_end = None;
        for &tag in NOISE_TAGS {
            if let Some(after_tag) = after_lt.strip_prefix(tag) {
                if let Some(next_ch) = after_tag.chars().next()
                    && is_word_char(next_ch)
                {
                    continue;
                }
                if let Some(gt_pos) = after_tag.find('>') {
                    let after_gt = &after_tag[gt_pos + 1..];
                    let close = format!("</{tag}>");
                    if let Some(close_pos) = after_gt.find(&close) {
                        let after_close = &after_gt[close_pos + close.len()..];
                        matched_end = Some(after_close.trim_start());
                        break;
                    }
                }
            }
        }
        match matched_end {
            Some(rest) => {
                cur = rest;
                stripped = true;
            }
            None => break,
        }
    }
    (cur.trim().to_owned(), stripped)
}

pub fn head_tail(s: &str, head: usize, tail: usize) -> String {
    if s.len() <= head + tail {
        return s.to_owned();
    }
    let head_end = floor_char_boundary(s, head);
    let tail_start = ceil_char_boundary(s, s.len().saturating_sub(tail));
    format!("{}…{}", &s[..head_end], &s[tail_start..])
}

fn floor_char_boundary(s: &str, idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    let mut i = idx;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_char_boundary(s: &str, idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    let mut i = idx;
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

fn cap_bytes_impl(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_owned();
    }
    let end = floor_char_boundary(s, n);
    s[..end].to_owned()
}

fn tool_result_text(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(arr)) => {
            let mut parts = Vec::new();
            for blk in arr {
                if let Some(obj) = blk.as_object()
                    && obj.get("type").and_then(Value::as_str) == Some("text")
                    && let Some(t) = obj.get("text").and_then(Value::as_str)
                {
                    parts.push(t);
                }
            }
            parts.join("\n")
        }
        _ => String::new(),
    }
}

fn bump_unknown(counters: &mut ParseCounters, key: String) {
    *counters.unknown_types.entry(key).or_insert(0) += 1;
}

fn extract_content(
    message: Option<&Map<String, Value>>,
    counters: &mut ParseCounters,
) -> (Vec<String>, Vec<String>, Vec<String>, bool) {
    let mut texts = Vec::new();
    let mut tools = Vec::new();
    let mut names = Vec::new();
    let mut noise = false;

    let Some(content) = message.and_then(|m| m.get("content")) else {
        return (texts, tools, names, noise);
    };

    if let Some(s) = content.as_str() {
        let (t, n) = strip_noise(s);
        noise = n;
        if !t.is_empty() {
            texts.push(t);
        }
        return (texts, tools, names, noise);
    }

    let Some(arr) = content.as_array() else {
        return (texts, tools, names, noise);
    };

    for blk in arr {
        let Some(obj) = blk.as_object() else {
            continue;
        };
        let bt_val = obj.get("type");
        let bt = bt_val.and_then(Value::as_str);
        match bt {
            Some("text") => {
                if let Some(raw) = obj.get("text").and_then(Value::as_str) {
                    let (t, n) = strip_noise(raw);
                    noise = noise || n;
                    if !t.is_empty() {
                        texts.push(t);
                    }
                }
            }
            Some("tool_use") => {
                let mut seg = Vec::new();
                if let Some(name) = obj.get("name").and_then(Value::as_str)
                    && !name.is_empty()
                {
                    names.push(name.to_owned());
                    seg.push(name.to_owned());
                }
                if let Some(inp) = obj.get("input").and_then(Value::as_object) {
                    for &f in TOOL_INPUT_FIELDS {
                        if let Some(v) = inp.get(f).and_then(Value::as_str)
                            && !v.is_empty()
                        {
                            seg.push(cap_bytes_impl(v, TOOL_INPUT_CAP));
                        }
                    }
                }
                if !seg.is_empty() {
                    tools.push(seg.join(" "));
                }
            }
            Some("tool_result") => {
                let t = tool_result_text(obj.get("content"));
                if !t.is_empty() {
                    tools.push(head_tail(&t, TOOL_RESULT_HEAD, TOOL_RESULT_TAIL));
                }
            }
            Some(known) if is_known_block_type(known) => {}
            _ => {
                let key = match bt {
                    Some(s) => format!("block:{s}"),
                    None => format!("block:{}", json_type_name(bt_val)),
                };
                bump_unknown(counters, key);
            }
        }
    }

    (texts, tools, names, noise)
}

fn truncate_title(t: &str) -> String {
    let normalized = t.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.chars().count() <= TITLE_MAX {
        normalized
    } else {
        normalized.chars().take(TITLE_MAX).collect()
    }
}

fn doc_id_impl(session_key: &str, uuid: &str) -> String {
    let input = format!("{session_key}:{uuid}");
    let d = digest(&SHA1_FOR_LEGACY_USE_ONLY, input.as_bytes());
    let mut out = String::with_capacity(40);
    for b in d.as_ref() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn encode_cwd_impl(cwd: &str) -> String {
    ENCODE_CWD_RE.replace_all(cwd, "-").into_owned()
}

fn choose_resume_cwd_impl(cwd_candidates: &[String], project_dir: &str) -> (Option<String>, bool) {
    for c in cwd_candidates {
        let enc = encode_cwd_impl(c);
        if project_dir == enc || project_dir == format!("codex-{enc}") {
            return (Some(c.clone()), true);
        }
    }
    (cwd_candidates.first().cloned(), false)
}

fn parse_agy_lines(req: &ParseRequest<'_>) -> ParseOutput {
    let mut counters = ParseCounters::default();
    let mut delta = SessionDelta {
        entrypoint: Some("agy-unknown".to_owned()),
        entrypoint_effective: Some("agy-unknown".to_owned()),
        ..SessionDelta::default()
    };
    let mut docs = Vec::new();

    for (i, line) in req.lines.iter().enumerate() {
        let rec: Value = serde_json::from_str(line).expect("validated agy JSON");
        let rtype = rec["type"].as_str().unwrap();
        if rtype == "session-search-tombstone" {
            counters.tombstones += 1;
            delta.tombstones += 1;
            continue;
        }
        let ts = parse_agy_timestamp_utc(rec["timestamp"].as_str().unwrap()).unwrap();
        if delta.started_at.as_ref().is_none_or(|s| ts < *s) {
            delta.started_at = Some(ts.clone());
        }
        if delta.updated_at.as_ref().is_none_or(|s| ts > *s) {
            delta.updated_at = Some(ts.clone());
        }
        let cwd = rec["cwd"].as_str().unwrap().to_owned();
        if delta.first_cwd.is_none() {
            delta.first_cwd = Some(cwd.clone());
        }
        if rtype == "agy-session" {
            delta.cwd_candidates = rec["cwd_candidates"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_owned())
                .collect();
            continue;
        }
        let text = rec["message"]["content"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b["text"].as_str().unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        if rtype == "user" && !delta.titles.contains_key("first-user") {
            delta.titles.insert("first-user".to_owned(), text.clone());
        }
        delta.message_count += 1;
        delta.text_message_count += 1;

        let uuid = rec["uuid"].as_str().unwrap();
        docs.push(json!({
            "_id": doc_id_impl(req.session_key, uuid),
            "session_key": req.session_key,
            "session_id": req.session_id,
            "host": req.host,
            "cwd": cwd,
            "interactive": false,
            "uuid": uuid,
            "parent_uuid": Value::Null,
            "message_id": Value::Null,
            "role": rtype,
            "ts": ts,
            "is_sidechain": false,
            "agent_id": Value::Null,
            "text": text,
            "tool_text": Value::Null,
            "tool_names": [],
            "embedding_status": "pending",
            "line_offset": req.start_offset + i as u64,
            "redact_version": req.redact_version,
        }));
    }

    ParseOutput {
        docs,
        delta,
        counters,
        codex_state: None,
    }
}

impl<C: CodexNormalizer> Parser for DefaultParser<C> {
    fn parser_version(&self) -> &'static str {
        PARSER_VERSION
    }

    fn agy_format(&self) -> &'static str {
        AGY_FORMAT
    }

    fn is_agy_uuid(&self, value: &str) -> bool {
        AGY_UUID_RE.is_match(value)
    }

    fn is_agy_session(&self, src: &Json) -> bool {
        let Some(obj) = src.as_object() else {
            return false;
        };
        [
            ("project_dir", "agy-"),
            ("entrypoint", "agy-"),
            ("jsonl_path", "agy:"),
        ]
        .iter()
        .any(|(field, prefix)| {
            obj.get(*field)
                .and_then(Value::as_str)
                .is_some_and(|s| s.starts_with(prefix))
        })
    }

    fn validate_source_records(
        &self,
        lines: &[String],
        source: Source,
    ) -> Result<(), AgyValidationError> {
        if source == Source::Agy {
            return Ok(());
        }
        let mut bad = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let Ok(Value::Object(rec)) = serde_json::from_str::<Value>(line) else {
                bad.push(i);
                continue;
            };
            let is_agy_rec = matches!(
                rec.get("type").and_then(Value::as_str),
                Some("agy-session" | "agy-usage")
            ) || rec.contains_key("agy_step_idx")
                || [("format", "agy-"), ("uuid", "agy:"), ("entrypoint", "agy-")]
                    .iter()
                    .any(|(k, prefix)| {
                        rec.get(*k)
                            .and_then(Value::as_str)
                            .is_some_and(|s| s.starts_with(prefix))
                    });
            if is_agy_rec {
                bad.push(i);
            }
        }
        if !bad.is_empty() {
            return Err(AgyValidationError { lines: bad });
        }
        Ok(())
    }

    fn validate_agy_segment(
        &self,
        lines: &[String],
        session_id: &str,
        offset: u64,
        cwd_candidates: Option<&[String]>,
        last_step_idx: i64,
    ) -> Result<i64, AgyValidationError> {
        let mut candidates: Vec<String> = if offset > 0 {
            cwd_candidates.map(<[String]>::to_vec).unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut last_idx = last_step_idx;
        let mut bad = Vec::new();

        for (i, line) in lines.iter().enumerate() {
            let Ok(Value::Object(rec)) = serde_json::from_str::<Value>(line) else {
                bad.push(i);
                continue;
            };
            let rtype = rec.get("type").and_then(Value::as_str);

            if rtype == Some("session-search-tombstone") && (offset > 0 || i > 0) {
                let valid_tomb = rec.len() == 4
                    && rec.contains_key("type")
                    && rec.contains_key("reason")
                    && rec.contains_key("kinds")
                    && rec.contains_key("line_offset")
                    && matches!(
                        rec.get("reason").and_then(Value::as_str),
                        Some("unmasked_secret" | "too_large")
                    )
                    && rec
                        .get("kinds")
                        .and_then(Value::as_array)
                        .is_some_and(|a| a.iter().all(Value::is_string))
                    && non_neg_int(rec.get("line_offset")).is_some();
                if !valid_tomb {
                    bad.push(i);
                }
                continue;
            }

            let common_ok = rec.get("format").and_then(Value::as_str) == Some(AGY_FORMAT)
                && rec.get("entrypoint").and_then(Value::as_str) == Some("agy-unknown")
                && agy_timestamp(rec.get("timestamp"))
                && agy_path(rec.get("cwd"));

            if offset == 0 && i == 0 {
                let cands_val = rec.get("cwd_candidates").and_then(Value::as_array);
                let mut valid = common_ok
                    && rtype == Some("agy-session")
                    && rec.len() == 7
                    && rec.contains_key("cwd_candidates")
                    && rec.get("uuid").and_then(Value::as_str) == Some(session_id);

                let mut parsed_cands = Vec::new();
                if valid && let Some(arr) = cands_val {
                    if arr.is_empty() {
                        valid = false;
                    } else {
                        let mut uniq = HashSet::with_capacity(arr.len());
                        for item in arr {
                            if !agy_path(Some(item)) {
                                valid = false;
                                break;
                            }
                            let s = item.as_str().unwrap().to_owned();
                            if !uniq.insert(s.clone()) {
                                valid = false;
                                break;
                            }
                            parsed_cands.push(s);
                        }
                        if valid
                            && !rec
                                .get("cwd")
                                .and_then(Value::as_str)
                                .is_some_and(|c| parsed_cands.iter().any(|x| x == c))
                        {
                            valid = false;
                        }
                    }
                } else {
                    valid = false;
                }

                if valid {
                    candidates = parsed_cands;
                } else {
                    candidates.clear();
                    bad.push(i);
                }
            } else {
                let idx_opt = non_neg_int(rec.get("agy_step_idx"));
                let msg_opt = rec.get("message").and_then(Value::as_object);
                let mut valid = common_ok
                    && rtype.is_some_and(is_indexed_type)
                    && rec.len() == 8
                    && rec.contains_key("agy_step_idx")
                    && rec.contains_key("message");

                if valid
                    && let Some(idx) = idx_opt
                    && idx > last_idx
                {
                    let expected_uuid = format!("agy:{session_id}:step:{idx}");
                    let cwd_in_cands = rec
                        .get("cwd")
                        .and_then(Value::as_str)
                        .is_some_and(|c| candidates.iter().any(|x| x == c));
                    let msg_ok = msg_opt.is_some_and(|m| {
                        m.len() == 2
                            && m.get("role").and_then(Value::as_str) == rtype
                            && m.get("content")
                                .and_then(Value::as_array)
                                .is_some_and(|arr| {
                                    !arr.is_empty()
                                        && arr.iter().all(|b| {
                                            b.as_object().is_some_and(|bo| {
                                                bo.len() == 2
                                                    && bo.get("type").and_then(Value::as_str)
                                                        == Some("text")
                                                    && bo
                                                        .get("text")
                                                        .and_then(Value::as_str)
                                                        .is_some_and(|t| !t.trim().is_empty())
                                            })
                                        })
                                })
                    });
                    if rec.get("uuid").and_then(Value::as_str) == Some(expected_uuid.as_str())
                        && cwd_in_cands
                        && msg_ok
                    {
                        last_idx = idx;
                    } else {
                        valid = false;
                    }
                } else {
                    valid = false;
                }

                if !valid {
                    bad.push(i);
                }
            }
        }

        if !bad.is_empty() {
            return Err(AgyValidationError { lines: bad });
        }
        Ok(last_idx)
    }

    fn parse_lines(&self, req: &ParseRequest<'_>) -> ParseOutput {
        if req.source == Source::Agy {
            return parse_agy_lines(req);
        }

        let mut counters = ParseCounters::default();
        let mut docs = Vec::new();
        let mut delta = SessionDelta::default();
        let mut entrypoint = req.known_entrypoint.map(str::to_owned);
        let mut codex_cwd = req.known_cwd.map(str::to_owned);
        let mut codex_stream =
            req.source == Source::Codex || self.codex.is_codex(entrypoint.as_deref());
        let mut codex_index = self.codex.new_index(req.session_id, req.codex_state);

        for (idx, line) in req.lines.iter().enumerate() {
            let Ok(Value::Object(mut rec_map)) = serde_json::from_str::<Value>(line) else {
                counters.invalid_lines += 1;
                continue;
            };
            codex_stream =
                codex_stream || rec_map.get("type").and_then(Value::as_str) == Some("session_meta");
            if codex_stream {
                let rec_val = Value::Object(rec_map);
                if !codex_index.accept(&rec_val) {
                    continue;
                }
                let norm = self.codex.normalize(
                    &rec_val,
                    req.start_offset + idx as u64,
                    Some(entrypoint.as_deref().unwrap_or("codex-unknown")),
                    codex_cwd.as_deref(),
                );
                rec_map = match norm {
                    Value::Object(m) => m,
                    _ => Map::new(),
                };
                if let Some(c) = rec_map.get("cwd").and_then(Value::as_str)
                    && !c.is_empty()
                {
                    codex_cwd = Some(c.to_owned());
                }
            }

            let rtype_val = rec_map.get("type");
            let rtype = rtype_val.and_then(Value::as_str);

            let ts = rec_map
                .get("timestamp")
                .and_then(Value::as_str)
                .map(str::to_owned);
            if let Some(ref ts_str) = ts
                && !ts_str.is_empty()
            {
                if delta.started_at.as_ref().is_none_or(|s| ts_str < s) {
                    delta.started_at = Some(ts_str.clone());
                }
                if delta.updated_at.as_ref().is_none_or(|s| ts_str > s) {
                    delta.updated_at = Some(ts_str.clone());
                }
            }

            let cwd = rec_map
                .get("cwd")
                .and_then(Value::as_str)
                .map(str::to_owned);
            if let Some(ref c) = cwd
                && !c.is_empty()
                && delta.first_cwd.is_none()
            {
                delta.first_cwd = Some(c.clone());
            }

            if let Some(rel) = rec_map.get("relocatedCwd").and_then(Value::as_str)
                && !rel.is_empty()
                && !delta.cwd_candidates.iter().any(|x| x == rel)
            {
                delta.cwd_candidates.push(rel.to_owned());
            }
            if let Some(gb) = rec_map.get("gitBranch").and_then(Value::as_str) {
                delta.git_branch = Some(gb.to_owned());
            }
            if let Some(ver) = rec_map.get("version").and_then(Value::as_str) {
                delta.cc_version = Some(ver.to_owned());
            }
            if let Some(ep) = rec_map.get("entrypoint").and_then(Value::as_str)
                && delta.entrypoint.is_none()
            {
                delta.entrypoint = Some(ep.to_owned());
                if entrypoint.is_none() {
                    entrypoint = Some(ep.to_owned());
                }
            }

            if rtype == Some("custom-title")
                && let Some(t) = rec_map.get("customTitle").and_then(Value::as_str)
            {
                delta.titles.insert("custom-title".to_owned(), t.to_owned());
                continue;
            }
            if rtype == Some("ai-title")
                && let Some(t) = rec_map.get("aiTitle").and_then(Value::as_str)
            {
                delta.titles.insert("ai-title".to_owned(), t.to_owned());
                continue;
            }
            if rtype == Some("summary")
                && let Some(t) = rec_map.get("summary").and_then(Value::as_str)
            {
                delta.titles.insert("summary".to_owned(), t.to_owned());
                continue;
            }
            if rtype == Some("session-search-tombstone") {
                counters.tombstones += 1;
                delta.tombstones += 1;
                continue;
            }

            let Some(rtype_str) = rtype.filter(|t| is_indexed_type(t)) else {
                if !rtype.is_some_and(is_known_other_type) {
                    let key = match rtype {
                        Some(s) => s.to_owned(),
                        None => format!("<{}>", json_type_name(rtype_val)),
                    };
                    bump_unknown(&mut counters, key);
                }
                continue;
            };

            if rec_map.get("isMeta").and_then(Value::as_bool) == Some(true)
                || rec_map.get("isCompactSummary").and_then(Value::as_bool) == Some(true)
            {
                counters.skipped_meta += 1;
                continue;
            }

            let Some(uuid) = rec_map
                .get("uuid")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                counters.missing_uuid += 1;
                continue;
            };

            let msg = rec_map.get("message").and_then(Value::as_object);
            let (texts, tools, names, noise) = extract_content(msg, &mut counters);
            if noise {
                counters.skipped_noise += 1;
            }
            let text = texts.join("\n");
            let is_sidechain_rec = rec_map
                .get("isSidechain")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if rtype_str == "user"
                && !text.is_empty()
                && !delta.titles.contains_key("first-user")
                && !is_sidechain_rec
                && tools.is_empty()
            {
                delta.titles.insert("first-user".to_owned(), text.clone());
            }

            delta.message_count += 1;
            if !text.is_empty() {
                delta.text_message_count += 1;
            }

            let role = msg
                .and_then(|m| m.get("role"))
                .and_then(Value::as_str)
                .unwrap_or(rtype_str);
            let mut tool_names_uniq: Vec<String> = names;
            tool_names_uniq.sort();
            tool_names_uniq.dedup();

            let tool_text = tools.join("\n");
            let doc = json!({
                "_id": doc_id_impl(req.session_key, uuid),
                "session_key": req.session_key,
                "session_id": req.session_id,
                "host": req.host,
                "cwd": cwd,
                "interactive": self.is_interactive(entrypoint.as_deref()),
                "uuid": uuid,
                "parent_uuid": rec_map.get("parentUuid").and_then(Value::as_str),
                "message_id": msg.and_then(|m| m.get("id")).and_then(Value::as_str),
                "role": role,
                "ts": ts,
                "is_sidechain": is_sidechain_rec || req.kind == "subagent",
                "agent_id": req.agent_id.or_else(|| rec_map.get("agentId").and_then(Value::as_str)),
                "text": if text.is_empty() { Value::Null } else { Value::String(text.clone()) },
                "tool_text": if tool_text.is_empty() { Value::Null } else { Value::String(tool_text) },
                "tool_names": tool_names_uniq,
                "embedding_status": if text.is_empty() { "none" } else { "pending" },
                "line_offset": req.start_offset + idx as u64,
                "redact_version": req.redact_version,
            });
            docs.push(doc);
        }

        delta.entrypoint_effective = entrypoint;
        ParseOutput {
            docs,
            delta,
            counters,
            codex_state: if codex_stream {
                Some(codex_index.state())
            } else {
                None
            },
        }
    }

    fn merge_session(
        &self,
        existing: Option<&Json>,
        delta: &SessionDelta,
        project_dir: &str,
    ) -> Json {
        let mut s = existing
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();

        if let Some(ref fc) = delta.first_cwd
            && !fc.is_empty()
            && !s
                .get("cwd")
                .and_then(Value::as_str)
                .is_some_and(|c| !c.is_empty())
        {
            s.insert("cwd".into(), Value::String(fc.clone()));
        }

        let mut cands: Vec<String> = s
            .get("cwd_candidates")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();

        if let Some(cur_cwd) = s.get("cwd").and_then(Value::as_str)
            && !cur_cwd.is_empty()
            && !cands.iter().any(|x| x == cur_cwd)
        {
            cands.insert(0, cur_cwd.to_owned());
        }
        for c in &delta.cwd_candidates {
            if !cands.iter().any(|x| x == c) {
                cands.push(c.clone());
            }
        }
        s.insert(
            "cwd_candidates".into(),
            Value::Array(cands.iter().cloned().map(Value::String).collect()),
        );

        let (rc, ok) = choose_resume_cwd_impl(&cands, project_dir);
        s.insert("resume_cwd".into(), rc.map_or(Value::Null, Value::String));
        s.insert(
            "resume_cwd_verified".into(),
            Value::Bool(ok && !project_dir.starts_with("agy-")),
        );

        if let Some(ref gb) = delta.git_branch
            && !gb.is_empty()
        {
            s.insert("git_branch".into(), Value::String(gb.clone()));
        }
        if let Some(ref cv) = delta.cc_version
            && !cv.is_empty()
        {
            s.insert("cc_version".into(), Value::String(cv.clone()));
        }

        if let Some(ref ep) = delta.entrypoint
            && !ep.is_empty()
            && !s
                .get("entrypoint")
                .and_then(Value::as_str)
                .is_some_and(|e| !e.is_empty())
        {
            s.insert("entrypoint".into(), Value::String(ep.clone()));
        }
        let ep_str = s.get("entrypoint").and_then(Value::as_str);
        s.insert(
            "interactive".into(),
            Value::Bool(self.is_interactive(ep_str)),
        );

        if let Some(ref sa) = delta.started_at
            && !sa.is_empty()
            && s.get("started_at")
                .and_then(Value::as_str)
                .filter(|x| !x.is_empty())
                .is_none_or(|cur| sa.as_str() < cur)
        {
            s.insert("started_at".into(), Value::String(sa.clone()));
        }
        if let Some(ref ua) = delta.updated_at
            && !ua.is_empty()
            && s.get("updated_at")
                .and_then(Value::as_str)
                .filter(|x| !x.is_empty())
                .is_none_or(|cur| ua.as_str() > cur)
        {
            s.insert("updated_at".into(), Value::String(ua.clone()));
        }

        let cur_prio = s
            .get("title_source")
            .and_then(Value::as_str)
            .map_or(0, title_priority);
        for src in ["custom-title", "ai-title", "summary", "first-user"] {
            let Some(t) = delta.titles.get(src).filter(|t| !t.is_empty()) else {
                continue;
            };
            let p = title_priority(src);
            if p > cur_prio || (p == cur_prio && src != "first-user") {
                s.insert("title".into(), Value::String(truncate_title(t)));
                s.insert("title_source".into(), Value::String(src.to_owned()));
            }
            break;
        }

        s.insert(
            "parser_version".into(),
            Value::String(PARSER_VERSION.into()),
        );
        Value::Object(s)
    }

    fn choose_resume_cwd(
        &self,
        cwd_candidates: &[String],
        project_dir: &str,
    ) -> (Option<String>, bool) {
        choose_resume_cwd_impl(cwd_candidates, project_dir)
    }

    fn encode_cwd(&self, cwd: &str) -> String {
        encode_cwd_impl(cwd)
    }

    fn doc_id(&self, session_key: &str, uuid: &str) -> String {
        doc_id_impl(session_key, uuid)
    }

    fn cap_bytes(&self, s: &str, n: usize) -> String {
        cap_bytes_impl(s, n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const SID: &str = "11111111-2222-3333-4444-555555555555";
    const SK: &str = "sk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const CWD: &str = "/home/dev/work/demo.repo";
    const NEW_CWD: &str = "/home/dev/moved/demo_repo";

    fn mk_rec(extra: Value) -> String {
        let mut base = json!({
            "sessionId": SID,
            "cwd": CWD,
            "version": "2.1.0",
            "gitBranch": "main",
            "entrypoint": "cli",
            "timestamp": "2026-10-01T10:00:00Z"
        });
        if let (Some(bm), Some(em)) = (base.as_object_mut(), extra.as_object()) {
            for (k, v) in em {
                bm.insert(k.clone(), v.clone());
            }
        }
        serde_json::to_string(&base).unwrap()
    }

    fn fixture() -> Vec<String> {
        let long = format!("{}{}{}", "H".repeat(2000), "MIDDLE", "T".repeat(2000));
        vec![
            mk_rec(
                json!({"type": "attachment", "uuid": "a0", "attachment": {"type": "hook", "content": "injected"}}),
            ),
            mk_rec(
                json!({"type": "user", "uuid": "u1", "timestamp": "2026-10-01T10:00:01Z",
                "message": {"role": "user", "content": "<system-reminder>ignore me</system-reminder>\n<command-name>/x</command-name>  Find the worktree bug"}}),
            ),
            mk_rec(
                json!({"type": "assistant", "uuid": "a1", "parentUuid": "u1", "timestamp": "2026-10-01T10:00:02Z",
                "message": {"role": "assistant", "id": "msg_1", "content": [
                    {"type": "thinking", "thinking": "private reasoning"},
                    {"type": "text", "text": "Looking at it."},
                    {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "git status", "description": "status", "timeout": 5}}
                ]}}),
            ),
            mk_rec(
                json!({"type": "user", "uuid": "u2", "parentUuid": "a1", "timestamp": "2026-10-01T10:00:03Z",
                "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": long}]}}),
            ),
            mk_rec(
                json!({"type": "assistant", "uuid": "a2", "timestamp": "2026-10-01T10:00:04Z",
                "message": {"role": "assistant", "id": "msg_1", "content": [
                    {"type": "tool_use", "id": "t2", "name": "Read", "input": {"file_path": "/x/y.py"}}
                ]}}),
            ),
            mk_rec(
                json!({"type": "user", "uuid": "u3", "timestamp": "2026-10-01T10:00:05Z",
                "message": {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "t2", "content": [{"type": "text", "text": "line one"}, {"type": "image", "source": {}}]}
                ]}}),
            ),
            mk_rec(
                json!({"type": "user", "uuid": "m1", "isMeta": true, "message": {"role": "user", "content": "meta"}}),
            ),
            mk_rec(
                json!({"type": "user", "uuid": "c1", "isCompactSummary": true, "message": {"role": "user", "content": "summary"}}),
            ),
            mk_rec(
                json!({"type": "assistant", "uuid": "a3", "timestamp": "2026-10-01T10:00:06Z",
                "message": {"role": "assistant", "content": [{"type": "hologram", "data": 1}, {"type": "text", "text": "done"}]}}),
            ),
            mk_rec(json!({"type": "ai-title", "aiTitle": "AI chosen title"})),
            mk_rec(json!({"type": "summary", "summary": "An old summary"})),
            mk_rec(json!({"type": "relocated", "relocatedCwd": NEW_CWD})),
            mk_rec(json!({"type": "mystery-record", "uuid": "z1"})),
            "not json at all".to_owned(),
            mk_rec(
                json!({"type": "user", "uuid": "u4", "gitBranch": "feature/x", "version": "2.1.9",
                "timestamp": "2026-10-01T10:00:07Z",
                "message": {"role": "user", "content": [{"type": "text", "text": "thanks"}]}}),
            ),
        ]
    }

    #[test]
    fn golden_claude_parse_and_merge() {
        let p = DefaultParser::new();
        let lines = fixture();
        let out = p.parse_lines(&ParseRequest {
            session_key: SK,
            kind: "main",
            lines: &lines,
            start_offset: 1000,
            host: "pro-dev",
            session_id: SID,
            agent_id: None,
            known_entrypoint: None,
            redact_version: "r1",
            known_cwd: None,
            source: Source::Claude,
            codex_state: None,
        });
        let by_uuid: BTreeMap<&str, &Value> = out
            .docs
            .iter()
            .map(|d| (d["uuid"].as_str().unwrap(), d))
            .collect();
        assert_eq!(
            by_uuid.keys().copied().collect::<Vec<_>>(),
            vec!["a1", "a2", "a3", "u1", "u2", "u3", "u4"]
        );
        assert_eq!(by_uuid["u1"]["text"], "Find the worktree bug");
        assert_eq!(out.counters.skipped_noise, 1);
        assert_eq!(by_uuid["a1"]["text"], "Looking at it.");
        assert_eq!(by_uuid["a1"]["tool_text"], "Bash git status status");
        assert_eq!(by_uuid["a1"]["tool_names"], json!(["Bash"]));
        assert_eq!(by_uuid["a2"]["tool_text"], "Read /x/y.py");
        assert_eq!(
            by_uuid["u2"]["tool_text"],
            format!("{}…{}", "H".repeat(1536), "T".repeat(512))
        );
        assert_eq!(by_uuid["u2"]["text"], Value::Null);
        assert_eq!(by_uuid["u2"]["embedding_status"], "none");
        assert_eq!(by_uuid["a1"]["embedding_status"], "pending");
        assert_eq!(by_uuid["a1"]["line_offset"], 1002);
        assert_eq!(by_uuid["u3"]["tool_text"], "line one");
        assert_eq!(out.counters.skipped_meta, 2);
        assert_eq!(out.counters.invalid_lines, 1);
        assert_eq!(out.counters.unknown_types.get("mystery-record"), Some(&1));
        assert_eq!(out.counters.unknown_types.get("block:hologram"), Some(&1));

        assert_eq!(out.delta.first_cwd.as_deref(), Some(CWD));
        assert_eq!(out.delta.cwd_candidates, vec![NEW_CWD]);
        assert_eq!(out.delta.git_branch.as_deref(), Some("feature/x"));
        assert_eq!(out.delta.cc_version.as_deref(), Some("2.1.9"));
        assert_eq!(out.delta.entrypoint.as_deref(), Some("cli"));
        assert_eq!(
            out.delta.started_at.as_deref(),
            Some("2026-10-01T10:00:00Z")
        );
        assert_eq!(
            out.delta.updated_at.as_deref(),
            Some("2026-10-01T10:00:07Z")
        );
        assert_eq!(out.delta.message_count, 7);
        assert_eq!(out.delta.text_message_count, 4);

        let merged = p.merge_session(None, &out.delta, &p.encode_cwd(NEW_CWD));
        assert_eq!(merged["title"], "AI chosen title");
        assert_eq!(merged["title_source"], "ai-title");
        assert_eq!(merged["resume_cwd"], NEW_CWD);
        assert_eq!(merged["resume_cwd_verified"], true);
        assert_eq!(merged["parser_version"], "p3");
    }

    #[test]
    fn agy_validation_and_parsing() {
        let p = DefaultParser::new();
        let text = "<system-reminder>visible user quotation</system-reminder>";
        let rows = vec![
            json!({
                "type": "agy-session", "format": "agy-text/1", "uuid": SID,
                "timestamp": "2026-11-29T09:00:00+09:00", "cwd": CWD,
                "cwd_candidates": [CWD, NEW_CWD], "entrypoint": "agy-unknown"
            })
            .to_string(),
            json!({
                "type": "user", "format": "agy-text/1", "uuid": format!("agy:{SID}:step:5"),
                "agy_step_idx": 5, "timestamp": "2026-11-29T09:01:00+09:00", "cwd": NEW_CWD,
                "entrypoint": "agy-unknown",
                "message": {"role": "user", "content": [{"type": "text", "text": text}]}
            })
            .to_string(),
        ];

        assert_eq!(p.validate_agy_segment(&rows, SID, 0, None, -1).unwrap(), 5);
        assert!(p.validate_source_records(&rows, Source::Agy).is_ok());
        assert_eq!(
            p.validate_source_records(&rows, Source::Claude)
                .unwrap_err(),
            AgyValidationError { lines: vec![0, 1] }
        );

        let parsed = p.parse_lines(&ParseRequest {
            session_key: SK,
            kind: "main",
            lines: &rows,
            start_offset: 0,
            host: "h",
            session_id: SID,
            agent_id: None,
            known_entrypoint: Some("cli"),
            redact_version: "r1",
            known_cwd: None,
            source: Source::Agy,
            codex_state: None,
        });
        assert_eq!(parsed.docs.len(), 1);
        assert_eq!(parsed.docs[0]["text"], text);
        assert_eq!(parsed.docs[0]["ts"], "2026-11-29T00:01:00Z");

        let sess = p.merge_session(None, &parsed.delta, &format!("agy-{SID}"));
        assert_eq!(sess["started_at"], "2026-11-29T00:00:00Z");
        assert_eq!(sess["cwd_candidates"], json!([CWD, NEW_CWD]));
        assert_eq!(sess["interactive"], false);
        assert_eq!(sess["resume_cwd_verified"], false);
    }

    #[test]
    fn codex_fork_boundary_split() {
        let p = DefaultParser::new();
        let codex_sid = "019aaaaa-1111-7111-8111-111111111111";
        let parent = "019bbbbb-1111-7111-8111-111111111111";
        let rows = [
            json!({"type": "session_meta", "timestamp": "2026-10-25T00:00:01Z", "ordinal": 0,
                   "payload": {"id": codex_sid, "cwd": CWD, "source": "cli", "forked_from_id": parent}}).to_string(),
            json!({"type": "session_meta", "timestamp": "2026-10-25T00:00:01Z", "ordinal": 1,
                   "payload": {"id": parent, "cwd": CWD, "source": "exec"}}).to_string(),
            json!({"type": "response_item", "timestamp": "2026-10-25T00:00:01Z", "ordinal": 2,
                   "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "parent question"}]}}).to_string(),
            json!({"type": "event_msg", "timestamp": "2026-10-25T00:00:01Z", "ordinal": 3,
                   "payload": {"type": "thread_settings_applied", "thread_id": codex_sid}}).to_string(),
            json!({"type": "response_item", "timestamp": "2026-10-25T00:00:02Z", "ordinal": 4,
                   "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "child question"}]}}).to_string(),
        ];

        for cut in 1..rows.len() {
            let first = p.parse_lines(&ParseRequest {
                session_key: SK,
                kind: "main",
                lines: &rows[..cut],
                start_offset: 0,
                host: "pro-dev",
                session_id: codex_sid,
                agent_id: None,
                known_entrypoint: None,
                redact_version: "r1",
                known_cwd: None,
                source: Source::Codex,
                codex_state: None,
            });
            let second = p.parse_lines(&ParseRequest {
                session_key: SK,
                kind: "main",
                lines: &rows[cut..],
                start_offset: 10_000,
                host: "pro-dev",
                session_id: codex_sid,
                agent_id: None,
                known_entrypoint: first.delta.entrypoint_effective.as_deref(),
                redact_version: "r1",
                known_cwd: Some(CWD),
                source: Source::Codex,
                codex_state: first.codex_state.as_ref(),
            });
            let texts: Vec<&str> = first
                .docs
                .iter()
                .chain(second.docs.iter())
                .filter_map(|d| d["text"].as_str())
                .collect();
            assert_eq!(texts, vec!["child question"], "cut={cut}");
        }
    }

    #[test]
    fn fullwidth_digit_timestamp_rejected_without_panic() {
        let p = DefaultParser::new();
        let rows = [json!({
            "type": "agy-session",
            "format": "agy-text/1",
            "uuid": SID,
            "timestamp": "２０２６-１１-２９T０９:００:００Z",
            "cwd": CWD,
            "cwd_candidates": [CWD],
            "entrypoint": "agy-unknown"
        })
        .to_string()];
        assert_eq!(
            p.validate_agy_segment(&rows, SID, 0, None, -1).unwrap_err(),
            AgyValidationError { lines: vec![0] }
        );
    }

    #[test]
    fn empty_timestamp_and_cwd_do_not_block_later_values() {
        let p = DefaultParser::new();
        let lines = [
            json!({"type": "user", "uuid": "u1", "timestamp": "", "cwd": "",
                   "message": {"role": "user", "content": "one"}})
            .to_string(),
            json!({"type": "user", "uuid": "u2", "timestamp": "2026-10-01T10:00:00Z",
                   "cwd": "/work/a", "message": {"role": "user", "content": "two"}})
            .to_string(),
        ];
        let out = p.parse_lines(&ParseRequest {
            session_key: SK,
            kind: "main",
            lines: &lines,
            start_offset: 0,
            host: "h",
            session_id: SID,
            agent_id: None,
            known_entrypoint: None,
            redact_version: "r1",
            known_cwd: None,
            source: Source::Claude,
            codex_state: None,
        });
        assert_eq!(
            out.delta.started_at.as_deref(),
            Some("2026-10-01T10:00:00Z")
        );
        assert_eq!(out.delta.first_cwd.as_deref(), Some("/work/a"));
        assert_eq!(out.docs[0]["ts"], "");
        assert_eq!(out.docs[0]["cwd"], "");
    }
}
