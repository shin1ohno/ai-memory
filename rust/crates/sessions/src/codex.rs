//! Codex rollout normalization (`session_codex.py`).
//!
//! Owner: `S-B1` (implements [`crate::seam::CodexNormalizer`] and [`crate::seam::CodexIndex`]).

use aws_lc_rs::digest::{SHA256, digest};
use serde_json::{Map, Value, json};

use crate::seam::{CodexIndex, CodexNormalizer, Json};

pub const INTERACTIVE: &[&str] = &[
    "codex-cli",
    "codex-vscode",
    "codex-appServer",
    "codex-unknown",
];

#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultCodexNormalizer;

impl DefaultCodexNormalizer {
    pub fn new() -> Self {
        Self
    }
}

#[derive(Clone, Debug)]
pub struct DefaultCodexIndex {
    session_id: String,
    state: Map<String, Value>,
}

fn is_truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(m)) => !m.is_empty(),
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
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

impl CodexIndex for DefaultCodexIndex {
    fn accept(&mut self, rec: &Json) -> bool {
        let ordinal = non_neg_int(rec.get("ordinal")).unwrap_or_else(|| {
            self.state
                .get("next_ordinal")
                .and_then(Value::as_i64)
                .unwrap_or(0)
        });
        self.state
            .insert("next_ordinal".into(), json!(ordinal.saturating_add(1)));

        let kind = rec.get("type").and_then(Value::as_str);
        let payload = rec.get("payload");

        if kind == Some("session_meta") {
            let Some(p) = payload.and_then(Value::as_object) else {
                return false;
            };
            if p.get("id").and_then(Value::as_str) != Some(self.session_id.as_str())
                || is_truthy(self.state.get("header_seen"))
            {
                return false;
            }
            self.state.insert("header_seen".into(), json!(true));
            self.state
                .insert("forked".into(), json!(is_truthy(p.get("forked_from_id"))));
            let start_val = if let Some(v) = p.get("ccs_index_start_ordinal") {
                Some(v)
            } else {
                p.get("subagent_history_start_ordinal")
            };
            if let Some(start) = non_neg_int(start_val) {
                self.state.insert("start_ordinal".into(), json!(start));
            }
            return true;
        }

        if kind == Some("session-search-tombstone") {
            return true;
        }

        if let Some(start) = self.state.get("start_ordinal").and_then(Value::as_i64) {
            return ordinal >= start;
        }

        if is_truthy(self.state.get("forked")) && !is_truthy(self.state.get("own_started")) {
            if kind == Some("event_msg")
                && let Some(p) = payload.and_then(Value::as_object)
                && p.get("type").and_then(Value::as_str) == Some("thread_settings_applied")
                && p.get("thread_id").and_then(Value::as_str) == Some(self.session_id.as_str())
            {
                self.state.insert("own_started".into(), json!(true));
            } else {
                return false;
            }
        }

        true
    }

    fn state(&self) -> Json {
        Value::Object(self.state.clone())
    }
}

fn format_py_number(n: &serde_json::Number) -> String {
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    if let Some(u) = n.as_u64() {
        return u.to_string();
    }
    let Some(f) = n.as_f64() else {
        return n.to_string();
    };
    if f == 0.0 {
        return if f.is_sign_negative() {
            "-0.0".to_owned()
        } else {
            "0.0".to_owned()
        };
    }
    let abs = f.abs();
    if (1e-4..1e16).contains(&abs) {
        let mut s = f.to_string();
        if !s.contains('.') {
            s.push_str(".0");
        }
        return s;
    }
    // Scientific notation matching Python float repr: e+XX / e-XX (at least 2 digits)
    let sign = if f.is_sign_negative() { "-" } else { "" };
    let abs_s = abs.to_string();
    let (digits, exp): (String, i32) = if let Some((mant, exp_s)) = abs_s.split_once('e') {
        let e: i32 = exp_s.parse().unwrap_or(0);
        let dot_pos = mant.find('.').unwrap_or(mant.len());
        let d: String = mant.chars().filter(|c| *c != '.').collect();
        let trimmed = d.trim_end_matches('0').to_owned();
        (trimmed, e + dot_pos as i32 - 1)
    } else if let Some(frac) = abs_s.strip_prefix("0.") {
        let zeros = frac.bytes().take_while(|b| *b == b'0').count();
        let rest = frac[zeros..].trim_end_matches('0').to_owned();
        (rest, -(zeros as i32 + 1))
    } else {
        let (int_p, frac_p) = abs_s.split_once('.').unwrap_or((&abs_s, ""));
        let exp = int_p.len() as i32 - 1;
        let combined = format!("{int_p}{frac_p}");
        (combined.trim_end_matches('0').to_owned(), exp)
    };
    let mut chars = digits.chars();
    let first = chars.next().unwrap_or('0');
    let rest: String = chars.collect();
    let exp_str = if exp >= 0 {
        format!("+{exp:02}")
    } else {
        format!("-{:02}", -exp)
    };
    if rest.is_empty() {
        format!("{sign}{first}e{exp_str}")
    } else {
        format!("{sign}{first}.{rest}e{exp_str}")
    }
}

/// Format JSON with Python's default separators (`", "` and `": "`).
/// When `sort_keys` is true, object keys are sorted explicitly so the output
/// matches Python's `sort_keys=True` even when `serde_json/preserve_order` is enabled.
fn python_json_dumps(v: &Value, sort_keys: bool) -> String {
    match v {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_owned(),
        Value::Number(n) => format_py_number(n),
        Value::String(s) => serde_json::to_string(s).unwrap(),
        Value::Array(arr) => {
            let mut out = String::from("[");
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                out.push_str(&python_json_dumps(item, sort_keys));
            }
            out.push(']');
            out
        }
        Value::Object(map) => {
            let mut out = String::from("{");
            if sort_keys {
                let mut entries: Vec<(&String, &Value)> = map.iter().collect();
                entries.sort_by_key(|(a, _)| *a);
                for (i, (k, val)) in entries.into_iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(&serde_json::to_string(k).unwrap());
                    out.push_str(": ");
                    out.push_str(&python_json_dumps(val, sort_keys));
                }
            } else {
                for (i, (k, val)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(&serde_json::to_string(k).unwrap());
                    out.push_str(": ");
                    out.push_str(&python_json_dumps(val, sort_keys));
                }
            }
            out.push('}');
            out
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d = digest(&SHA256, bytes);
    let mut out = String::with_capacity(64);
    for b in d.as_ref() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

impl CodexNormalizer for DefaultCodexNormalizer {
    type Index = DefaultCodexIndex;

    fn interactive_entrypoints(&self) -> &'static [&'static str] {
        INTERACTIVE
    }

    fn is_codex(&self, entrypoint: Option<&str>) -> bool {
        entrypoint.is_some_and(|e| e.starts_with("codex-"))
    }

    fn text_content(&self, content: &Json) -> String {
        match content {
            Value::String(s) => s.clone(),
            Value::Array(arr) => {
                let mut parts = Vec::new();
                for b in arr {
                    if let Some(obj) = b.as_object()
                        && matches!(
                            obj.get("type").and_then(Value::as_str),
                            Some("input_text" | "output_text" | "text")
                        )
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

    fn new_index(&self, session_id: &str, saved: Option<&Json>) -> Self::Index {
        let state = saved
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        DefaultCodexIndex {
            session_id: session_id.to_owned(),
            state,
        }
    }

    fn normalize(
        &self,
        rec: &Json,
        position: u64,
        entrypoint: Option<&str>,
        cwd: Option<&str>,
    ) -> Json {
        let kind = rec.get("type").and_then(Value::as_str);
        if kind == Some("session-search-tombstone") {
            return rec.clone();
        }
        let ts = rec.get("timestamp").cloned().unwrap_or(Value::Null);
        let Some(payload) = rec.get("payload").and_then(Value::as_object) else {
            return json!({"type": "system", "timestamp": ts});
        };

        let mut base = Map::new();
        base.insert("type".into(), json!("system"));
        base.insert("timestamp".into(), ts);
        base.insert(
            "cwd".into(),
            cwd.map_or(Value::Null, |s| Value::String(s.to_owned())),
        );
        base.insert(
            "entrypoint".into(),
            entrypoint.map_or(Value::Null, |s| Value::String(s.to_owned())),
        );

        if kind == Some("session_meta") {
            let source = match payload.get("source") {
                Some(Value::Object(m))
                    if m.contains_key("subagent") || m.contains_key("subAgent") =>
                {
                    "subagent"
                }
                Some(Value::String(s))
                    if matches!(s.as_str(), "cli" | "vscode" | "appServer" | "exec") =>
                {
                    s.as_str()
                }
                _ => "unknown",
            };
            let git_branch = payload
                .get("git")
                .and_then(Value::as_object)
                .and_then(|g| g.get("branch"))
                .cloned()
                .unwrap_or(Value::Null);
            base.insert(
                "cwd".into(),
                payload.get("cwd").cloned().unwrap_or(Value::Null),
            );
            base.insert("entrypoint".into(), json!(format!("codex-{source}")));
            base.insert(
                "version".into(),
                payload.get("cli_version").cloned().unwrap_or(Value::Null),
            );
            base.insert("gitBranch".into(), git_branch);
            return Value::Object(base);
        }

        if kind == Some("turn_context") {
            let new_cwd = match payload.get("cwd") {
                Some(v) if is_truthy(Some(v)) => v.clone(),
                _ => cwd.map_or(Value::Null, |s| Value::String(s.to_owned())),
            };
            base.insert("cwd".into(), new_cwd);
            return Value::Object(base);
        }

        if kind != Some("response_item") {
            return Value::Object(base);
        }

        let typ = payload.get("type").and_then(Value::as_str);
        let role_opt = payload.get("role").and_then(Value::as_str);

        let (role, content) = match typ {
            Some("message") if matches!(role_opt, Some("user" | "assistant")) => {
                if payload.get("channel").and_then(Value::as_str) == Some("analysis") {
                    return Value::Object(base);
                }
                let text = self.text_content(payload.get("content").unwrap_or(&Value::Null));
                let trimmed = text.trim_start();
                if trimmed.starts_with("# AGENTS.md instructions")
                    || trimmed.starts_with("<environment_context>")
                {
                    return Value::Object(base);
                }
                (role_opt.unwrap(), json!([{"type": "text", "text": text}]))
            }
            Some("function_call" | "custom_tool_call") => {
                let raw_args = if typ == Some("function_call") {
                    payload.get("arguments")
                } else {
                    payload.get("input")
                };
                let args = match raw_args {
                    Some(Value::String(s)) => s.clone(),
                    Some(v) => python_json_dumps(v, false),
                    None => "null".to_owned(),
                };
                let name = match payload.get("name") {
                    Some(Value::String(s)) if !s.is_empty() => s.as_str(),
                    _ => typ.unwrap(),
                };
                (
                    "assistant",
                    json!([{"type": "tool_use", "name": name, "input": {"command": args}}]),
                )
            }
            Some("function_call_output" | "custom_tool_call_output") => {
                let output = match payload.get("output") {
                    Some(Value::String(s)) => s.clone(),
                    Some(v) => python_json_dumps(v, false),
                    None => "null".to_owned(),
                };
                ("user", json!([{"type": "tool_result", "content": output}]))
            }
            _ => return Value::Object(base),
        };

        let uid = match payload.get("id") {
            Some(Value::String(s)) if !s.is_empty() => s.clone(),
            _ => {
                let dumped = python_json_dumps(rec, true);
                sha256_hex(format!("{position}{dumped}").as_bytes())
            }
        };

        base.insert("type".into(), json!(role));
        base.insert("uuid".into(), json!(format!("codex-{uid}")));
        base.insert(
            "message".into(),
            json!({"role": role, "id": uid, "content": content}),
        );
        Value::Object(base)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn project_codex(rec: &Value) -> Value {
        let mut out = Map::new();
        for k in [
            "type",
            "cwd",
            "entrypoint",
            "timestamp",
            "gitBranch",
            "version",
        ] {
            if let Some(v) = rec.get(k) {
                out.insert(k.into(), v.clone());
            }
        }
        if let Some(msg) = rec.get("message")
            && let Some(content) = msg.get("content")
        {
            out.insert("message".into(), json!({"content": content}));
        }
        Value::Object(out)
    }

    #[test]
    fn conformance_session_codex_v1() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../memory-mcp/conformance/session_codex_v1.jsonl"
        );
        let data = fs::read_to_string(path).expect("read codex conformance file");
        let mut lines = data.lines();
        let header: Value = serde_json::from_str(lines.next().expect("header")).unwrap();
        assert_eq!(header["format"], "ccs-codex-conformance/1");

        let norm = DefaultCodexNormalizer::new();
        let mut checked = 0usize;
        for (idx, line) in lines.enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let row: Value = serde_json::from_str(line).unwrap();
            let id = row["id"].as_str().unwrap_or("?");
            let op = row["op"].as_str().unwrap();
            let input = &row["input"];
            let expect = &row["expect"];
            let kwargs = row.get("kwargs").and_then(Value::as_object);

            match op {
                "normalize" => {
                    let position = kwargs
                        .and_then(|k| k.get("position"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let entrypoint = kwargs
                        .and_then(|k| k.get("entrypoint"))
                        .and_then(Value::as_str);
                    let cwd = kwargs.and_then(|k| k.get("cwd")).and_then(Value::as_str);
                    let got = project_codex(&norm.normalize(input, position, entrypoint, cwd));
                    assert_eq!(&got, expect, "line {idx} ({id}) normalize mismatch");
                    checked += 1;
                }
                "index_sequence" => {
                    let sid = input["session_id"].as_str().unwrap();
                    let saved = input.get("saved").filter(|v| !v.is_null());
                    let mut state = norm.new_index(sid, saved);
                    let mut steps = Vec::new();
                    for rec in input["records"].as_array().unwrap() {
                        let accepted = state.accept(rec);
                        let cur_state = state.state();
                        steps.push(json!({"accept": accepted, "state": cur_state}));
                        state = norm.new_index(sid, Some(&cur_state));
                    }
                    assert_eq!(
                        Value::Array(steps),
                        *expect,
                        "line {idx} ({id}) index_sequence mismatch"
                    );
                    checked += 1;
                }
                other => panic!("unexpected op {other}"),
            }
        }
        assert_eq!(checked, 154);
    }

    #[test]
    fn uid_hash_matches_python_with_unsorted_non_ascii_and_floats() {
        let norm = DefaultCodexNormalizer::new();
        let rec: Value = serde_json::from_str(
            r#"{
                "type": "response_item",
                "timestamp": "2026-10-25T00:00:01Z",
                "payload": {
                    "type": "function_call",
                    "name": "tool_x",
                    "arguments": {"z_日本語": 1e-5, "a": -0.0, "b": 1.2345678901234567}
                }
            }"#,
        )
        .unwrap();
        let out = norm.normalize(&rec, 7, Some("codex-cli"), Some("/work"));
        assert_eq!(
            out["uuid"],
            "codex-287400f374db0b599407fc2d5ed8958dee55e6eff10953a67c043701d6b09efe"
        );
        assert_eq!(
            out["message"]["content"][0]["input"]["command"],
            r#"{"z_日本語": 1e-05, "a": -0.0, "b": 1.2345678901234567}"#
        );

        let mut idx = norm.new_index("sid", None);
        assert!(idx.accept(&json!({"type": "response_item", "ordinal": i64::MAX})));
        assert_eq!(idx.state()["next_ordinal"], i64::MAX);
    }
}
