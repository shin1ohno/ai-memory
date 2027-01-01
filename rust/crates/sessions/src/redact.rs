//! Session secret redaction, rulesets `r1` and `r2` (`session_redact.py`).
//!
//! Owner: `S-B1` (implements [`crate::seam::Redactor`]).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::LazyLock;

use aws_lc_rs::hmac::{HMAC_SHA256, Key, sign};
use regex::{Captures, Regex};
use serde_json::{Map, Value};

use crate::seam::{
    Aborted, HmacKey, Json, KindCounts, REDACT_MAX_RECORD_CHARS, REDACT_MAX_VALUE_CHARS,
    RedactError, Redactor,
};

/// What a client declares and older sessions are re-masked to.
pub const RULESET_VERSION: &str = "r2";
pub const MAX_KEY_NAME_CHARS: usize = 128;
pub const OVERSIZE: &str = "[REDACTED:oversize]";
const CFG_MIN_LEN: usize = 8;
const MAX_PASSES: usize = 8;
const DETECT_KEY: &[u8] = b"detect-only";

static PLACEHOLDER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[REDACTED:[a-z0-9-]+(?::[0-9a-f]{8})?\]").unwrap());

/// The rulesets differ in the word boundary only (`_BOUNDARY` in `session_redact.py`): `r1`
/// has Python's Unicode `\b`, so it misses a token directly beside a letter that is not
/// ASCII; `r2` takes the ASCII boundary too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ruleset {
    R1,
    R2,
}

impl Ruleset {
    fn named(version: &str) -> Option<Self> {
        match version {
            "r1" => Some(Self::R1),
            "r2" => Some(Self::R2),
            _ => None,
        }
    }

    fn of(version: &str) -> Result<Self, RedactError> {
        Self::named(version).ok_or_else(|| RedactError::UnsupportedVersion(version.to_owned()))
    }

    fn rules(self) -> &'static BoundedRules {
        static R1: LazyLock<BoundedRules> = LazyLock::new(|| BoundedRules::new(r"[^\p{L}\p{N}_]"));
        static R2: LazyLock<BoundedRules> = LazyLock::new(|| BoundedRules::new("[^A-Za-z0-9_]"));
        match self {
            Self::R1 => &R1,
            Self::R2 => &R2,
        }
    }

    fn is_boundary(self, left: Option<char>, right: Option<char>) -> bool {
        let edge = |word: fn(char) -> bool| left.is_some_and(word) != right.is_some_and(word);
        edge(is_py_word_char) || (self == Self::R2 && edge(is_ascii_word_char))
    }
}

/// The rules that begin at a word boundary. Every one begins with an ASCII letter, so the
/// boundary is what may stand before it.
struct BoundedRules {
    /// Kind, pattern, and whether the token must also end at a boundary.
    tagged: Vec<(&'static str, Regex, bool)>,
    bearer: Regex,
}

impl BoundedRules {
    fn new(before: &str) -> Self {
        let rule =
            |body: &str| Regex::new(&format!(r"(?:^|(?P<pre>{before}))(?P<body>{body})")).unwrap();
        Self {
            tagged: vec![
                ("aws-key", rule(r"(?:AKIA|ASIA)[A-Z0-9]{16}"), true),
                (
                    "github-token",
                    rule(r"gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}"),
                    true,
                ),
                ("anthropic-key", rule(r"sk-ant-[A-Za-z0-9_-]{20,}"), false),
                ("openai-key", rule(r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}"), false),
                ("slack-token", rule(r"xox[abprs]-[A-Za-z0-9-]{10,}"), false),
                ("google-api-key", rule(r"AIza[0-9A-Za-z_-]{35}"), true),
                ("gitlab-token", rule(r"glpat-[A-Za-z0-9_-]{20,}"), false),
            ],
            // (?-i): case folding would count ſ and the Kelvin sign as ASCII letters.
            bearer: Regex::new(&format!(
                r#"(?i)(?:^|(?P<pre>(?-i:{before})))(?P<body>(?P<g1>author[i\u{{0130}}\u{{0131}}]zat[i\u{{0130}}\u{{0131}}]on["']?[ \t]{{0,16}}[:=][ \t]{{0,16}}["']?bearer[ \t]+)(?P<g2>[^\s\x1c-\x1f"']{{16,}}))"#
            ))
            .unwrap(),
        }
    }
}

static JWT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:^|(?P<pre>[^A-Za-z0-9_-]))(?P<body>eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})",
    )
    .unwrap()
});

static PRIVATE_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY(?: BLOCK)?-----(?:[\s\S]*?-----END [A-Z ]{0,40}PRIVATE KEY(?: BLOCK)?-----|[\s\S]*\z)",
    )
    .unwrap()
});

// Hand-written negative lookbehind `(?<![a-z0-9+.-])` (case-insensitive)
static URL_CRED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)([a-z\u{0130}\u{0131}][a-z0-9+.\-\u{0130}\u{0131}]{0,31}://[^\s\x1c-\x1f/:@]+:)([^\s\x1c-\x1f/@]+)(@)")
        .unwrap()
});

const CFG_KEY_PAT: &str = r"[A-Za-z0-9_.\-\u{0130}\u{0131}]{0,40}(?:secret|token|passw(?:or)?d|ap[i\u{0130}\u{0131}][_-]?key|credent[i\u{0130}\u{0131}]al|pr[i\u{0130}\u{0131}]vate)[A-Za-z0-9_.\-\u{0130}\u{0131}]{0,40}";

static CFG_KEY_FULL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"(?i)\A(?:{CFG_KEY_PAT})\z")).unwrap());

static CFG_JSON_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?i)("{CFG_KEY_PAT}"[ \t]{{0,16}}:[ \t]{{0,16}}")((?:[^"\\]|\\.)*)(")"#
    ))
    .unwrap()
});

static CFG_KV_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?i)(?:^|(?P<pre>[^A-Za-z0-9_.\-\u{{0130}}\u{{0131}}]))(?P<body>(?P<g1>{CFG_KEY_PAT}["']?[ \t]{{0,16}}[:=][ \t]{{0,16}}["']?)(?P<g2>[^\s\x1c-\x1f"'`,;&]+))"#
    ))
    .unwrap()
});

static ANCHOR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"-----BEGIN|AKIA|ASIA|gh[pousr]_|github_pat_|sk-|xox[abprs]-|AIza|glpat-|eyJ|://|(?i:author[i\u{0130}\u{0131}]zat[i\u{0130}\u{0131}]on|secret|token|passw|ap[i\u{0130}\u{0131}][_-]?key|credent[i\u{0130}\u{0131}]al|pr[i\u{0130}\u{0131}]vate)",
    )
    .unwrap()
});

/// Redactor of every supported ruleset.
#[derive(Clone, Copy, Debug, Default)]
pub struct RulesetRedactor;

impl RulesetRedactor {
    pub fn new() -> Self {
        Self
    }
}

#[inline]
fn is_url_scheme_char(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '+' | '.' | '-' | '\u{0130}' | '\u{0131}' | '\u{017f}' | '\u{212a}'
        )
}

#[inline]
fn char_count(s: &str) -> usize {
    if s.is_ascii() {
        s.len()
    } else {
        s.chars().count()
    }
}

fn is_value_placeholder(value: &str) -> bool {
    let v = value.trim();
    if v.starts_with("${")
        || v.starts_with('<')
        || v.starts_with("***")
        || v.starts_with("[REDACTED")
    {
        return true;
    }
    // Case-insensitive "xxx" prefix on char boundary
    let mut chars = v.chars();
    matches!(
        (chars.next(), chars.next(), chars.next()),
        (Some(a), Some(b), Some(c))
            if a.eq_ignore_ascii_case(&'x')
                && b.eq_ignore_ascii_case(&'x')
                && c.eq_ignore_ascii_case(&'x')
    )
}

fn cfg_value_maskable(value: &str) -> bool {
    char_count(value) >= CFG_MIN_LEN && !is_value_placeholder(value)
}

fn hmac_tag(key: &[u8], value: &str) -> String {
    let signing_key = Key::new(HMAC_SHA256, key);
    let sig = sign(&signing_key, value.as_bytes());
    let bytes = sig.as_ref();
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    )
}

fn bump(counts: &mut KindCounts, kind: &str) {
    if let Some(c) = counts.get_mut(kind) {
        *c += 1;
    } else {
        counts.insert(kind.to_owned(), 1);
    }
}

fn outside_placeholders<F>(text: &str, mut f: F) -> String
where
    F: FnMut(&str, &mut String),
{
    let mut out = String::with_capacity(text.len());
    let mut pos = 0;
    for m in PLACEHOLDER_RE.find_iter(text) {
        if m.start() > pos {
            f(&text[pos..m.start()], &mut out);
        }
        out.push_str(m.as_str());
        pos = m.end();
    }
    if pos < text.len() {
        f(&text[pos..], &mut out);
    }
    out
}

#[inline]
fn is_ascii_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

#[inline]
fn is_py_word_char(c: char) -> bool {
    if c.is_ascii() {
        is_ascii_word_char(c)
    } else {
        static NON_ASCII_PY_WORD: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\A[\p{L}\p{N}]\z").unwrap());
        let mut buf = [0u8; 4];
        NON_ASCII_PY_WORD.is_match(c.encode_utf8(&mut buf))
    }
}

/// `end` is the ruleset whose boundary the token must end at, if it must.
fn apply_prefixed_rule<F>(text: &str, regex: &Regex, end: Option<Ruleset>, mut repl: F) -> String
where
    F: FnMut(&Captures<'_>, &str, &mut String) -> bool,
{
    outside_placeholders(text, |segment, out| {
        let mut last = 0;
        let mut search_pos = 0;
        while search_pos <= segment.len() {
            let Some(caps) = regex.captures_at(segment, search_pos) else {
                break;
            };
            let full = caps.get(0).unwrap();
            let body = caps.name("body").unwrap();
            if let Some(ruleset) = end {
                let left = body.as_str().chars().next_back();
                let right = segment[body.end()..].chars().next();
                if !ruleset.is_boundary(left, right) {
                    let step = body.as_str().chars().next().map_or(1, char::len_utf8);
                    search_pos = body.start() + step;
                    continue;
                }
            }
            out.push_str(&segment[last..full.start()]);
            if let Some(pre) = caps.name("pre") {
                out.push_str(pre.as_str());
            }
            if !repl(&caps, body.as_str(), out) {
                out.push_str(body.as_str());
            }
            last = full.end();
            search_pos = full.end();
            if full.start() == full.end() {
                if search_pos >= segment.len() {
                    break;
                }
                search_pos += segment[search_pos..]
                    .chars()
                    .next()
                    .map_or(1, char::len_utf8);
            }
        }
        out.push_str(&segment[last..]);
    })
}

fn apply_simple_rule<F>(text: &str, regex: &Regex, mut repl: F) -> String
where
    F: FnMut(&Captures<'_>, &mut String),
{
    outside_placeholders(text, |segment, out| {
        let mut last = 0;
        for caps in regex.captures_iter(segment) {
            let m = caps.get(0).unwrap();
            out.push_str(&segment[last..m.start()]);
            repl(&caps, out);
            last = m.end();
        }
        out.push_str(&segment[last..]);
    })
}

/// Skip past a contiguous run of `is_forbidden` chars starting at `start`,
/// returning the next UTF-8 char boundary after the first non-forbidden char.
fn next_search_pos_after_lookbehind(
    segment: &str,
    start: usize,
    is_forbidden: fn(char) -> bool,
) -> usize {
    for (rel, ch) in segment[start..].char_indices() {
        if !is_forbidden(ch) {
            return start + rel + ch.len_utf8();
        }
    }
    segment.len()
}

fn apply_lookbehind_rule<F>(
    text: &str,
    regex: &Regex,
    is_forbidden_prev: fn(char) -> bool,
    mut repl: F,
) -> String
where
    F: FnMut(&Captures<'_>, &mut String) -> bool,
{
    outside_placeholders(text, |segment, out| {
        let mut last = 0;
        let mut search_pos = 0;
        while search_pos <= segment.len() {
            let Some(caps) = regex.captures_at(segment, search_pos) else {
                break;
            };
            let m = caps.get(0).unwrap();
            if segment[..m.start()]
                .chars()
                .next_back()
                .is_some_and(is_forbidden_prev)
            {
                search_pos =
                    next_search_pos_after_lookbehind(segment, m.start(), is_forbidden_prev);
                continue;
            }
            out.push_str(&segment[last..m.start()]);
            let replaced = repl(&caps, out);
            if !replaced {
                out.push_str(m.as_str());
            }
            last = m.end();
            search_pos = m.end();
            if m.start() == m.end() {
                if search_pos >= segment.len() {
                    break;
                }
                let ch_len = segment[search_pos..]
                    .chars()
                    .next()
                    .map_or(1, char::len_utf8);
                search_pos += ch_len;
            }
        }
        out.push_str(&segment[last..]);
    })
}

fn one_pass(text: &str, key: &[u8], counts: &mut KindCounts, ruleset: Ruleset) -> String {
    let mut cur = apply_simple_rule(text, &PRIVATE_KEY_RE, |_, out| {
        bump(counts, "private-key");
        out.push_str("[REDACTED:private-key]");
    });

    for &(kind, ref regex, ends) in &ruleset.rules().tagged {
        cur = apply_prefixed_rule(&cur, regex, ends.then_some(ruleset), |_, body, out| {
            bump(counts, kind);
            out.push_str("[REDACTED:");
            out.push_str(kind);
            out.push(':');
            out.push_str(&hmac_tag(key, body));
            out.push(']');
            true
        });
    }

    cur = apply_prefixed_rule(&cur, &JWT_RE, None, |_, body, out| {
        bump(counts, "jwt");
        out.push_str("[REDACTED:jwt:");
        out.push_str(&hmac_tag(key, body));
        out.push(']');
        true
    });

    cur = apply_prefixed_rule(&cur, &ruleset.rules().bearer, None, |caps, _, out| {
        bump(counts, "bearer");
        out.push_str(caps.name("g1").unwrap().as_str());
        out.push_str("[REDACTED:bearer]");
        true
    });

    cur = apply_lookbehind_rule(&cur, &URL_CRED_RE, is_url_scheme_char, |caps, out| {
        bump(counts, "url-credential");
        out.push_str(caps.get(1).unwrap().as_str());
        out.push_str("[REDACTED:url-credential]");
        out.push_str(caps.get(3).unwrap().as_str());
        true
    });

    cur = apply_simple_rule(&cur, &CFG_JSON_RE, |caps, out| {
        let val = caps.get(2).unwrap().as_str();
        if !cfg_value_maskable(val) {
            out.push_str(caps.get(0).unwrap().as_str());
            return;
        }
        bump(counts, "config-secret");
        out.push_str(caps.get(1).unwrap().as_str());
        out.push_str("[REDACTED:config-secret]");
        out.push_str(caps.get(3).unwrap().as_str());
    });

    cur = apply_prefixed_rule(&cur, &CFG_KV_RE, None, |caps, _, out| {
        let val = caps.name("g2").unwrap().as_str();
        if !cfg_value_maskable(val) {
            return false;
        }
        bump(counts, "config-secret");
        out.push_str(caps.name("g1").unwrap().as_str());
        out.push_str("[REDACTED:config-secret]");
        true
    });

    cur
}

fn mask_text(
    text: &str,
    key: &[u8],
    counts: &mut KindCounts,
    ruleset: Ruleset,
    max_chars: usize,
) -> String {
    if char_count(text) > max_chars {
        bump(counts, "oversize");
        return OVERSIZE.to_owned();
    }
    if !ANCHOR_RE.is_match(text) {
        return text.to_owned();
    }
    let mut cur = text.to_owned();
    for _ in 0..MAX_PASSES {
        let next = one_pass(&cur, key, counts, ruleset);
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

fn dict_key_secret(name: Option<&str>, value: &str) -> bool {
    let Some(name) = name else {
        return false;
    };
    char_count(name) <= MAX_KEY_NAME_CHARS
        && CFG_KEY_FULL_RE.is_match(name)
        && cfg_value_maskable(value)
}

struct Budget {
    used: usize,
}

impl Budget {
    fn new() -> Self {
        Self { used: 0 }
    }

    fn take(&mut self, n: usize) -> bool {
        self.used = self.used.saturating_add(n);
        self.used <= REDACT_MAX_RECORD_CHARS
    }
}

enum WalkNode<'a> {
    Root(&'a Value),
    ObjField {
        orig_key: &'a str,
        val: &'a Value,
        parent_idx: usize,
        new_key: String,
    },
    ArrElem {
        val: &'a Value,
        parent_idx: usize,
        elem_idx: usize,
    },
}

enum Container {
    Root(Option<Value>),
    Obj(Map<String, Value>),
    Arr(Vec<Value>),
}

fn scan_text_with_budget(
    value: &str,
    key: &[u8],
    counts: &mut KindCounts,
    ruleset: Ruleset,
    budget: &mut Budget,
    check: &mut Option<&mut dyn FnMut() -> Result<(), Aborted>>,
) -> Result<String, RedactError> {
    if let Some(cb) = check.as_deref_mut() {
        cb().map_err(|_| RedactError::Aborted)?;
    }
    if !budget.take(char_count(value)) {
        bump(counts, "oversize");
        return Ok(OVERSIZE.to_owned());
    }
    Ok(mask_text(
        value,
        key,
        counts,
        ruleset,
        REDACT_MAX_VALUE_CHARS,
    ))
}

/// Iterative deep copy matching Python `_walk` traversal order (LIFO stack).
fn record_pass(
    record: &Value,
    key: &[u8],
    counts: &mut KindCounts,
    ruleset: Ruleset,
    mut check: Option<&mut dyn FnMut() -> Result<(), Aborted>>,
) -> Result<Value, RedactError> {
    let mut budget = Budget::new();

    let mut containers: Vec<Container> = vec![Container::Root(None)];
    // Parent link for each container (except root at 0): (parent_container_idx, key_or_idx)
    enum Attach {
        Obj(usize, String),
        Arr(usize, usize),
    }
    let mut attaches: Vec<Option<Attach>> = vec![None];
    let mut stack: Vec<WalkNode<'_>> = vec![WalkNode::Root(record)];

    while let Some(node) = stack.pop() {
        let (val, orig_key, attach) = match node {
            WalkNode::Root(v) => (v, None, None),
            WalkNode::ObjField {
                orig_key,
                val,
                parent_idx,
                new_key,
            } => (val, Some(orig_key), Some(Attach::Obj(parent_idx, new_key))),
            WalkNode::ArrElem {
                val,
                parent_idx,
                elem_idx,
            } => (val, None, Some(Attach::Arr(parent_idx, elem_idx))),
        };

        let produced = match val {
            Value::String(s) => {
                let masked = if dict_key_secret(orig_key, s) {
                    budget.take(char_count(s));
                    bump(counts, "config-secret");
                    "[REDACTED:config-secret]".to_owned()
                } else {
                    scan_text_with_budget(s, key, counts, ruleset, &mut budget, &mut check)?
                };
                Value::String(masked)
            }
            Value::Object(map) => {
                let idx = containers.len();
                let mut obj_map = Map::new();
                attaches.push(attach);
                let mut keys_seen = std::collections::HashSet::with_capacity(map.len());
                for (ok, ov) in map.iter() {
                    let mut nk =
                        scan_text_with_budget(ok, key, counts, ruleset, &mut budget, &mut check)?;
                    if keys_seen.contains(&nk) {
                        let mut i = 2usize;
                        loop {
                            let cand = format!("{nk}#{i}");
                            if !keys_seen.contains(&cand) {
                                nk = cand;
                                break;
                            }
                            i += 1;
                        }
                    }
                    keys_seen.insert(nk.clone());
                    obj_map.insert(nk.clone(), Value::Null);
                    stack.push(WalkNode::ObjField {
                        orig_key: ok,
                        val: ov,
                        parent_idx: idx,
                        new_key: nk,
                    });
                }
                containers.push(Container::Obj(obj_map));
                continue;
            }
            Value::Array(arr) => {
                let idx = containers.len();
                containers.push(Container::Arr(vec![Value::Null; arr.len()]));
                attaches.push(attach);
                for (i, ov) in arr.iter().enumerate() {
                    stack.push(WalkNode::ArrElem {
                        val: ov,
                        parent_idx: idx,
                        elem_idx: i,
                    });
                }
                continue;
            }
            other => other.clone(),
        };

        match attach {
            None => containers[0] = Container::Root(Some(produced)),
            Some(Attach::Obj(p, k)) => {
                if let Container::Obj(ref mut m) = containers[p]
                    && let Some(slot) = m.get_mut(&k)
                {
                    *slot = produced;
                }
            }
            Some(Attach::Arr(p, i)) => {
                if let Container::Arr(ref mut a) = containers[p] {
                    a[i] = produced;
                }
            }
        }
    }

    // Assemble containers bottom-up (child indices are always > parent indices)
    for idx in (1..containers.len()).rev() {
        let c = std::mem::replace(&mut containers[idx], Container::Root(None));
        let val = match c {
            Container::Obj(m) => Value::Object(m),
            Container::Arr(a) => Value::Array(a),
            Container::Root(v) => v.unwrap_or(Value::Null),
        };
        match attaches[idx].take() {
            None => containers[0] = Container::Root(Some(val)),
            Some(Attach::Obj(p, k)) => {
                if let Container::Obj(ref mut m) = containers[p]
                    && let Some(slot) = m.get_mut(&k)
                {
                    *slot = val;
                }
            }
            Some(Attach::Arr(p, i)) => {
                if let Container::Arr(ref mut a) = containers[p] {
                    a[i] = val;
                }
            }
        }
    }

    match containers.into_iter().next() {
        Some(Container::Root(Some(v))) => Ok(v),
        _ => Ok(Value::Null),
    }
}

fn expand_tilde(path: &str) -> PathBuf {
    if path == "~" {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home);
        }
    } else if let Some(rest) = path.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(path)
}

fn strip_ascii_python_ws(bytes: &[u8]) -> &[u8] {
    let is_ws = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
    let start = bytes.iter().position(|b| !is_ws(b)).unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !is_ws(b))
        .map_or(start, |p| p + 1);
    &bytes[start..end]
}

impl Redactor for RulesetRedactor {
    fn ruleset_version(&self) -> &'static str {
        RULESET_VERSION
    }

    fn supports(&self, version: &str) -> bool {
        Ruleset::named(version).is_some()
    }

    fn load_key(&self, path: &str) -> Result<HmacKey, RedactError> {
        let p = expand_tilde(path);
        let raw = fs::read(&p)
            .map_err(|e| RedactError::KeyMissing(format!("hmac key unreadable: {}", e.kind())))?;
        let trimmed = strip_ascii_python_ws(&raw);
        if trimmed.is_empty() {
            return Err(RedactError::KeyMissing("hmac key is empty".to_owned()));
        }
        Ok(HmacKey(trimmed.to_vec()))
    }

    fn redact_text(
        &self,
        text: &str,
        key: &HmacKey,
        version: &str,
    ) -> Result<(String, KindCounts), RedactError> {
        let ruleset = Ruleset::of(version)?;
        if key.0.is_empty() {
            return Err(RedactError::KeyMissing("hmac key is empty".to_owned()));
        }
        let mut counts = BTreeMap::new();
        let out = mask_text(text, &key.0, &mut counts, ruleset, REDACT_MAX_VALUE_CHARS);
        Ok((out, counts))
    }

    fn redact_record(
        &self,
        record: &Json,
        key: &HmacKey,
        version: &str,
    ) -> Result<(Json, KindCounts), RedactError> {
        let ruleset = Ruleset::of(version)?;
        if key.0.is_empty() {
            return Err(RedactError::KeyMissing("hmac key is empty".to_owned()));
        }
        let mut counts = BTreeMap::new();
        let out = record_pass(record, &key.0, &mut counts, ruleset, None)?;
        Ok((out, counts))
    }

    fn detect_record(
        &self,
        record: &Json,
        version: &str,
        check: Option<&mut dyn FnMut() -> Result<(), Aborted>>,
    ) -> Result<Vec<String>, RedactError> {
        let ruleset = Ruleset::of(version)?;
        let mut counts = BTreeMap::new();
        record_pass(record, DETECT_KEY, &mut counts, ruleset, check)?;
        Ok(counts.into_keys().collect())
    }

    fn detect_text(
        &self,
        text: &str,
        version: &str,
        max_chars: usize,
    ) -> Result<Vec<String>, RedactError> {
        let ruleset = Ruleset::of(version)?;
        let mut counts = BTreeMap::new();
        mask_text(text, DETECT_KEY, &mut counts, ruleset, max_chars);
        Ok(counts.into_keys().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn test_key() -> HmacKey {
        HmacKey(b"test-key-not-a-secret".to_vec())
    }

    fn expand_repeat(val: &Value) -> Value {
        match val {
            Value::Object(m) => {
                if m.len() == 1
                    && let Some(Value::Array(arr)) = m.get("$repeat")
                    && arr.len() == 2
                    && let (Some(s), Some(n)) = (arr[0].as_str(), arr[1].as_u64())
                {
                    return Value::String(s.repeat(n as usize));
                }
                let mut out = Map::new();
                for (k, v) in m {
                    out.insert(k.clone(), expand_repeat(v));
                }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(expand_repeat).collect()),
            other => other.clone(),
        }
    }

    #[test]
    fn conformance_session_redact_r1() {
        conformance("r1", 54_472);
    }

    #[test]
    fn conformance_session_redact_r2() {
        conformance(RULESET_VERSION, 56_452);
    }

    fn conformance(ruleset: &str, vectors: usize) {
        let path = format!(
            "{}/../../../memory-mcp/conformance/session_redact_{ruleset}.jsonl",
            env!("CARGO_MANIFEST_DIR")
        );
        let data = fs::read_to_string(path).expect("read conformance file");
        let mut lines = data.lines();
        let header: Value = serde_json::from_str(lines.next().expect("header")).unwrap();
        assert_eq!(header["format"], "ccs-redact-conformance/1");
        assert_eq!(header["ruleset"], ruleset);
        let key_hex = header["hmac_key_hex"].as_str().unwrap();
        let key_bytes: Vec<u8> = (0..key_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&key_hex[i..i + 2], 16).unwrap())
            .collect();
        let key = HmacKey(key_bytes);
        let redactor = RulesetRedactor::new();

        let mut checked = 0usize;
        let mut mask_line_record = 0usize;
        let mut mask_line_non_rfc_json = 0usize;
        let mut mask_line_text = 0usize;
        let mut mask_line_tombstone = 0usize;
        let mut mask_line_skip = 0usize;
        let mut failures: Vec<String> = Vec::new();
        for (idx, line) in lines.enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let row: Value = serde_json::from_str(line).unwrap();
            let id = row["id"].as_str().unwrap_or("?");
            let op = row["op"].as_str().unwrap();
            let input = expand_repeat(&row["input"]);
            let expect = expand_repeat(&row["expect"]);
            let kwargs = row.get("kwargs").and_then(Value::as_object);

            let row_key = if let Some(hex) = row.get("hmac_key_hex").and_then(Value::as_str) {
                let bytes: Vec<u8> = (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                    .collect();
                HmacKey(bytes)
            } else {
                key.clone()
            };

            match op {
                "redact_text" => {
                    let s = input.as_str().unwrap();
                    let (out, counts) = redactor.redact_text(s, &row_key, ruleset).unwrap();
                    let want_out = expect["output"].as_str().unwrap();
                    let want_counts: KindCounts =
                        serde_json::from_value(expect["counts"].clone()).unwrap();
                    if out != want_out || counts != want_counts {
                        failures.push(format!("line {idx} ({id}) redact_text mismatch"));
                    }
                    checked += 1;
                }
                "detect_text" => {
                    let s = input.as_str().unwrap();
                    let max_chars = kwargs
                        .and_then(|k| k.get("max_chars"))
                        .and_then(Value::as_u64)
                        .map_or(REDACT_MAX_VALUE_CHARS, |n| n as usize);
                    let got = redactor.detect_text(s, ruleset, max_chars).unwrap();
                    let want: Vec<String> = serde_json::from_value(expect).unwrap();
                    if got != want {
                        failures.push(format!(
                            "line {idx} ({id}) detect_text: got={got:?} want={want:?}"
                        ));
                    }
                    checked += 1;
                }
                "redact_record" => {
                    let (out, counts) = redactor.redact_record(&input, &row_key, ruleset).unwrap();
                    let want_out = &expect["output"];
                    let want_counts: KindCounts =
                        serde_json::from_value(expect["counts"].clone()).unwrap();
                    if &out != want_out || counts != want_counts {
                        failures.push(format!("line {idx} ({id}) redact_record: counts got={counts:?} want={want_counts:?}"));
                    }
                    checked += 1;
                }
                "detect_record" => {
                    let got = redactor.detect_record(&input, ruleset, None).unwrap();
                    let want: Vec<String> = serde_json::from_value(expect).unwrap();
                    if got != want {
                        failures.push(format!(
                            "line {idx} ({id}) detect_record: got={got:?} want={want:?}"
                        ));
                    }
                    checked += 1;
                }
                "mask_line" => {
                    let hex = input["hex"].as_str().unwrap();
                    let raw_bytes: Vec<u8> = (0..hex.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                        .collect();
                    let route = expect["route"].as_str().unwrap();
                    match route {
                        "record" => {
                            if let Ok(s) = std::str::from_utf8(&raw_bytes)
                                && let (Ok(rec), Ok(want_rec)) = (
                                    serde_json::from_str::<Value>(s),
                                    serde_json::from_str::<Value>(
                                        expect["output"].as_str().unwrap(),
                                    ),
                                )
                                && !(s.contains("$serde_json::private::RawValue")
                                    && rec.as_object().is_some_and(Map::is_empty))
                            {
                                let (out, counts) =
                                    redactor.redact_record(&rec, &row_key, ruleset).unwrap();
                                let want_counts: KindCounts =
                                    serde_json::from_value(expect["counts"].clone()).unwrap();
                                if out != want_rec || counts != want_counts {
                                    failures.push(format!(
                                        "line {idx} ({id}) mask_line record mismatch: got={out} want={want_rec} counts={counts:?} want_counts={want_counts:?}"
                                    ));
                                }
                                mask_line_record += 1;
                            } else {
                                // Non-UTF-8 or non-RFC-8259 JSON constants (NaN, Infinity, 1e400)
                                mask_line_non_rfc_json += 1;
                            }
                        }
                        "text" => {
                            if let Ok(s) = std::str::from_utf8(&raw_bytes) {
                                let (out, counts) =
                                    redactor.redact_text(s, &row_key, ruleset).unwrap();
                                let want_out = expect["output"].as_str().unwrap();
                                let want_counts: KindCounts =
                                    serde_json::from_value(expect["counts"].clone()).unwrap();
                                if out != want_out || counts != want_counts {
                                    failures
                                        .push(format!("line {idx} ({id}) mask_line text mismatch"));
                                }
                            }
                            mask_line_text += 1;
                        }
                        "tombstone" => {
                            mask_line_tombstone += 1;
                        }
                        "skip" => {
                            mask_line_skip += 1;
                        }
                        other => panic!("unexpected mask_line route {other} at line {idx}"),
                    }
                    checked += 1;
                }
                other => panic!("unexpected op {other} at line {idx}"),
            }
        }
        assert_eq!(checked, vectors);
        assert_eq!(mask_line_record + mask_line_non_rfc_json, 61);
        assert!(mask_line_record >= 25);
        assert_eq!(mask_line_text, 15);
        assert_eq!(mask_line_tombstone, 5);
        assert_eq!(mask_line_skip, 2);
        assert!(
            failures.is_empty(),
            "failures ({}):\n{}",
            failures.len(),
            failures.join("\n")
        );
    }

    #[test]
    fn deep_nesting_and_abort_and_keys() {
        let r = RulesetRedactor::new();
        let key = test_key();

        // 10,000-deep array
        let mut val = Value::String(format!("ghp_{}", "A".repeat(36)));
        for _ in 0..10_000 {
            val = Value::Array(vec![val]);
        }
        let (out, counts) = r.redact_record(&val, &key, RULESET_VERSION).unwrap();
        assert_eq!(counts.get("github-token"), Some(&1));
        assert!(
            r.detect_record(&out, RULESET_VERSION, None)
                .unwrap()
                .is_empty()
        );

        // Prevent recursive Drop stack overflow in test teardown for 10,000-deep Value
        fn drop_iter(mut v: Value) {
            let mut stack = vec![];
            loop {
                match v {
                    Value::Array(mut a) => {
                        for item in a.drain(..) {
                            stack.push(item);
                        }
                    }
                    Value::Object(mut m) => {
                        let keys: Vec<String> = m.keys().cloned().collect();
                        for k in keys {
                            if let Some(item) = m.remove(&k) {
                                stack.push(item);
                            }
                        }
                    }
                    _ => {}
                }
                match stack.pop() {
                    Some(next) => v = next,
                    None => break,
                }
            }
        }
        drop_iter(val);
        drop_iter(out);

        // Aborted check
        let rec = serde_json::json!({"a": "hello", "b": "world"});
        let mut calls = 0;
        let mut check = || {
            calls += 1;
            if calls >= 2 { Err(Aborted) } else { Ok(()) }
        };
        let err = r
            .detect_record(&rec, RULESET_VERSION, Some(&mut check))
            .unwrap_err();
        assert_eq!(err, RedactError::Aborted);

        // Unsupported version & empty key
        assert!(matches!(
            r.redact_text("x", &key, "r0"),
            Err(RedactError::UnsupportedVersion(_))
        ));
        assert!(matches!(
            r.redact_text("x", &HmacKey(vec![]), RULESET_VERSION),
            Err(RedactError::KeyMissing(_))
        ));
    }

    #[test]
    fn measure_m4_p95_latency() {
        // Measure M4 p95 on a realistic 512 KiB / 500-record segment (well below 1.623 s)
        let r = RulesetRedactor::new();
        let _key = test_key();
        let sample_rec = serde_json::json!({
            "type": "assistant",
            "uuid": "11111111-2222-3333-4444-555555555555",
            "timestamp": "2026-10-01T10:00:02Z",
            "message": {
                "role": "assistant",
                "content": [
                    {"type": "text", "text": "Checking config DB_PASSWORD=hunter2hunter2 and token ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
                    {"type": "tool_use", "name": "Bash", "input": {"command": "curl -H 'Authorization: Bearer hhhhhhhhhhhhhhhhhhhh' https://alice:wonderland99@example.com/x"}}
                ]
            }
        });
        let records: Vec<Value> = vec![sample_rec; 500];
        let mut durations_ms = Vec::with_capacity(20);
        for _ in 0..20 {
            let t0 = Instant::now();
            for rec in &records {
                let _ = r.detect_record(rec, RULESET_VERSION, None).unwrap();
            }
            durations_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        durations_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let p95_ms = durations_ms[(durations_ms.len() as f64 * 0.95) as usize - 1];
        eprintln!("M4_BENCHMARK: 500-record detect_record p95 = {p95_ms:.3} ms");
        #[cfg(not(debug_assertions))]
        assert!(p95_ms < 1623.0, "M4 p95 {p95_ms} ms exceeded 1623 ms");
    }

    #[test]
    fn redact_record_preserves_input_key_order() {
        let r = RulesetRedactor::new();
        let key = test_key();
        let tok = format!("ghp_{}", "A".repeat(36));
        let raw = format!(r#"{{"z":"{tok}","a":"plain","m":1}}"#);
        let rec: Value = serde_json::from_str(&raw).unwrap();
        let (out, _) = r.redact_record(&rec, &key, RULESET_VERSION).unwrap();
        let serialized = serde_json::to_string(&out).unwrap();
        assert!(
            serialized.starts_with(r#"{"z":"[REDACTED:github-token:"#)
                && serialized.ends_with(r#"","a":"plain","m":1}"#),
            "key order lost: {serialized}"
        );
    }

    #[test]
    fn adversarial_no_quadratic_rescan() {
        let r = RulesetRedactor::new();
        let key = test_key();
        for s in [
            "xsk-".repeat(50_000),
            format!("{}{}", "a".repeat(50), "secret=").repeat(3_500),
        ] {
            let t0 = Instant::now();
            let _ = r.redact_text(&s, &key, RULESET_VERSION).unwrap();
            let elapsed = t0.elapsed();
            assert!(
                elapsed.as_secs_f64() < 2.0,
                "adversarial rescan took {elapsed:?}"
            );
        }
    }

    #[test]
    fn google_api_key_rejected_end_boundary_retries_from_start_plus_one() {
        let r = RulesetRedactor::new();
        let key = test_key();
        let s = format!("AIza{}-AIza{}", "a".repeat(9), "b".repeat(35));
        let (out, counts) = r.redact_text(&s, &key, RULESET_VERSION).unwrap();
        assert_eq!(counts.get("google-api-key"), Some(&1), "out={out}");
        assert!(out.starts_with(&format!("AIza{}-[REDACTED:google-api-key:", "a".repeat(9))));
        assert_eq!(
            r.detect_text(&s, RULESET_VERSION, REDACT_MAX_VALUE_CHARS)
                .unwrap(),
            vec!["google-api-key"]
        );
    }
}
