//! Per-client tool policy (`CLIENT_POLICY`, `identity.py`, `policy_mcp.py`)
//! and session-search scope policy (`SESSION_SCOPE_POLICY`).
//!
//! Owner: `S-A1`.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::fmt;
use std::sync::LazyLock;

use contracts::identity::Grant;
use contracts::mcp::{DATASET_SCOPED_TOOLS, POLICY_DENIED_MESSAGE, RESTRICTED_INGEST_MAX_CHARS};
use regex::Regex;
use serde_json::Value;

use crate::identity::{Identity, audit_policy_deny, audit_token};

pub const CLIENT_POLICY_ENV: &str = "CLIENT_POLICY";
pub const SESSION_SCOPE_POLICY_ENV: &str = "SESSION_SCOPE_POLICY";
pub const SESSION_SCOPES: [&str; 3] = ["sessions:ingest", "sessions:read", "sessions:purge"];

static CLIENT_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]*$").unwrap());
static TOOL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z_][a-z0-9_]*$").unwrap());
static DATASET_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]*$").unwrap());
static SESSION_HOST_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9-]{1,63}$").unwrap());

/// `CLIENT_POLICY` is malformed (`identity.py:238`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyError(pub String);

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PolicyError {}

/// `SESSION_SCOPE_POLICY` is malformed (`identity.py:484`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionPolicyError(pub String);

impl fmt::Display for SessionPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SessionPolicyError {}

/// One client's granted tools and datasets (`identity.py:263`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientEntry {
    pub tools: Vec<String>,
    pub datasets: Vec<String>,
}

/// Parsed `CLIENT_POLICY`, preserving entry order for startup `POLICY` lines.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientPolicy {
    entries: Vec<(String, ClientEntry)>,
}

impl ClientPolicy {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn get(&self, client_id: &str) -> Option<&ClientEntry> {
        self.entries
            .iter()
            .find(|(id, _)| id == client_id)
            .map(|(_, entry)| entry)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &ClientEntry)> {
        self.entries.iter().map(|(id, entry)| (id.as_str(), entry))
    }
}

/// Loaded `CLIENT_POLICY` state (`identity.py:302`).
///
/// Distinct variants prevent confusing an unset env var (`Unset`, gate off)
/// with an empty string (`Active(empty)`, deny all) or a malformed value
/// (`Invalid`, deny all).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientPolicyState {
    Unset,
    Invalid(String),
    Active(ClientPolicy),
}

impl ClientPolicyState {
    pub fn from_env() -> Self {
        let raw = std::env::var_os(CLIENT_POLICY_ENV);
        load_client_policy_os(raw.as_deref())
    }
}

/// Load `CLIENT_POLICY` from an optional raw `OsStr` env value (`NotPresent` ->
/// `Unset`; non-UTF-8 -> `Invalid` so the gate fails closed).
pub fn load_client_policy_os(spec: Option<&OsStr>) -> ClientPolicyState {
    match spec {
        None => ClientPolicyState::Unset,
        Some(os) => match os.to_str() {
            Some(s) => load_client_policy(Some(s)),
            None => ClientPolicyState::Invalid("non-UTF-8 CLIENT_POLICY".to_owned()),
        },
    }
}

fn split_tokens(
    part: &str,
    sep: char,
    pattern: &Regex,
    kind: &str,
    client: &str,
) -> Result<Vec<String>, PolicyError> {
    let mut tokens = Vec::new();
    let mut seen = HashSet::new();
    for tok in part.split(sep) {
        if !pattern.is_match(tok) {
            return Err(PolicyError(format!(
                "client {client}: invalid {kind} {tok:?}"
            )));
        }
        if !seen.insert(tok) {
            return Err(PolicyError(format!("client {client}: duplicate {kind}")));
        }
        tokens.push(tok.to_owned());
    }
    Ok(tokens)
}

/// Parse a `CLIENT_POLICY` value strictly (`identity.py:253`, `C-MCP-7`).
pub fn parse_client_policy(spec: &str) -> Result<ClientPolicy, PolicyError> {
    if spec.is_empty() {
        return Ok(ClientPolicy::default());
    }
    let mut entries = Vec::new();
    let mut seen_clients = HashSet::new();

    for entry in spec.split(';') {
        let Some((client, rest)) = entry.split_once('=') else {
            return Err(PolicyError(format!("entry {entry:?}: missing '='")));
        };
        if !CLIENT_ID_RE.is_match(client) {
            return Err(PolicyError(format!("entry {entry:?}: invalid client id")));
        }
        if !seen_clients.insert(client) {
            return Err(PolicyError(format!("client {client}: listed twice")));
        }
        let (tools_part, has_at, datasets_part) = match rest.split_once('@') {
            Some((t, d)) => (t, true, d),
            None => (rest, false, ""),
        };
        let tools = if tools_part.is_empty() {
            Vec::new()
        } else {
            split_tokens(tools_part, ',', &TOOL_RE, "tool", client)?
        };
        let mut unscoped: Vec<&str> = tools
            .iter()
            .map(String::as_str)
            .filter(|t| !DATASET_SCOPED_TOOLS.contains(t))
            .collect();
        if !unscoped.is_empty() {
            unscoped.sort_unstable();
            let mut grantable = DATASET_SCOPED_TOOLS;
            grantable.sort_unstable();
            return Err(PolicyError(format!(
                "client {client}: tool(s) {} are not dataset-scoped (grantable: {})",
                unscoped.join(","),
                grantable.join(",")
            )));
        }
        let datasets = if has_at {
            if tools.is_empty() {
                return Err(PolicyError(format!(
                    "client {client}: datasets without tools"
                )));
            }
            split_tokens(datasets_part, '|', &DATASET_RE, "dataset", client)?
        } else {
            Vec::new()
        };
        entries.push((client.to_owned(), ClientEntry { tools, datasets }));
    }

    Ok(ClientPolicy { entries })
}

/// Load `CLIENT_POLICY` from an optional raw env value (`identity.py:302`).
pub fn load_client_policy(spec: Option<&str>) -> ClientPolicyState {
    match spec {
        None => ClientPolicyState::Unset,
        Some(raw) => match parse_client_policy(raw) {
            Ok(pol) => ClientPolicyState::Active(pol),
            Err(err) => ClientPolicyState::Invalid(err.0),
        },
    }
}

/// Tool names granted by `policy` that the server does not register (`identity.py:318`).
pub fn unknown_policy_tools(policy: &ClientPolicyState, registered: &[&str]) -> Vec<String> {
    let ClientPolicyState::Active(pol) = policy else {
        return Vec::new();
    };
    let reg: HashSet<&str> = registered.iter().copied().collect();
    let mut unknown: Vec<String> = pol
        .iter()
        .flat_map(|(_, entry)| entry.tools.iter())
        .filter(|t| !reg.contains(t.as_str()))
        .cloned()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    unknown.sort();
    unknown
}

/// Startup lines describing the effective `CLIENT_POLICY` (`identity.py:328`).
pub fn policy_lines(policy: &ClientPolicyState) -> Vec<String> {
    match policy {
        ClientPolicyState::Unset => vec![format!(
            "AUDIT policy_unset {CLIENT_POLICY_ENV} is not set: the per-client tool gate is OFF and every client_credentials call is allowed"
        )],
        ClientPolicyState::Invalid(err) => {
            let reason = if err.is_empty() {
                "unknown"
            } else {
                err.as_str()
            };
            vec![format!(
                "AUDIT policy_invalid reason={reason} client_credentials=deny-all"
            )]
        }
        ClientPolicyState::Active(pol) if pol.is_empty() => {
            vec!["POLICY (none): every client_credentials call is denied".to_owned()]
        }
        ClientPolicyState::Active(pol) => pol
            .iter()
            .map(|(client, entry)| {
                let tools = if entry.tools.is_empty() {
                    "(none)".to_owned()
                } else {
                    entry.tools.join(",")
                };
                let datasets = if entry.datasets.is_empty() {
                    "(none)".to_owned()
                } else {
                    entry.datasets.join("|")
                };
                format!("POLICY {client} -> {tools} @ {datasets}")
            })
            .collect(),
    }
}

/// Validate `policy` against `registered_tools` and log startup lines to stderr
/// (`identity.py:345`). Fail-closed if any granted tool is unregistered.
pub fn check_client_policy(policy: &mut ClientPolicyState, registered_tools: &[&str]) {
    let unknown = unknown_policy_tools(policy, registered_tools);
    if !unknown.is_empty() {
        *policy = ClientPolicyState::Invalid(format!("unknown tool(s) {}", unknown.join(",")));
    }
    for line in policy_lines(policy) {
        eprintln!("{line}");
    }
}

fn dataset_allowed(dataset: Option<&Value>, allowed: &[String]) -> bool {
    matches!(dataset, Some(Value::String(s)) if allowed.iter().any(|a| a == s))
}

/// Pure policy decision for one MCP `tools/call` (`identity.py:375`, `C-MCP-7`).
///
/// `arguments` must be the raw JSON value before coercion (`C-MCP-9`).
pub fn authorize_tool(
    policy: &ClientPolicyState,
    ident: &Identity,
    name: Option<&str>,
    arguments: Option<&Value>,
) -> Result<(), &'static str> {
    let pol = match policy {
        ClientPolicyState::Unset => return Ok(()),
        ClientPolicyState::Invalid(_) => {
            if ident.grant_enum() == Some(Grant::AuthorizationCode) {
                return Ok(());
            }
            return Err(POLICY_DENIED_MESSAGE);
        }
        ClientPolicyState::Active(pol) => pol,
    };

    match ident.grant_enum() {
        Some(Grant::AuthorizationCode) => return Ok(()),
        Some(Grant::ClientCredentials) => {}
        None => return Err(POLICY_DENIED_MESSAGE),
    }
    if ident.client_id.is_empty() {
        return Err(POLICY_DENIED_MESSAGE);
    }
    let Some(entry) = pol.get(&ident.client_id) else {
        return Err(POLICY_DENIED_MESSAGE);
    };
    let Some(tool_name) = name else {
        return Err(POLICY_DENIED_MESSAGE);
    };
    if !entry.tools.iter().any(|t| t == tool_name) {
        return Err(POLICY_DENIED_MESSAGE);
    }

    let empty_obj = serde_json::Map::new();
    let args = match arguments {
        None => &empty_obj,
        Some(Value::Object(map)) => map,
        Some(_) => return Err(POLICY_DENIED_MESSAGE),
    };

    if args.get("tags").is_some_and(|v| !v.is_null()) {
        return Err(POLICY_DENIED_MESSAGE);
    }
    if let Some(ds_val) = args.get("dataset")
        && !ds_val.is_null()
        && !dataset_allowed(Some(ds_val), &entry.datasets)
    {
        return Err(POLICY_DENIED_MESSAGE);
    }
    if tool_name == "ingest" {
        if !dataset_allowed(args.get("dataset"), &entry.datasets) {
            return Err(POLICY_DENIED_MESSAGE);
        }
        let Some(Value::String(document)) = args.get("document") else {
            return Err(POLICY_DENIED_MESSAGE);
        };
        if document.chars().count() > RESTRICTED_INGEST_MAX_CHARS {
            return Err(POLICY_DENIED_MESSAGE);
        }
    }
    Ok(())
}

/// Call [`authorize_tool`] and emit `AUDIT deny` on refusal (`policy_mcp.py:51`).
pub fn authorize_tool_and_audit(
    policy: &ClientPolicyState,
    ident: &Identity,
    name: Option<&str>,
    arguments: Option<&Value>,
) -> Result<(), &'static str> {
    match authorize_tool(policy, ident, name, arguments) {
        Ok(()) => Ok(()),
        Err(reason) => {
            let dataset = arguments
                .and_then(|v| v.as_object())
                .and_then(|m| m.get("dataset"));
            let client = (!ident.client_id.is_empty()).then_some(ident.client_id.as_str());
            audit_policy_deny(name, client, dataset);
            Err(reason)
        }
    }
}

/// Datasets a caller may touch (`identity.py:424`).
///
/// `None` = unrestricted (`authorization_code` or `CLIENT_POLICY` unset);
/// `Some(set)` = restricted caller (also signals synchronous `ingest`).
pub fn allowed_datasets(policy: &ClientPolicyState, ident: &Identity) -> Option<HashSet<String>> {
    match policy {
        ClientPolicyState::Unset => None,
        ClientPolicyState::Invalid(_) => {
            if ident.grant_enum() == Some(Grant::AuthorizationCode) {
                None
            } else {
                Some(HashSet::new())
            }
        }
        ClientPolicyState::Active(pol) => match ident.grant_enum() {
            Some(Grant::AuthorizationCode) => None,
            Some(Grant::ClientCredentials) if !ident.client_id.is_empty() => {
                let set = pol
                    .get(&ident.client_id)
                    .map(|entry| entry.datasets.iter().cloned().collect())
                    .unwrap_or_default();
                Some(set)
            }
            _ => Some(HashSet::new()),
        },
    }
}

// --------------------------------------------------------------------------- //
// Session-search scope policy (SESSION_SCOPE_POLICY, design spec §7.6)
// --------------------------------------------------------------------------- //

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionScopeRule {
    pub match_fields: BTreeMap<String, String>,
    pub host: Option<String>,
    pub scopes: HashSet<String>,
}

/// Loaded `SESSION_SCOPE_POLICY` (`identity.py:525`). Unset, empty, or
/// malformed values all load as `DenyAll` (fail-closed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionScopePolicy {
    DenyAll(String),
    Rules(Vec<SessionScopeRule>),
}

impl Default for SessionScopePolicy {
    fn default() -> Self {
        SessionScopePolicy::DenyAll("unset".to_owned())
    }
}

impl SessionScopePolicy {
    pub fn from_env() -> Self {
        let raw = std::env::var_os(SESSION_SCOPE_POLICY_ENV);
        load_session_scope_policy_os(raw.as_deref())
    }
}

/// Load `SESSION_SCOPE_POLICY` from an optional raw `OsStr` env value
/// (`NotPresent` -> `DenyAll("unset")`; non-UTF-8 -> `DenyAll` fail-closed).
pub fn load_session_scope_policy_os(spec: Option<&OsStr>) -> SessionScopePolicy {
    match spec {
        None => SessionScopePolicy::DenyAll("unset".to_owned()),
        Some(os) => match os.to_str() {
            Some(s) => load_session_scope_policy(Some(s)),
            None => SessionScopePolicy::DenyAll("non-UTF-8 SESSION_SCOPE_POLICY".to_owned()),
        },
    }
}

fn is_known_grant(grant: &str) -> bool {
    Grant::from_header(grant).is_some()
}

/// Parse `SESSION_SCOPE_POLICY` strictly (`identity.py:488`).
pub fn parse_session_scope_policy(spec: &str) -> Result<Vec<SessionScopeRule>, SessionPolicyError> {
    let data: Value = serde_json::from_str(spec)
        .map_err(|_| SessionPolicyError("not JSON: ValueError".to_owned()))?;
    let Some(obj) = data.as_object() else {
        return Err(SessionPolicyError(
            "top level must be exactly {\"rules\": [...]}".to_owned(),
        ));
    };
    if obj.len() != 1 || !obj.contains_key("rules") {
        return Err(SessionPolicyError(
            "top level must be exactly {\"rules\": [...]}".to_owned(),
        ));
    }
    let Some(raw_rules) = obj.get("rules").and_then(Value::as_array) else {
        return Err(SessionPolicyError(
            "top level must be exactly {\"rules\": [...]}".to_owned(),
        ));
    };

    let mut rules = Vec::with_capacity(raw_rules.len());
    for (i, item) in raw_rules.iter().enumerate() {
        let Some(r) = item.as_object() else {
            return Err(SessionPolicyError(format!(
                "rule {i}: keys must be exactly match, host, scopes"
            )));
        };
        if r.len() != 3
            || !r.contains_key("match")
            || !r.contains_key("host")
            || !r.contains_key("scopes")
        {
            return Err(SessionPolicyError(format!(
                "rule {i}: keys must be exactly match, host, scopes"
            )));
        }

        let Some(m) = r.get("match").and_then(Value::as_object) else {
            return Err(SessionPolicyError(format!(
                "rule {i}: match must be a non-empty object over grant/client_id/sub"
            )));
        };
        if m.is_empty()
            || !m
                .keys()
                .all(|k| matches!(k.as_str(), "grant" | "client_id" | "sub"))
        {
            return Err(SessionPolicyError(format!(
                "rule {i}: match must be a non-empty object over grant/client_id/sub"
            )));
        }
        let mut match_fields = BTreeMap::new();
        for (k, v) in m {
            let Some(s) = v.as_str() else {
                return Err(SessionPolicyError(format!(
                    "rule {i}: match.{k} must be a non-empty string"
                )));
            };
            if s.is_empty() {
                return Err(SessionPolicyError(format!(
                    "rule {i}: match.{k} must be a non-empty string"
                )));
            }
            if k == "grant" && !is_known_grant(s) {
                return Err(SessionPolicyError(format!("rule {i}: unknown grant")));
            }
            match_fields.insert(k.clone(), s.to_owned());
        }

        let host = match r.get("host") {
            Some(Value::Null) => None,
            Some(Value::String(h)) if SESSION_HOST_RE.is_match(h) => Some(h.clone()),
            _ => return Err(SessionPolicyError(format!("rule {i}: invalid host"))),
        };

        let Some(raw_scopes) = r.get("scopes").and_then(Value::as_array) else {
            return Err(SessionPolicyError(format!(
                "rule {i}: scopes must be distinct values of {:?}",
                SESSION_SCOPES
            )));
        };
        let mut scopes = HashSet::with_capacity(raw_scopes.len());
        for s_val in raw_scopes {
            let Some(s) = s_val.as_str() else {
                return Err(SessionPolicyError(format!(
                    "rule {i}: scopes must be distinct values of {:?}",
                    SESSION_SCOPES
                )));
            };
            if !SESSION_SCOPES.contains(&s) || !scopes.insert(s.to_owned()) {
                return Err(SessionPolicyError(format!(
                    "rule {i}: scopes must be distinct values of {:?}",
                    SESSION_SCOPES
                )));
            }
        }

        rules.push(SessionScopeRule {
            match_fields,
            host,
            scopes,
        });
    }

    Ok(rules)
}

/// Load `SESSION_SCOPE_POLICY` (`identity.py:525`).
pub fn load_session_scope_policy(spec: Option<&str>) -> SessionScopePolicy {
    match spec {
        None | Some("") => SessionScopePolicy::DenyAll("unset".to_owned()),
        Some(raw) => match parse_session_scope_policy(raw) {
            Ok(rules) => SessionScopePolicy::Rules(rules),
            Err(err) => SessionScopePolicy::DenyAll(err.0),
        },
    }
}

fn session_rule_matches(rule: &SessionScopeRule, ident: &Identity) -> bool {
    rule.match_fields.iter().all(|(k, v)| match k.as_str() {
        "grant" => ident.grant == *v,
        "client_id" => ident.client_id == *v,
        "sub" => ident.sub == *v,
        _ => false,
    })
}

/// Authorize one `/sessions/v1` route (`identity.py:540`).
///
/// Returns `Some(host)` when the first matching rule grants `scope`, and `None`
/// when denied.
pub fn authorize_session_scope(
    policy: &SessionScopePolicy,
    ident: &Identity,
    scope: &str,
) -> Option<Option<String>> {
    let SessionScopePolicy::Rules(rules) = policy else {
        return None;
    };
    if !SESSION_SCOPES.contains(&scope) || !is_known_grant(&ident.grant) {
        return None;
    }
    for rule in rules {
        if session_rule_matches(rule, ident) {
            return if rule.scopes.contains(scope) {
                Some(rule.host.clone())
            } else {
                None
            };
        }
    }
    None
}

/// Startup lines for journald (`identity.py:557`).
pub fn session_scope_policy_lines(policy: &SessionScopePolicy) -> Vec<String> {
    match policy {
        SessionScopePolicy::DenyAll(err) => {
            let reason = if err.is_empty() {
                "unknown"
            } else {
                err.as_str()
            };
            vec![format!(
                "SESSIONS scope-policy deny-all reason={}",
                audit_token(Some(reason))
            )]
        }
        SessionScopePolicy::Rules(rules) if rules.is_empty() => {
            vec!["SESSIONS scope-policy (no rules): deny-all".to_owned()]
        }
        SessionScopePolicy::Rules(rules) => rules
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let match_keys: Vec<&str> = r.match_fields.keys().map(String::as_str).collect();
                let host = r.host.as_deref().unwrap_or("-");
                let mut scopes: Vec<&str> = r.scopes.iter().map(String::as_str).collect();
                scopes.sort_unstable();
                let scopes_str = if scopes.is_empty() {
                    "-".to_owned()
                } else {
                    scopes.join(",")
                };
                format!(
                    "SESSIONS scope-rule {i} match={} host={host} scopes={scopes_str}",
                    match_keys.join(",")
                )
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::format_audit_policy_deny;
    use serde_json::json;

    const PRODUCTION_POLICY: &str = "memory-keeper=;monitoring-prober=;memory-mirror=ingest,forget@file-memory;session-search-pro-dev=;session-search-mini=;session-search-neo=";

    fn cc(client_id: &str) -> Identity {
        Identity {
            sub: client_id.to_owned(),
            client_id: client_id.to_owned(),
            grant: Grant::ClientCredentials.as_str().to_owned(),
            agent: client_id.to_owned(),
        }
    }

    fn human() -> Identity {
        Identity {
            sub: "owner@example.com".to_owned(),
            client_id: "claude-ai".to_owned(),
            grant: Grant::AuthorizationCode.as_str().to_owned(),
            agent: "owner@example.com".to_owned(),
        }
    }

    #[test]
    fn client_policy_parser_accepts_valid_and_rejects_malformed() {
        let pol = parse_client_policy(PRODUCTION_POLICY).unwrap();
        let clients: Vec<&str> = pol.iter().map(|(c, _)| c).collect();
        assert_eq!(
            clients,
            vec![
                "memory-keeper",
                "monitoring-prober",
                "memory-mirror",
                "session-search-pro-dev",
                "session-search-mini",
                "session-search-neo",
            ]
        );
        assert_eq!(
            pol.get("memory-mirror"),
            Some(&ClientEntry {
                tools: vec!["ingest".into(), "forget".into()],
                datasets: vec!["file-memory".into()],
            })
        );
        assert!(parse_client_policy("").unwrap().is_empty());

        let no_ds = parse_client_policy("a=ingest").unwrap();
        assert_eq!(
            no_ds.get("a").unwrap(),
            &ClientEntry {
                tools: vec!["ingest".into()],
                datasets: vec![],
            }
        );

        let multi_ds = parse_client_policy("a.b_c-1=ingest@x|y.z").unwrap();
        assert_eq!(
            multi_ds.get("a.b_c-1").unwrap(),
            &ClientEntry {
                tools: vec!["ingest".into()],
                datasets: vec!["x".into(), "y.z".into()],
            }
        );

        let malformed = [
            "a",
            "=ingest",
            "a=;",
            ";a=",
            "a=;;b=",
            "a=b;a=",
            "a=ingest,ingest",
            "a=ingest@",
            "a=@x",
            "a=ingest@x|x",
            "a=ingest@x@y",
            "a=ingest@x|",
            "a=,ingest",
            "a=ingest,",
            "a= ingest",
            " a=",
            "a=ingest ,forget",
            "a=Ingest",
            "a=in-gest",
            "a=b=c",
            "a=ingest@x;",
            "a=ingest@x y",
            "-a=",
            "a=ingest@-x",
            "a=ingest\n",
            "a=ingest@x\n",
            "a=forgot@x",
        ];
        for spec in malformed {
            assert!(
                parse_client_policy(spec).is_err(),
                "expected error for {spec:?}"
            );
        }

        let unscoped = [
            "x=recall@file-memory",
            "x=recall",
            "x=get,browse@file-memory",
            "x=ingest,revise@file-memory",
            "x=remember@file-memory",
            "x=memory_stats",
            "memory-mirror=ingest,forget@file-memory;x=browse@file-memory",
        ];
        for spec in unscoped {
            let err = parse_client_policy(spec).unwrap_err();
            assert!(err.0.contains("not dataset-scoped"), "{spec:?}: {err}");
        }
    }

    #[test]
    fn client_policy_unset_empty_invalid_and_authorize_tool() {
        let pol_state = load_client_policy(Some(PRODUCTION_POLICY));
        let mirror = cc("memory-mirror");
        let ok_ingest =
            json!({"document": "note", "dataset": "file-memory", "doc_key": "pro-dev/x/y"});

        assert_eq!(
            authorize_tool(&pol_state, &mirror, Some("ingest"), Some(&ok_ingest)),
            Ok(())
        );
        assert_eq!(
            authorize_tool(
                &pol_state,
                &mirror,
                Some("forget"),
                Some(&json!({"dataset": "file-memory", "doc_key": "k"}))
            ),
            Ok(())
        );
        assert_eq!(
            authorize_tool(
                &pol_state,
                &mirror,
                Some("forget"),
                Some(&json!({"id": "abc"}))
            ),
            Ok(())
        );

        for tool in [
            "recall",
            "remember",
            "revise",
            "get",
            "browse",
            "memory_stats",
        ] {
            assert_eq!(
                authorize_tool(&pol_state, &mirror, Some(tool), Some(&json!({}))),
                Err(POLICY_DENIED_MESSAGE)
            );
        }
        for client in ["memory-keeper", "monitoring-prober", "someone-else", ""] {
            assert_eq!(
                authorize_tool(&pol_state, &cc(client), Some("ingest"), Some(&ok_ingest)),
                Err(POLICY_DENIED_MESSAGE)
            );
        }
        for grant in ["", "password", "Client_Credentials", "client_credentials "] {
            let mut ident = mirror.clone();
            ident.grant = grant.to_owned();
            assert_eq!(
                authorize_tool(&pol_state, &ident, Some("ingest"), Some(&ok_ingest)),
                Err(POLICY_DENIED_MESSAGE)
            );
        }

        // 45,000 Unicode scalar values limit
        assert_eq!(RESTRICTED_INGEST_MAX_CHARS, 45_000);
        let at_limit = json!({"document": "あ".repeat(45_000), "dataset": "file-memory"});
        let over_limit = json!({"document": "あ".repeat(45_001), "dataset": "file-memory"});
        assert_eq!(
            authorize_tool(&pol_state, &mirror, Some("ingest"), Some(&at_limit)),
            Ok(())
        );
        assert_eq!(
            authorize_tool(&pol_state, &mirror, Some("ingest"), Some(&over_limit)),
            Err(POLICY_DENIED_MESSAGE)
        );

        // tags and non-string/foreign dataset
        assert_eq!(
            authorize_tool(
                &pol_state,
                &mirror,
                Some("ingest"),
                Some(&json!({"document": "x", "dataset": "file-memory", "tags": ["todo"]}))
            ),
            Err(POLICY_DENIED_MESSAGE)
        );
        assert_eq!(
            authorize_tool(
                &pol_state,
                &mirror,
                Some("ingest"),
                Some(&json!({"document": "x", "dataset": "file-memory", "tags": null}))
            ),
            Ok(())
        );
        assert_eq!(
            authorize_tool(
                &pol_state,
                &mirror,
                Some("forget"),
                Some(&json!({"id": "abc", "dataset": "other"}))
            ),
            Err(POLICY_DENIED_MESSAGE)
        );
        assert_eq!(
            authorize_tool(&pol_state, &mirror, Some("ingest"), None),
            Err(POLICY_DENIED_MESSAGE)
        );
        assert_eq!(
            authorize_tool(&pol_state, &mirror, Some("forget"), Some(&json!(["id"]))),
            Err(POLICY_DENIED_MESSAGE)
        );

        // Unset vs empty vs invalid
        let unset = load_client_policy(None);
        assert_eq!(unset, ClientPolicyState::Unset);
        assert_eq!(
            authorize_tool(&unset, &mirror, Some("recall"), Some(&json!({}))),
            Ok(())
        );
        assert_eq!(allowed_datasets(&unset, &mirror), None);

        let empty = load_client_policy(Some(""));
        assert_eq!(
            authorize_tool(&empty, &mirror, Some("ingest"), Some(&ok_ingest)),
            Err(POLICY_DENIED_MESSAGE)
        );
        assert_eq!(
            authorize_tool(&empty, &human(), Some("recall"), Some(&json!({}))),
            Ok(())
        );
        assert_eq!(allowed_datasets(&empty, &mirror), Some(HashSet::new()));

        let invalid = load_client_policy(Some("a=ingest@"));
        assert!(matches!(invalid, ClientPolicyState::Invalid(_)));
        assert_eq!(
            authorize_tool(&invalid, &mirror, Some("ingest"), Some(&ok_ingest)),
            Err(POLICY_DENIED_MESSAGE)
        );
        assert_eq!(
            authorize_tool(&invalid, &human(), Some("recall"), Some(&json!({}))),
            Ok(())
        );
        assert_eq!(allowed_datasets(&pol_state, &human()), None);
        assert_eq!(
            allowed_datasets(&pol_state, &mirror),
            Some(HashSet::from(["file-memory".to_owned()]))
        );
    }

    #[test]
    fn client_policy_startup_lines_and_unknown_tools() {
        let mut pol = load_client_policy(Some(PRODUCTION_POLICY));
        assert_eq!(
            unknown_policy_tools(&pol, &contracts::mcp::TOOL_NAMES),
            Vec::<String>::new()
        );
        assert_eq!(
            policy_lines(&pol),
            vec![
                "POLICY memory-keeper -> (none) @ (none)",
                "POLICY monitoring-prober -> (none) @ (none)",
                "POLICY memory-mirror -> ingest,forget @ file-memory",
                "POLICY session-search-pro-dev -> (none) @ (none)",
                "POLICY session-search-mini -> (none) @ (none)",
                "POLICY session-search-neo -> (none) @ (none)",
            ]
        );

        let without_forget: Vec<&str> = contracts::mcp::TOOL_NAMES
            .iter()
            .copied()
            .filter(|t| *t != "forget")
            .collect();
        check_client_policy(&mut pol, &without_forget);
        assert!(matches!(pol, ClientPolicyState::Invalid(ref r) if r.contains("forget")));
        assert!(policy_lines(&pol)[0].starts_with("AUDIT policy_invalid"));
        assert!(policy_lines(&ClientPolicyState::Unset)[0].starts_with("AUDIT policy_unset"));
        assert_eq!(
            policy_lines(&load_client_policy(Some(""))),
            vec!["POLICY (none): every client_credentials call is denied"]
        );
    }

    #[test]
    fn session_scope_policy_matrix_and_fail_closed() {
        let policy_json = json!({
            "rules": [
                {
                    "match": {"grant": "client_credentials", "client_id": "session-search-pro-dev"},
                    "host": "pro-dev",
                    "scopes": ["sessions:ingest", "sessions:read"]
                },
                {
                    "match": {"grant": "authorization_code", "client_id": "tailnet:nXXXX"},
                    "host": "air",
                    "scopes": ["sessions:ingest", "sessions:read", "sessions:purge"]
                },
                {
                    "match": {"grant": "authorization_code", "sub": "operator@example.com"},
                    "host": null,
                    "scopes": ["sessions:read", "sessions:purge"]
                }
            ]
        })
        .to_string();
        let policy = load_session_scope_policy(Some(&policy_json));

        let grants = ["client_credentials", "authorization_code", "", "password"];
        let clients = [
            "session-search-pro-dev",
            "tailnet:nXXXX",
            "memory-mirror",
            "claude-ai",
            "",
        ];
        let subs = [
            "operator@example.com",
            "someone@example.com",
            "session-search-pro-dev",
            "",
        ];
        let scopes = [
            "sessions:ingest",
            "sessions:read",
            "sessions:purge",
            "sessions:admin",
        ];

        for grant in grants {
            for cid in clients {
                for sub in subs {
                    for scope in scopes {
                        let ident = Identity {
                            sub: sub.to_owned(),
                            client_id: cid.to_owned(),
                            grant: grant.to_owned(),
                            agent: String::new(),
                        };
                        let got = authorize_session_scope(&policy, &ident, scope);
                        let want = if grant == "client_credentials"
                            && cid == "session-search-pro-dev"
                        {
                            if matches!(scope, "sessions:ingest" | "sessions:read") {
                                Some(Some("pro-dev".to_owned()))
                            } else {
                                None
                            }
                        } else if grant == "authorization_code" && cid == "tailnet:nXXXX" {
                            if matches!(
                                scope,
                                "sessions:ingest" | "sessions:read" | "sessions:purge"
                            ) {
                                Some(Some("air".to_owned()))
                            } else {
                                None
                            }
                        } else if grant == "authorization_code" && sub == "operator@example.com" {
                            if matches!(scope, "sessions:read" | "sessions:purge") {
                                Some(None)
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        assert_eq!(got, want, "({grant:?}, {cid:?}, {sub:?}, {scope:?})");
                    }
                }
            }
        }

        // First match wins
        let first_match = load_session_scope_policy(Some(
            &json!({
                "rules": [
                    {"match": {"sub": "u@example.com"}, "host": null, "scopes": ["sessions:read"]},
                    {"match": {"sub": "u@example.com"}, "host": "air", "scopes": ["sessions:purge"]}
                ]
            })
            .to_string(),
        ));
        let u = Identity {
            sub: "u@example.com".into(),
            client_id: "c".into(),
            grant: "authorization_code".into(),
            agent: "u@example.com".into(),
        };
        assert_eq!(
            authorize_session_scope(&first_match, &u, "sessions:read"),
            Some(None)
        );
        assert_eq!(
            authorize_session_scope(&first_match, &u, "sessions:purge"),
            None
        );

        // Fail-closed on unset, empty, and malformed
        let malformed = [
            "",
            "not json",
            "[]",
            "{}",
            r#"{"rules": {}}"#,
            r#"{"rules": [], "extra": 1}"#,
            r#"{"rules": [{"match": {}, "host": null, "scopes": ["sessions:read"]}]}"#,
            r#"{"rules": [{"match": {"grant": "client_credentials"}, "host": null}]}"#,
            r#"{"rules": [{"match": {"tenant": "x"}, "host": null, "scopes": []}]}"#,
            r#"{"rules": [{"match": {"grant": "implicit"}, "host": null, "scopes": []}]}"#,
            r#"{"rules": [{"match": {"sub": ""}, "host": null, "scopes": []}]}"#,
            r#"{"rules": [{"match": {"sub": 5}, "host": null, "scopes": []}]}"#,
            r#"{"rules": [{"match": {"sub": "a"}, "host": "Air", "scopes": []}]}"#,
            r#"{"rules": [{"match": {"sub": "a"}, "host": "a/b", "scopes": []}]}"#,
            r#"{"rules": [{"match": {"sub": "a"}, "host": null, "scopes": ["sessions:root"]}]}"#,
            r#"{"rules": [{"match": {"sub": "a"}, "host": null, "scopes": ["sessions:read", "sessions:read"]}]}"#,
            r#"{"rules": [{"match": {"sub": "a"}, "host": null, "scopes": "sessions:read"}]}"#,
            r#"{"rules": [{"match": {"sub": "a"}, "host": null, "scopes": [], "note": 1}]}"#,
        ];
        assert!(matches!(
            load_session_scope_policy(None),
            SessionScopePolicy::DenyAll(_)
        ));
        for spec in malformed {
            let p = load_session_scope_policy(Some(spec));
            assert!(matches!(p, SessionScopePolicy::DenyAll(_)), "spec: {spec}");
            assert_eq!(authorize_session_scope(&p, &u, "sessions:read"), None);
        }

        let lines = session_scope_policy_lines(&policy);
        assert_eq!(lines.len(), 3);
        assert!(lines.iter().all(|l| !l.contains("POLICY ")));
        assert!(
            session_scope_policy_lines(&SessionScopePolicy::default())[0]
                .starts_with("SESSIONS scope-policy deny-all")
        );
    }

    #[test]
    fn ingest_dataset_rejections_and_audit_line_omit_document() {
        let pol_state = load_client_policy(Some(PRODUCTION_POLICY));
        let mirror = cc("memory-mirror");
        let secret_doc = "CONFIDENTIAL_DOCUMENT_BODY_SHOULD_NOT_BE_LOGGED";

        // No dataset
        let no_ds = json!({"document": secret_doc});
        assert_eq!(
            authorize_tool_and_audit(&pol_state, &mirror, Some("ingest"), Some(&no_ds)),
            Err(POLICY_DENIED_MESSAGE)
        );
        assert_eq!(
            format_audit_policy_deny(
                Some("ingest"),
                Some(&mirror.client_id),
                no_ds.get("dataset")
            ),
            "AUDIT deny tool=ingest client=memory-mirror dataset=-"
        );

        // Foreign dataset
        let foreign_ds = json!({"document": secret_doc, "dataset": "other"});
        assert_eq!(
            authorize_tool_and_audit(&pol_state, &mirror, Some("ingest"), Some(&foreign_ds)),
            Err(POLICY_DENIED_MESSAGE)
        );
        let deny_line = format_audit_policy_deny(
            Some("ingest"),
            Some(&mirror.client_id),
            foreign_ds.get("dataset"),
        );
        assert_eq!(
            deny_line,
            "AUDIT deny tool=ingest client=memory-mirror dataset=other"
        );
        assert!(!deny_line.contains(secret_doc));

        // Non-string datasets
        for (ds, expected_tok) in [
            (json!(["file-memory"]), "<list>"),
            (json!(1), "<int>"),
            (json!({"x": 1}), "<dict>"),
        ] {
            let args = json!({"document": secret_doc, "dataset": ds});
            assert_eq!(
                authorize_tool_and_audit(&pol_state, &mirror, Some("ingest"), Some(&args)),
                Err(POLICY_DENIED_MESSAGE)
            );
            let line = format_audit_policy_deny(
                Some("ingest"),
                Some(&mirror.client_id),
                args.get("dataset"),
            );
            assert_eq!(
                line,
                format!("AUDIT deny tool=ingest client=memory-mirror dataset={expected_tok}")
            );
            assert!(!line.contains(secret_doc));
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_env_policies_fail_closed() {
        use std::os::unix::ffi::OsStrExt;
        let non_utf8 = OsStr::from_bytes(b"\xff\xfe");

        let client_pol = load_client_policy_os(Some(non_utf8));
        assert!(matches!(client_pol, ClientPolicyState::Invalid(_)));
        assert_eq!(
            authorize_tool(
                &client_pol,
                &cc("memory-mirror"),
                Some("ingest"),
                Some(&json!({"document": "x", "dataset": "file-memory"}))
            ),
            Err(POLICY_DENIED_MESSAGE)
        );
        assert_eq!(load_client_policy_os(None), ClientPolicyState::Unset);

        let sess_pol = load_session_scope_policy_os(Some(non_utf8));
        assert!(matches!(sess_pol, SessionScopePolicy::DenyAll(_)));
        assert_eq!(
            authorize_session_scope(&sess_pol, &human(), "sessions:read"),
            None
        );
    }
}
