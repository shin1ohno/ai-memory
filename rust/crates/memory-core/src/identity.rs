//! Pure authentication and authorization types and logic (`identity.py`).
//!
//! Owner: `S-A1`.
//!
//! Provenance is stamped server-side from the `X-Verified-*` headers injected by
//! the auth proxy (never from tool arguments), optionally gated by
//! `PROXY_SHARED_SECRET`. This module holds the pure identity, provenance,
//! destructive-op matrix (`authorize_supersede`), `IdentityGate`, and `AUDIT`
//! formatting without any HTTP or MCP framework dependency.

use std::ffi::OsStr;
use std::fmt;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use contracts::identity::{
    Grant, HEADER_CLIENT_ID, HEADER_GRANT, HEADER_PROXY_SECRET, HEADER_SUB, Provenance,
    SourceClass, agent as derive_agent, authorize_supersede as contract_authorize_supersede,
};
use serde_json::Value;

use crate::policy::{
    SESSION_SCOPE_POLICY_ENV, SessionScopePolicy, authorize_session_scope,
    load_session_scope_policy_os,
};
use crate::scoring::{format_iso_utc, now_unix_secs};

pub const PROXY_SHARED_SECRET_ENV: &str = "PROXY_SHARED_SECRET";
pub const PROXY_AUTH_ERROR_MESSAGE: &str = "request did not come through the auth proxy";

/// A request's headers, names as received.
pub type Headers = Vec<(String, String)>;

/// The verified identity injected by the auth proxy (`parse_identity`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub sub: String,
    pub client_id: String,
    pub grant: String,
    pub agent: String,
}

impl Identity {
    pub fn grant_enum(&self) -> Option<Grant> {
        Grant::from_header(&self.grant)
    }
}

/// Why the sessions gate refused a request before routing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateDenied {
    /// `PROXY_SHARED_SECRET` is unset: 403 `gate_unconfigured`.
    Unconfigured,
    /// Shared secret is missing or wrong: 401 `unauthenticated`.
    Unauthenticated,
}

impl fmt::Display for GateDenied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GateDenied::Unconfigured => f.write_str("gate unconfigured"),
            GateDenied::Unauthenticated => f.write_str("unauthenticated"),
        }
    }
}

impl std::error::Error for GateDenied {}

/// Raised when `PROXY_SHARED_SECRET` is configured for MCP calls and the
/// request did not carry the matching `X-Proxy-Secret` (`C-MCP-6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyAuthError;

impl fmt::Display for ProxyAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(PROXY_AUTH_ERROR_MESSAGE)
    }
}

impl std::error::Error for ProxyAuthError {}

/// Pure identity and session-scope gate (`S-A1`).
///
/// `S-A3` wraps this struct in a local newtype in `server/src/sessions_gate.rs`
/// to implement `sessions::seam::SessionsGate` without adding a dependency from
/// `memory-core` to `sessions`.
#[derive(Clone)]
pub struct IdentityGate {
    proxy_shared_secret: Vec<u8>,
    session_scope_policy: SessionScopePolicy,
}

impl fmt::Debug for IdentityGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secret_state = if self.proxy_shared_secret.is_empty() {
            "[unset]"
        } else {
            "[REDACTED]"
        };
        f.debug_struct("IdentityGate")
            .field("proxy_shared_secret", &secret_state)
            .field("session_scope_policy", &self.session_scope_policy)
            .finish()
    }
}

impl Default for IdentityGate {
    fn default() -> Self {
        Self::from_env()
    }
}

impl IdentityGate {
    pub fn new(
        proxy_shared_secret: impl Into<String>,
        session_scope_policy: SessionScopePolicy,
    ) -> Self {
        IdentityGate {
            proxy_shared_secret: proxy_shared_secret.into().into_bytes(),
            session_scope_policy,
        }
    }

    pub fn from_env() -> Self {
        let secret_os = std::env::var_os(PROXY_SHARED_SECRET_ENV);
        let policy_os = std::env::var_os(SESSION_SCOPE_POLICY_ENV);
        Self::from_env_values(secret_os.as_deref(), policy_os.as_deref())
    }

    pub fn from_env_values(
        proxy_shared_secret: Option<&OsStr>,
        session_scope_policy: Option<&OsStr>,
    ) -> Self {
        let secret = proxy_shared_secret
            .map(|os| os.as_encoded_bytes().to_vec())
            .unwrap_or_default();
        let session_scope_policy = load_session_scope_policy_os(session_scope_policy);
        IdentityGate {
            proxy_shared_secret: secret,
            session_scope_policy,
        }
    }

    pub fn session_scope_policy(&self) -> &SessionScopePolicy {
        &self.session_scope_policy
    }

    /// `proxy_secret_configured` (`identity.py:570`).
    pub fn proxy_secret_configured(&self) -> bool {
        !self.proxy_shared_secret.is_empty()
    }

    /// `require_proxy_secret` + `parse_identity` (`identity.py:90,109`) for the
    /// sessions gate, where an unset `PROXY_SHARED_SECRET` fails closed as
    /// `GateDenied::Unconfigured` (403).
    pub fn identity(&self, headers: &Headers) -> Result<Identity, GateDenied> {
        if self.proxy_shared_secret.is_empty() {
            eprintln!("AUDIT proxy_secret_unconfigured");
            return Err(GateDenied::Unconfigured);
        }
        if !verify_proxy_secret(headers, &self.proxy_shared_secret) {
            eprintln!("AUDIT proxy_secret_rejected");
            return Err(GateDenied::Unauthenticated);
        }
        Ok(parse_identity_headers(headers))
    }

    /// `require_proxy_secret` + `parse_identity` (`identity.py:90,109`) for MCP
    /// `tools/call`, where an unset `PROXY_SHARED_SECRET` is a no-op and a
    /// mismatch fails closed with [`ProxyAuthError`].
    pub fn parse_mcp_identity(&self, headers: &Headers) -> Result<Identity, ProxyAuthError> {
        require_proxy_secret_bytes(headers, &self.proxy_shared_secret)?;
        Ok(parse_identity_headers(headers))
    }

    /// `authorize_session_scope` (`identity.py:540`).
    pub fn authorize(&self, ident: &Identity, scope: &str) -> Option<Option<String>> {
        authorize_session_scope(&self.session_scope_policy, ident, scope)
    }

    /// `_audit_token` (`identity.py:443`).
    pub fn audit_token(&self, value: &str) -> String {
        audit_token(Some(value))
    }
}

/// Case-insensitive header lookup (`identity.py:69`). Returns `""` when absent.
pub fn get_header<'a>(headers: &'a Headers, name: &str) -> &'a str {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .unwrap_or("")
}

fn verify_proxy_secret(headers: &Headers, expected: &[u8]) -> bool {
    let got = get_header(headers, HEADER_PROXY_SECRET);
    if got.is_empty() {
        return false;
    }
    verify_slices_are_equal(got.as_bytes(), expected).is_ok()
}

fn require_proxy_secret_bytes(
    headers: &Headers,
    proxy_shared_secret: &[u8],
) -> Result<(), ProxyAuthError> {
    if proxy_shared_secret.is_empty() {
        return Ok(());
    }
    if !verify_proxy_secret(headers, proxy_shared_secret) {
        eprintln!("AUDIT proxy_secret_rejected");
        return Err(ProxyAuthError);
    }
    Ok(())
}

/// Reject requests that did not come through the trusted proxy when
/// `proxy_shared_secret` is non-empty (`identity.py:90`).
pub fn require_proxy_secret(
    headers: &Headers,
    proxy_shared_secret: &str,
) -> Result<(), ProxyAuthError> {
    require_proxy_secret_bytes(headers, proxy_shared_secret.as_bytes())
}

/// Read the three `X-Verified-*` headers and derive the provenance `agent`
/// without checking `PROXY_SHARED_SECRET`.
fn parse_identity_headers(headers: &Headers) -> Identity {
    let sub = get_header(headers, HEADER_SUB).to_owned();
    let client_id = get_header(headers, HEADER_CLIENT_ID).to_owned();
    let grant = get_header(headers, HEADER_GRANT).to_owned();
    let agent = derive_agent(Grant::from_header(&grant), &sub, &client_id);
    Identity {
        sub,
        client_id,
        grant,
        agent,
    }
}

/// `require_proxy_secret` + `parse_identity_headers` (`identity.py:109`).
pub fn parse_identity(
    headers: &Headers,
    proxy_shared_secret: &str,
) -> Result<Identity, ProxyAuthError> {
    require_proxy_secret(headers, proxy_shared_secret)?;
    Ok(parse_identity_headers(headers))
}

/// Build the `provenance` sub-document stamped server-side (`identity.py:128`).
pub fn build_provenance(
    ident: &Identity,
    session_id: &str,
    source_class: SourceClass,
) -> Provenance {
    let written_at = format_iso_utc(now_unix_secs() as i64);
    build_provenance_at(ident, session_id, source_class, written_at)
}

/// Deterministic variant of [`build_provenance`] for tests.
pub fn build_provenance_at(
    ident: &Identity,
    session_id: &str,
    source_class: SourceClass,
    written_at: impl Into<String>,
) -> Provenance {
    let agent = if ident.agent.is_empty() {
        "unknown".to_owned()
    } else {
        ident.agent.clone()
    };
    Provenance {
        agent,
        session_id: session_id.to_owned(),
        source_class,
        written_at: written_at.into(),
    }
}

/// Destructive-op authorization matrix (`identity.py:142`, `C-MCP-8`).
pub fn authorize_supersede(
    grant: Option<Grant>,
    agent: &str,
    target_source_class: Option<&str>,
    target_agent: Option<&str>,
) -> bool {
    contract_authorize_supersede(grant, agent, target_source_class, target_agent)
}

fn sanitize_supersede_field(value: &str) -> String {
    value.chars().filter(|ch| !ch.is_control()).collect()
}

/// Format an audit line for supersede/revise (`identity.py:160`), stripping only
/// control characters (including newlines) while keeping `=`, `,`, `+`, and the
/// full `id` without 64-character truncation.
pub fn format_audit_supersede(target_id: &str, agent: &str, grant: Option<Grant>) -> String {
    let grant_str = grant.map(Grant::as_str).unwrap_or("none");
    format!(
        "AUDIT supersede id={} by={} grant={}",
        sanitize_supersede_field(target_id),
        sanitize_supersede_field(agent),
        sanitize_supersede_field(grant_str),
    )
}

/// Emit an audit line for every supersede/revise (`identity.py:160`).
pub fn audit_supersede(target_id: &str, agent: &str, grant: Option<Grant>) {
    eprintln!("{}", format_audit_supersede(target_id, agent, grant));
}

fn is_safe_audit_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b':' | b'/' | b'-')
}

/// Render a client-controlled string safely on one `AUDIT` log line
/// (`identity.py:443`). Replaces characters outside `[A-Za-z0-9._@:/-]` with
/// `?` and truncates at 64 Unicode scalar values with `...`.
pub fn audit_token(value: Option<&str>) -> String {
    let Some(raw) = value else {
        return "-".to_owned();
    };
    if raw.is_empty() {
        return "-".to_owned();
    }
    let mut out = String::with_capacity(raw.len().min(67));
    for (count, ch) in raw.chars().enumerate() {
        if count == 64 {
            out.push_str("...");
            return out;
        }
        if ch.is_ascii() && is_safe_audit_byte(ch as u8) {
            out.push(ch);
        } else {
            out.push('?');
        }
    }
    out
}

/// Render an arbitrary JSON value safely for `AUDIT deny` (`identity.py:448`).
/// Non-string values emit only their type name (`<list>`, `<dict>`, `<int>`,
/// `<float>`, `<bool>`), matching Python.
pub fn audit_token_json(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "-".to_owned(),
        Some(Value::String(s)) => audit_token(Some(s.as_str())),
        Some(Value::Array(_)) => "<list>".to_owned(),
        Some(Value::Object(_)) => "<dict>".to_owned(),
        Some(Value::Bool(_)) => "<bool>".to_owned(),
        Some(Value::Number(n)) => {
            if n.is_i64() || n.is_u64() {
                "<int>".to_owned()
            } else {
                "<float>".to_owned()
            }
        }
    }
}

/// Format one `AUDIT deny` line (`identity.py:456`).
pub fn format_audit_policy_deny(
    tool: Option<&str>,
    client: Option<&str>,
    dataset: Option<&Value>,
) -> String {
    format!(
        "AUDIT deny tool={} client={} dataset={}",
        audit_token(tool),
        audit_token(client),
        audit_token_json(dataset),
    )
}

/// One line per policy refusal (`identity.py:456`). Carries tool, client, and
/// dataset only — never the arguments, which may hold the document itself.
pub fn audit_policy_deny(tool: Option<&str>, client: Option<&str>, dataset: Option<&Value>) {
    eprintln!("{}", format_audit_policy_deny(tool, client, dataset));
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn identity_gate_requires_configured_secret_and_constant_time_match() {
        let unconfigured = IdentityGate::new("", SessionScopePolicy::default());
        assert!(!unconfigured.proxy_secret_configured());
        assert_eq!(
            unconfigured.identity(&vec![]),
            Err(GateDenied::Unconfigured)
        );

        let gate = IdentityGate::new("top-secret-value", SessionScopePolicy::default());
        assert!(gate.proxy_secret_configured());
        assert!(!format!("{gate:?}").contains("top-secret-value"));

        // Missing or wrong secret is rejected without echoing the secret.
        assert_eq!(gate.identity(&vec![]), Err(GateDenied::Unauthenticated));
        assert_eq!(
            gate.identity(&vec![("X-Proxy-Secret".into(), "wrong".into())]),
            Err(GateDenied::Unauthenticated)
        );
        assert_eq!(
            gate.identity(&vec![("X-Proxy-Secret".into(), "top-secret-valuX".into())]),
            Err(GateDenied::Unauthenticated)
        );

        let headers = vec![
            ("x-proxy-secret".into(), "top-secret-value".into()),
            ("X-Verified-Sub".into(), "alice@example.com".into()),
            ("X-Verified-Client-Id".into(), "claude-ai".into()),
            ("X-Verified-Grant".into(), "authorization_code".into()),
        ];
        let ident = gate.identity(&headers).unwrap();
        assert_eq!(
            ident,
            Identity {
                sub: "alice@example.com".into(),
                client_id: "claude-ai".into(),
                grant: "authorization_code".into(),
                agent: "alice@example.com".into(),
            }
        );
    }

    #[test]
    fn mcp_identity_allows_unset_secret_and_rejects_mismatch() {
        let headers = vec![
            ("X-Verified-Sub".into(), "memory-mirror".into()),
            ("X-Verified-Client-Id".into(), "memory-mirror".into()),
            ("X-Verified-Grant".into(), "client_credentials".into()),
        ];
        let ident = parse_identity(&headers, "").unwrap();
        assert_eq!(ident.agent, "memory-mirror");

        let err = parse_identity(&headers, "secret").unwrap_err();
        assert_eq!(
            err.to_string(),
            "request did not come through the auth proxy"
        );

        let mut with_secret = headers.clone();
        with_secret.push(("X-Proxy-Secret".into(), "secret".into()));
        assert_eq!(parse_identity(&with_secret, "secret").unwrap(), ident);
    }

    #[test]
    fn parse_identity_agent_fallbacks_match_python() {
        let empty = parse_identity_headers(&vec![]);
        assert_eq!(empty.agent, "unknown-user");

        let cc_empty = parse_identity_headers(&vec![(
            "X-Verified-Grant".into(),
            "client_credentials".into(),
        )]);
        assert_eq!(cc_empty.agent, "unknown-client");

        let cc_ok = parse_identity_headers(&vec![
            ("X-Verified-Grant".into(), "client_credentials".into()),
            ("X-Verified-Client-Id".into(), "memory-mirror".into()),
            ("X-Verified-Sub".into(), "ignored".into()),
        ]);
        assert_eq!(cc_ok.agent, "memory-mirror");

        let authz_ok = parse_identity_headers(&vec![
            ("X-Verified-Grant".into(), "authorization_code".into()),
            ("X-Verified-Client-Id".into(), "claude-ai".into()),
            ("X-Verified-Sub".into(), "owner@example.com".into()),
        ]);
        assert_eq!(authz_ok.agent, "owner@example.com");
    }

    #[test]
    fn build_provenance_stamps_server_side_fields() {
        let ident = Identity {
            sub: "owner@example.com".into(),
            client_id: "claude-ai".into(),
            grant: "authorization_code".into(),
            agent: "owner@example.com".into(),
        };
        let prov = build_provenance_at(
            &ident,
            "sess-1",
            SourceClass::UserStated,
            "2026-12-21T00:00:00Z",
        );
        assert_eq!(prov.agent, "owner@example.com");
        assert_eq!(prov.session_id, "sess-1");
        assert_eq!(prov.source_class, SourceClass::UserStated);
        assert_eq!(prov.written_at, "2026-12-21T00:00:00Z");

        let blank_ident = Identity {
            sub: String::new(),
            client_id: String::new(),
            grant: String::new(),
            agent: String::new(),
        };
        let fallback = build_provenance(&blank_ident, "", SourceClass::ToolOutput);
        assert_eq!(fallback.agent, "unknown");
        assert_eq!(fallback.session_id, "");
        assert!(fallback.written_at.ends_with('Z'));
    }

    #[test]
    fn authorize_supersede_matrix_3x3() {
        // user-stated: only authorization_code
        assert!(authorize_supersede(
            Some(Grant::AuthorizationCode),
            "owner",
            Some("user-stated"),
            Some("owner")
        ));
        assert!(!authorize_supersede(
            Some(Grant::ClientCredentials),
            "memory-mirror",
            Some("user-stated"),
            Some("memory-mirror")
        ));
        assert!(!authorize_supersede(
            None,
            "owner",
            Some("user-stated"),
            Some("owner")
        ));

        // tool-output / reflection: authorization_code allows any; client_credentials only own agent
        for sc in [Some("tool-output"), Some("reflection"), None] {
            assert!(authorize_supersede(
                Some(Grant::AuthorizationCode),
                "owner",
                sc,
                Some("memory-mirror")
            ));
            assert!(authorize_supersede(
                Some(Grant::ClientCredentials),
                "memory-mirror",
                sc,
                Some("memory-mirror")
            ));
            assert!(!authorize_supersede(
                Some(Grant::ClientCredentials),
                "memory-mirror",
                sc,
                Some("other-agent")
            ));
            assert!(!authorize_supersede(
                Some(Grant::ClientCredentials),
                "",
                sc,
                Some("")
            ));
            assert!(!authorize_supersede(
                None,
                "memory-mirror",
                sc,
                Some("memory-mirror")
            ));
        }
    }

    #[test]
    fn audit_token_sanitizes_and_truncates() {
        assert_eq!(audit_token(None), "-");
        assert_eq!(audit_token(Some("")), "-");
        assert_eq!(audit_token(Some("memory-mirror")), "memory-mirror");
        assert_eq!(
            audit_token(Some("evil\nAUDIT forged line")),
            "evil?AUDIT?forged?line"
        );
        let long = "x".repeat(200);
        assert_eq!(audit_token(Some(&long)), format!("{}...", "x".repeat(64)));
        // Multi-byte UTF-8 characters are replaced by '?' and counted as scalar values.
        let jp = "あ".repeat(65);
        assert_eq!(audit_token(Some(&jp)), format!("{}...", "?".repeat(64)));

        assert_eq!(audit_token_json(None), "-");
        assert_eq!(audit_token_json(Some(&Value::Null)), "-");
        assert_eq!(audit_token_json(Some(&json!(["file-memory"]))), "<list>");
        assert_eq!(audit_token_json(Some(&json!({"k": 1}))), "<dict>");
        assert_eq!(audit_token_json(Some(&json!(123))), "<int>");
        assert_eq!(audit_token_json(Some(&json!(1.5))), "<float>");
        assert_eq!(audit_token_json(Some(&json!(true))), "<bool>");
        assert_eq!(audit_token_json(Some(&json!("file-memory"))), "file-memory");
    }

    #[test]
    fn audit_supersede_strips_control_chars_keeps_symbols_and_full_id() {
        let long_id = format!("{}=,+", "a".repeat(80));
        let line = format_audit_supersede(
            &format!("{long_id}\nAUDIT forged=1"),
            "user+1@example.com\r\x00",
            Some(Grant::AuthorizationCode),
        );
        assert_eq!(
            line,
            format!(
                "AUDIT supersede id={long_id}AUDIT forged=1 by=user+1@example.com grant=authorization_code"
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn identity_gate_from_env_non_utf8_fails_closed() {
        use std::os::unix::ffi::OsStrExt;
        let non_utf8 = OsStr::from_bytes(b"\xff\xfe");
        let gate = IdentityGate::from_env_values(Some(non_utf8), Some(non_utf8));
        assert!(gate.proxy_secret_configured());
        assert!(!format!("{gate:?}").contains("ff"));
        let headers = vec![
            ("X-Proxy-Secret".into(), "anything".into()),
            ("X-Verified-Grant".into(), "authorization_code".into()),
            ("X-Verified-Sub".into(), "owner@example.com".into()),
        ];
        assert_eq!(gate.identity(&headers), Err(GateDenied::Unauthenticated));
        assert_eq!(gate.parse_mcp_identity(&headers), Err(ProxyAuthError));
        assert!(matches!(
            gate.session_scope_policy(),
            SessionScopePolicy::DenyAll(r) if r.contains("non-UTF-8")
        ));
    }
}
