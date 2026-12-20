//! Pure authentication and authorization types and signatures (`identity.py`).
//!
//! Owner: `S-A1`.
//!
//! W0-2 declares only the types and function signatures needed by downstream
//! streams (`S-A3` `server/src/sessions_gate.rs` and `--check-supersede`) so
//! `S-A1` can implement them without touching `lib.rs` or introducing a cyclic
//! dependency on `sessions::seam::SessionsGate`. No authentication logic lives
//! here yet.

use std::fmt;

use contracts::identity::Grant;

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

/// Pure identity and session-scope gate (`S-A1`).
///
/// `S-A3` wraps this struct in a local newtype in `server/src/sessions_gate.rs`
/// to implement `sessions::seam::SessionsGate` without adding a dependency from
/// `memory-core` to `sessions`.
#[derive(Clone, Debug, Default)]
pub struct IdentityGate;

impl IdentityGate {
    /// `proxy_secret_configured` (`identity.py:570`).
    pub fn proxy_secret_configured(&self) -> bool {
        todo!("W0-2 stub: implemented by S-A1")
    }

    /// `require_proxy_secret` + `parse_identity` (`identity.py:90,109`).
    pub fn identity(&self, _headers: &Headers) -> Result<Identity, GateDenied> {
        todo!("W0-2 stub: implemented by S-A1")
    }

    /// `authorize_session_scope` (`identity.py:540`).
    pub fn authorize(&self, _ident: &Identity, _scope: &str) -> Option<Option<String>> {
        todo!("W0-2 stub: implemented by S-A1")
    }

    /// `_audit_token` (`identity.py:443`).
    pub fn audit_token(&self, _value: &str) -> String {
        todo!("W0-2 stub: implemented by S-A1")
    }
}

/// Destructive-op authorization matrix (`identity.py:142`).
pub fn authorize_supersede(
    _grant: Option<Grant>,
    _agent: &str,
    _target_source_class: Option<&str>,
    _target_agent: Option<&str>,
) -> bool {
    todo!("W0-2 stub: implemented by S-A1")
}
