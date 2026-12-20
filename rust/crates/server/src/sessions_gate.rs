//! Adapter from `memory_core::identity::IdentityGate` to `sessions::seam::SessionsGate`.
//!
//! Owner: `S-A3` (wraps `IdentityGate` in a local newtype `CoreSessionsGate` so
//! `memory-core` does not depend on `sessions`).

use memory_core::identity::{GateDenied as CoreGateDenied, Identity as CoreIdentity, IdentityGate};
use sessions::seam::{GateDenied, Headers, Identity, SessionsGate};

#[derive(Clone, Debug)]
pub struct CoreSessionsGate(pub IdentityGate);

impl CoreSessionsGate {
    pub fn new(gate: IdentityGate) -> Self {
        Self(gate)
    }
}

fn to_seam_identity(ident: CoreIdentity) -> Identity {
    Identity {
        sub: ident.sub,
        client_id: ident.client_id,
        grant: ident.grant,
        agent: ident.agent,
    }
}

fn to_core_identity(ident: &Identity) -> CoreIdentity {
    CoreIdentity {
        sub: ident.sub.clone(),
        client_id: ident.client_id.clone(),
        grant: ident.grant.clone(),
        agent: ident.agent.clone(),
    }
}

fn to_seam_denied(denied: CoreGateDenied) -> GateDenied {
    match denied {
        CoreGateDenied::Unconfigured => GateDenied::Unconfigured,
        CoreGateDenied::Unauthenticated => GateDenied::Unauthenticated,
    }
}

impl SessionsGate for CoreSessionsGate {
    fn proxy_secret_configured(&self) -> bool {
        self.0.proxy_secret_configured()
    }

    fn identity(&self, headers: &Headers) -> Result<Identity, GateDenied> {
        self.0
            .identity(headers)
            .map(to_seam_identity)
            .map_err(to_seam_denied)
    }

    fn authorize(&self, ident: &Identity, scope: &str) -> Option<Option<String>> {
        self.0.authorize(&to_core_identity(ident), scope)
    }

    fn audit_token(&self, value: &str) -> String {
        self.0.audit_token(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use memory_core::policy::{SessionScopePolicy, load_session_scope_policy};

    #[test]
    fn gate_denies_when_unconfigured_and_wrong_secret() {
        let unconfigured =
            CoreSessionsGate::new(IdentityGate::new("", SessionScopePolicy::default()));
        assert!(!unconfigured.proxy_secret_configured());
        assert_eq!(
            unconfigured.identity(&vec![]),
            Err(GateDenied::Unconfigured)
        );

        let configured = CoreSessionsGate::new(IdentityGate::new(
            "top-secret",
            load_session_scope_policy(Some(
                r#"{"rules":[{"match":{"grant":"authorization_code"},"host":null,"scopes":["sessions:read"]}]}"#,
            )),
        ));
        assert!(configured.proxy_secret_configured());
        assert_eq!(
            configured.identity(&vec![("x-proxy-secret".into(), "wrong".into())]),
            Err(GateDenied::Unauthenticated)
        );
        let ok = configured
            .identity(&vec![
                ("x-proxy-secret".into(), "top-secret".into()),
                ("x-verified-sub".into(), "alice".into()),
                ("x-verified-client-id".into(), "claude".into()),
                ("x-verified-grant".into(), "authorization_code".into()),
            ])
            .unwrap();
        assert_eq!(ok.sub, "alice");
        assert_eq!(ok.agent, "alice");
        assert_eq!(configured.authorize(&ok, "sessions:read"), Some(None));
        assert_eq!(configured.authorize(&ok, "sessions:purge"), None);
    }
}
