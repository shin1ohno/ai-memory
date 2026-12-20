use std::collections::HashSet;
use std::env;

use contracts::http::resource_id as default_resource_id;

/// Runtime configuration for `ai-memory-auth-proxy`.
#[derive(Clone, Debug)]
pub struct Config {
    pub oidc_issuer: String,
    pub oidc_jwks_url: String,
    pub upstream_url: String,
    pub upstream_sessions_url: Option<String>,
    pub port: u16,
    pub path_prefix: String,
    pub resource_id: String,
    pub resource_metadata_url: String,
    pub memory_audiences: HashSet<String>,
    pub allowed_subs: HashSet<String>,
    pub allowed_client_ids: HashSet<String>,
    pub proxy_shared_secret: String,
}

impl Config {
    /// Load configuration from process environment variables.
    pub fn from_env() -> Result<Self, String> {
        let oidc_issuer = env_or("OIDC_ISSUER", "https://mcp.ohno.be")?;
        let oidc_jwks_url = env_or("OIDC_JWKS_URL", "https://mcp.ohno.be/.well-known/jwks.json")?;
        let upstream_url = env_or("UPSTREAM_URL", "http://openmemory-api:8765")?;
        let upstream_sessions_url = env_non_empty("UPSTREAM_SESSIONS_URL")?;
        let port_raw = env_or("PORT", "8766")?;
        let port: u16 = port_raw
            .parse()
            .map_err(|e| format!("invalid PORT {port_raw:?}: {e}"))?;
        let path_prefix = env_or("PATH_PREFIX", "")?;
        let resource_id_env = env_or("RESOURCE_ID", "")?;
        let metadata_url_env = env_or("RESOURCE_METADATA_URL", "")?;
        let (resource_id, resource_metadata_url) = resolve_resource_urls(
            &oidc_issuer,
            &path_prefix,
            &resource_id_env,
            &metadata_url_env,
        );

        let proxy_shared_secret = env_or("PROXY_SHARED_SECRET", "")?;
        if !proxy_shared_secret.is_empty()
            && reqwest::header::HeaderValue::from_str(&proxy_shared_secret).is_err()
        {
            return Err("PROXY_SHARED_SECRET is not a valid HTTP header value".to_owned());
        }

        Ok(Self {
            oidc_issuer,
            oidc_jwks_url,
            upstream_url,
            upstream_sessions_url,
            port,
            path_prefix,
            resource_id,
            resource_metadata_url,
            memory_audiences: parse_csv_set(&env_or("MEMORY_AUDIENCES", "")?),
            allowed_subs: parse_csv_set(&env_or("ALLOWED_SUBS", "")?),
            allowed_client_ids: parse_csv_set(&env_or("ALLOWED_CLIENT_IDS", "")?),
            proxy_shared_secret,
        })
    }

    /// Select the upstream base URL for a raw request target (path + optional query).
    ///
    /// Routes clean `/sessions/v1/...` paths (no `%`, no `.` or `..` segments) to
    /// `UPSTREAM_SESSIONS_URL` when configured, and everything else to `UPSTREAM_URL`.
    pub fn upstream_for_target(&self, raw_target: &str) -> &str {
        if let Some(ref sessions_url) = self.upstream_sessions_url
            && is_clean_sessions_path(raw_target)
        {
            return sessions_url;
        }
        &self.upstream_url
    }

    /// `WWW-Authenticate` header value for 401 responses (C-HTTP-4).
    pub fn www_authenticate(&self, invalid_token: bool) -> String {
        if invalid_token {
            format!(
                "Bearer error=\"invalid_token\", resource_metadata=\"{}\"",
                self.resource_metadata_url
            )
        } else {
            format!(
                "Bearer resource_metadata=\"{}\"",
                self.resource_metadata_url
            )
        }
    }
}

/// Resolve `(resource_id, resource_metadata_url)` per C-HTTP-3 and C-HTTP-4.
pub fn resolve_resource_urls(
    issuer: &str,
    path_prefix: &str,
    resource_id: &str,
    metadata_url: &str,
) -> (String, String) {
    let metadata_base = default_resource_id(issuer, path_prefix);
    let trimmed_resource = resource_id.trim();
    let resolved_resource = if trimmed_resource.is_empty() {
        metadata_base.clone()
    } else {
        trimmed_resource.to_owned()
    };
    let trimmed_metadata = metadata_url.trim();
    let resolved_metadata = if trimmed_metadata.is_empty() {
        format!("{metadata_base}/.well-known/oauth-protected-resource")
    } else {
        trimmed_metadata.to_owned()
    };
    (resolved_resource, resolved_metadata)
}

/// Return true when `raw_target`'s path starts with `/sessions/v1/` without `%`, `\`, or `.`/`..` segments.
pub fn is_clean_sessions_path(raw_target: &str) -> bool {
    let path = raw_target.split('?').next().unwrap_or("");
    path.starts_with(contracts::http::SESSIONS_PATH_PREFIX)
        && !path.contains('%')
        && !path.contains('\\')
        && !path.split('/').any(|seg| seg == "." || seg == "..")
}

pub(crate) fn decode_env_var(
    res: Result<String, env::VarError>,
    name: &str,
    default: &str,
) -> Result<String, String> {
    match res {
        Ok(v) => Ok(v),
        Err(env::VarError::NotPresent) => Ok(default.to_owned()),
        Err(env::VarError::NotUnicode(_)) => {
            Err(format!("environment variable {name} is not valid UTF-8"))
        }
    }
}

fn env_or(name: &str, default: &str) -> Result<String, String> {
    decode_env_var(env::var(name), name, default)
}

fn env_non_empty(name: &str) -> Result<Option<String>, String> {
    let val = decode_env_var(env::var(name), name, "")?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_owned()))
    }
}

fn parse_csv_set(raw: &str) -> HashSet<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}
