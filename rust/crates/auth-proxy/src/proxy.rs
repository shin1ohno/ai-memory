use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use contracts::http::{
    BODY_LIMIT_DEFAULT, CORS_HEADERS, FORWARDING, HEALTH_PATH, HOP_BY_HOP, JSONRPC_FORBIDDEN,
    JSONRPC_UNAUTHORIZED, JSONRPC_UPSTREAM_ERROR, PROTECTED_RESOURCE_CACHE_CONTROL,
    PROTECTED_RESOURCE_PATH, ProtectedResourceMetadata, WELL_KNOWN_PREFIX, body_limit,
    content_encoding_allowed, forwarded_proto,
};
use contracts::identity::{
    Grant, HEADER_CLIENT_ID, HEADER_GRANT, HEADER_PROXY_SECRET, HEADER_SUB, HEADER_VERIFIED_PREFIX,
};
use futures_util::StreamExt;
use http_body_util::BodyExt;
use reqwest::Client;
use serde_json::json;

use crate::config::Config;
use crate::jwt::TokenVerifier;

const UPSTREAM_CONNECT_TIMEOUT_SECS: u64 = 10;
const UPSTREAM_TOTAL_TIMEOUT_SECS: u64 = 300;

/// Shared application state for the auth-proxy router.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub verifier: Arc<TokenVerifier>,
    pub upstream_client: Client,
}

impl AppState {
    pub fn new(config: Config, verifier: TokenVerifier) -> Result<Self, String> {
        if !config.proxy_shared_secret.is_empty()
            && reqwest::header::HeaderValue::from_str(&config.proxy_shared_secret).is_err()
        {
            return Err("PROXY_SHARED_SECRET is not a valid HTTP header value".to_owned());
        }
        let upstream_client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(UPSTREAM_CONNECT_TIMEOUT_SECS))
            .build()
            .map_err(|e| format!("failed to build upstream HTTP client: {e}"))?;
        Ok(Self {
            config: Arc::new(config),
            verifier: Arc::new(verifier),
            upstream_client,
        })
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new().fallback(handle).with_state(state)
}

async fn handle(State(state): State<AppState>, req: Request<Body>) -> Response {
    let (parts, body) = req.into_parts();
    let peer_addr = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let method = parts.method.clone();
    let path = parts.uri.path().to_owned();

    // C-HTTP-10: log method and path only, never query strings.
    tracing::info!(method = %method, path = %path, "Incoming request");

    // C-HTTP-1: CORS preflight — no auth required, never forwarded.
    if method == axum::http::Method::OPTIONS {
        return cors_empty(StatusCode::NO_CONTENT);
    }

    // C-HTTP-2: Health endpoint — no auth required, method not checked (except OPTIONS above).
    if path == HEALTH_PATH {
        return json_response(StatusCode::OK, &json!({ "status": "ok" }), &[]);
    }

    // C-HTTP-3: .well-known — no auth required, never forwarded.
    if path.starts_with(WELL_KNOWN_PREFIX) {
        if path == PROTECTED_RESOURCE_PATH {
            let metadata = ProtectedResourceMetadata {
                resource: state.config.resource_id.clone(),
                authorization_servers: vec![state.config.oidc_issuer.clone()],
                scopes_supported: vec![
                    "mcp:read".to_owned(),
                    "mcp:write".to_owned(),
                    "mcp:admin".to_owned(),
                ],
                bearer_methods_supported: vec!["header".to_owned()],
            };
            return json_response(
                StatusCode::OK,
                &metadata,
                &[(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static(PROTECTED_RESOURCE_CACHE_CONTROL),
                )],
            );
        }
        return json_response(StatusCode::NOT_FOUND, &json!({ "error": "not_found" }), &[]);
    }

    // C-HTTP-4: Authenticate via case-sensitive `Bearer ` prefix.
    let auth_header = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let Some(token) = auth_header.strip_prefix("Bearer ") else {
        tracing::info!(method = %method, path = %path, "Missing Bearer token");
        let www_auth = state.config.www_authenticate(false);
        return jsonrpc_error(
            StatusCode::UNAUTHORIZED,
            JSONRPC_UNAUTHORIZED,
            "unauthorized",
            Some(&www_auth),
        );
    };

    let Some(claims) = state.verifier.verify(token).await else {
        tracing::warn!(method = %method, path = %path, "Invalid Bearer token");
        let www_auth = state.config.www_authenticate(true);
        return jsonrpc_error(
            StatusCode::UNAUTHORIZED,
            JSONRPC_UNAUTHORIZED,
            "invalid_token",
            Some(&www_auth),
        );
    };

    tracing::info!(method = %method, path = %path, sub = ?claims.sub, "Authenticated");

    // C-JWT-4: Grant classification & audience/subject matrix.
    if !state.config.memory_audiences.is_empty() {
        match claims.grant {
            Grant::ClientCredentials => {
                let aud_ok = claims
                    .aud
                    .iter()
                    .any(|a| state.config.memory_audiences.contains(a));
                let client_ok = state.config.allowed_client_ids.contains(&claims.client_id);
                if !aud_ok || !client_ok {
                    tracing::warn!(
                        client_id = ?claims.client_id,
                        method = %method,
                        path = %path,
                        "forbidden_audience"
                    );
                    return jsonrpc_error(
                        StatusCode::FORBIDDEN,
                        JSONRPC_FORBIDDEN,
                        "forbidden_audience",
                        None,
                    );
                }
            }
            Grant::AuthorizationCode => {
                if !state.config.allowed_subs.contains(&claims.sub) {
                    tracing::warn!(
                        sub = ?claims.sub,
                        method = %method,
                        path = %path,
                        "forbidden_subject"
                    );
                    return jsonrpc_error(
                        StatusCode::FORBIDDEN,
                        JSONRPC_FORBIDDEN,
                        "forbidden_subject",
                        None,
                    );
                }
            }
        }
    }

    // C-HTTP-6: Content-Encoding check runs after auth/matrix and before body is read.
    for ce_val in parts.headers.get_all(header::CONTENT_ENCODING) {
        let Ok(ce_str) = ce_val.to_str() else {
            tracing::warn!(method = %method, path = %path, "Non-UTF8 Content-Encoding rejected");
            return json_response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                &json!({ "error": "unsupported_content_encoding" }),
                &[],
            );
        };
        if !content_encoding_allowed(ce_str) {
            tracing::warn!(
                content_encoding = %ce_str,
                method = %method,
                path = %path,
                "Unsupported Content-Encoding rejected"
            );
            return json_response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                &json!({ "error": "unsupported_content_encoding" }),
                &[],
            );
        }
    }

    // C-HTTP-9: raw path and query, dropping an empty trailing `?`.
    let path_qs = match parts.uri.path_and_query() {
        Some(pq) => {
            let s = pq.as_str();
            if parts.uri.query() == Some("") {
                s.strip_suffix('?').unwrap_or(s)
            } else {
                s
            }
        }
        None => "/",
    };

    // C-HTTP-5: Bounded body read (reject backslash paths from 8 MiB sessions limit per D3).
    let raw_no_query = path_qs.split('?').next().unwrap_or("");
    let limit = if raw_no_query.contains('\\') {
        BODY_LIMIT_DEFAULT
    } else {
        body_limit(path_qs)
    };
    if let Some(cl_val) = parts.headers.get(header::CONTENT_LENGTH)
        && let Ok(cl_str) = cl_val.to_str()
        && let Ok(cl) = cl_str.trim().parse::<usize>()
        && cl > limit
    {
        tracing::warn!(limit = limit, content_length = cl, method = %method, path = %path, "Body over limit");
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            &json!({ "error": "too_large" }),
            &[],
        );
    }

    let has_body_framing = parts.headers.contains_key(header::CONTENT_LENGTH)
        || parts.headers.contains_key(header::TRANSFER_ENCODING);
    let mut body_buf = Vec::new();
    let mut body_stream = body;
    while let Some(frame_res) = body_stream.frame().await {
        let Ok(frame) = frame_res else {
            tracing::warn!(method = %method, path = %path, "Failed reading request body");
            return json_response(
                StatusCode::BAD_REQUEST,
                &json!({ "error": "invalid_body" }),
                &[],
            );
        };
        if let Some(data) = frame.data_ref() {
            if body_buf.len().saturating_add(data.len()) > limit {
                tracing::warn!(limit = limit, method = %method, path = %path, "Body stream exceeded limit");
                return json_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    &json!({ "error": "too_large" }),
                    &[],
                );
            }
            body_buf.extend_from_slice(data);
        }
    }

    // C-HTTP-7: Header rewriting.
    let mut fwd_headers = reqwest::header::HeaderMap::new();
    for (name, value) in &parts.headers {
        let lower = name.as_str().to_ascii_lowercase();
        if HOP_BY_HOP.contains(&lower.as_str())
            || FORWARDING.contains(&lower.as_str())
            || lower.starts_with(HEADER_VERIFIED_PREFIX)
            || lower == HEADER_PROXY_SECRET
            || lower == "content-length"
        {
            continue;
        }
        if let (Ok(rname), Ok(rval)) = (
            reqwest::header::HeaderName::from_bytes(name.as_str().as_bytes()),
            reqwest::header::HeaderValue::from_bytes(value.as_bytes()),
        ) {
            // `insert` replaces any earlier value so repeated headers keep only their last value.
            fwd_headers.insert(rname, rval);
        }
    }

    let claimed_proto = parts
        .headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let proto = forwarded_proto(claimed_proto, "http");
    fwd_headers.insert(
        reqwest::header::HeaderName::from_static("x-forwarded-proto"),
        reqwest::header::HeaderValue::from_static(proto),
    );
    if let Some(addr) = peer_addr
        && let Ok(val) = reqwest::header::HeaderValue::from_str(&addr.ip().to_string())
    {
        fwd_headers.insert(
            reqwest::header::HeaderName::from_static("x-forwarded-for"),
            val,
        );
    }

    if !insert_verified_header(&mut fwd_headers, HEADER_SUB, &claims.sub)
        || !insert_verified_header(&mut fwd_headers, HEADER_CLIENT_ID, &claims.client_id)
        || !insert_verified_header(&mut fwd_headers, HEADER_GRANT, claims.grant.as_str())
    {
        tracing::warn!(method = %method, path = %path, "Invalid characters in verified claims");
        return jsonrpc_error(
            StatusCode::UNAUTHORIZED,
            JSONRPC_UNAUTHORIZED,
            "invalid_token",
            Some(&state.config.www_authenticate(true)),
        );
    }

    if !state.config.proxy_shared_secret.is_empty()
        && let Ok(secret_val) =
            reqwest::header::HeaderValue::from_str(&state.config.proxy_shared_secret)
    {
        fwd_headers.insert(
            reqwest::header::HeaderName::from_static(HEADER_PROXY_SECRET),
            secret_val,
        );
    }

    // Forward to UPSTREAM_SESSIONS_URL (for clean /sessions/v1/...) or UPSTREAM_URL.
    let upstream_base = state
        .config
        .upstream_for_target(path_qs)
        .trim_end_matches('/');
    let upstream_url = format!("{upstream_base}{path_qs}");
    let Ok(req_method) = reqwest::Method::from_bytes(method.as_str().as_bytes()) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "invalid_method" }),
            &[],
        );
    };

    let mut req_builder = state
        .upstream_client
        .request(req_method, &upstream_url)
        .headers(fwd_headers)
        .timeout(Duration::from_secs(UPSTREAM_TOTAL_TIMEOUT_SECS));

    if !body_buf.is_empty() || has_body_framing {
        req_builder = req_builder.body(body_buf);
    }

    let upstream_resp = match req_builder.send().await {
        Ok(resp) => resp,
        Err(err) => {
            // C-HTTP-10: never include upstream_url/query in logs.
            tracing::error!(
                method = %method,
                path = %path,
                is_timeout = err.is_timeout(),
                is_connect = err.is_connect(),
                "Upstream request failed"
            );
            return jsonrpc_error(
                StatusCode::BAD_GATEWAY,
                JSONRPC_UPSTREAM_ERROR,
                "upstream_error",
                None,
            );
        }
    };

    let upstream_status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = upstream_resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();

    tracing::info!(
        status = upstream_status.as_u16(),
        content_type = %content_type,
        method = %method,
        path = %path,
        "Upstream responded"
    );

    // C-HTTP-7: Response header rewriting.
    let mut resp_headers = HeaderMap::new();
    for (name, value) in upstream_resp.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        if HOP_BY_HOP.contains(&lower.as_str()) {
            continue;
        }
        if let (Ok(aname), Ok(aval)) = (
            HeaderName::from_bytes(name.as_str().as_bytes()),
            HeaderValue::from_bytes(value.as_bytes()),
        ) {
            resp_headers.insert(aname, aval);
        }
    }
    apply_cors_headers(&mut resp_headers);

    // C-HTTP-8: Stream SSE chunk by chunk; dropping Body closes upstream.
    if content_type.contains("text/event-stream") {
        let log_method = method.clone();
        let log_path = path.clone();
        let stream = upstream_resp.bytes_stream().map(move |item| {
            if let Err(ref err) = item {
                tracing::warn!(
                    method = %log_method,
                    path = %log_path,
                    is_timeout = err.is_timeout(),
                    "SSE stream broken"
                );
            }
            item
        });
        let mut resp = Response::new(Body::from_stream(stream));
        *resp.status_mut() = upstream_status;
        *resp.headers_mut() = resp_headers;
        return resp;
    }

    match upstream_resp.bytes().await {
        Ok(bytes) => {
            let mut resp = Response::new(Body::from(bytes));
            *resp.status_mut() = upstream_status;
            *resp.headers_mut() = resp_headers;
            resp
        }
        Err(_) => {
            tracing::error!(method = %method, path = %path, "Failed reading upstream response body");
            jsonrpc_error(
                StatusCode::BAD_GATEWAY,
                JSONRPC_UPSTREAM_ERROR,
                "upstream_error",
                None,
            )
        }
    }
}

fn insert_verified_header(
    headers: &mut reqwest::header::HeaderMap,
    name: &'static str,
    value: &str,
) -> bool {
    let Ok(val) = reqwest::header::HeaderValue::from_str(value) else {
        return false;
    };
    headers.insert(reqwest::header::HeaderName::from_static(name), val);
    true
}

fn apply_cors_headers(headers: &mut HeaderMap) {
    for (name, value) in CORS_HEADERS {
        headers.insert(
            HeaderName::from_static(name_lowercase(name)),
            HeaderValue::from_static(value),
        );
    }
}

const fn name_lowercase(name: &'static str) -> &'static str {
    // CORS_HEADERS uses Title-Case static strings; HeaderName::from_static requires lowercase.
    match name.as_bytes() {
        b"Access-Control-Allow-Origin" => "access-control-allow-origin",
        b"Access-Control-Allow-Methods" => "access-control-allow-methods",
        b"Access-Control-Allow-Headers" => "access-control-allow-headers",
        b"Access-Control-Expose-Headers" => "access-control-expose-headers",
        b"Access-Control-Max-Age" => "access-control-max-age",
        _ => unreachable!(),
    }
}

fn cors_empty(status: StatusCode) -> Response {
    let mut headers = HeaderMap::new();
    apply_cors_headers(&mut headers);
    (status, headers).into_response()
}

fn json_response<T: serde::Serialize>(
    status: StatusCode,
    payload: &T,
    extra_headers: &[(HeaderName, HeaderValue)],
) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    for (name, val) in extra_headers {
        headers.insert(name.clone(), val.clone());
    }
    apply_cors_headers(&mut headers);

    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    (status, headers, body).into_response()
}

fn jsonrpc_error(
    status: StatusCode,
    code: i64,
    message: &str,
    www_authenticate: Option<&str>,
) -> Response {
    let mut extra = Vec::new();
    if let Some(www) = www_authenticate
        && let Ok(val) = HeaderValue::from_str(www)
    {
        extra.push((header::WWW_AUTHENTICATE, val));
    }
    json_response(
        status,
        &json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": {
                "code": code,
                "message": message,
            }
        }),
        &extra,
    )
}
