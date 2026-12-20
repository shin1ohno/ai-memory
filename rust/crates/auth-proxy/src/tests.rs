use std::collections::HashSet;
use std::io::Write;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::any;
use http_body_util::BodyExt;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::config::{Config, is_clean_sessions_path, resolve_resource_urls};
use crate::jwks::{JwkSet, JwksCache};
use crate::jwt::TokenVerifier;
use crate::proxy::{AppState, build_router};

const TEST_ISSUER: &str = "https://issuer.example.test";
const TEST_OPERATOR: &str = "operator@example.test";
const TEST_PROXY_SECRET: &str = "test-proxy-secret";

struct TestRsaKey {
    kid: Option<String>,
    encoding: EncodingKey,
    n_b64: String,
    e_b64: String,
}

impl TestRsaKey {
    fn generate(kid: Option<&str>) -> Self {
        let out = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("openssl genpkey");
        assert!(out.status.success(), "openssl genpkey failed");
        let pem = out.stdout;

        let mut mod_child = Command::new("openssl")
            .args(["rsa", "-modulus", "-noout"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("openssl rsa -modulus");
        mod_child
            .stdin
            .take()
            .unwrap()
            .write_all(&pem)
            .expect("write pem");
        let mod_out = mod_child.wait_with_output().expect("wait openssl");
        assert!(mod_out.status.success(), "openssl rsa -modulus failed");
        let mod_str = String::from_utf8(mod_out.stdout).unwrap();
        let hex = mod_str.trim().strip_prefix("Modulus=").unwrap();
        let n_bytes = hex_to_bytes(hex);
        let n_b64 = b64url(&n_bytes);

        let mut der_child = Command::new("openssl")
            .args(["rsa", "-traditional", "-outform", "DER"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("openssl rsa -outform DER");
        der_child
            .stdin
            .take()
            .unwrap()
            .write_all(&pem)
            .expect("write pem for der");
        let der_out = der_child.wait_with_output().expect("wait openssl der");
        assert!(der_out.status.success(), "openssl rsa -outform DER failed");

        let encoding = EncodingKey::from_rsa_der(&der_out.stdout);
        Self {
            kid: kid.map(ToOwned::to_owned),
            encoding,
            n_b64,
            e_b64: "AQAB".to_owned(),
        }
    }

    fn jwk(&self, include_kid: bool) -> Value {
        let mut obj = json!({
            "kty": "RSA",
            "alg": "RS256",
            "use": "sig",
            "n": self.n_b64,
            "e": self.e_b64,
        });
        if include_kid && let Some(ref k) = self.kid {
            obj["kid"] = Value::String(k.clone());
        }
        obj
    }

    fn sign(&self, claims: &Value, kid_override: Option<Option<&str>>) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.typ = Some("JWT".to_owned());
        header.kid = match kid_override {
            Some(k) => k.map(ToOwned::to_owned),
            None => self.kid.clone(),
        };
        encode(&header, claims, &self.encoding).expect("jwt encode")
    }
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn b64url(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | (data[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    match data.len() - i {
        1 => {
            let n = (data[i] as u32) << 16;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
        }
        2 => {
            let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        }
        _ => {}
    }
    out
}

fn base_claims(sub: &str, client_id: &str, aud: Option<Value>) -> Value {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut c = json!({
        "iss": TEST_ISSUER,
        "sub": sub,
        "client_id": client_id,
        "iat": now,
        "nbf": now,
        "exp": now + 600,
        "jti": "jti-test-1",
    });
    if let Some(a) = aud {
        c["aud"] = a;
    }
    c
}

#[derive(Clone)]
struct FakeJwksState {
    keys: Arc<Mutex<Vec<Value>>>,
    fetches: Arc<AtomicUsize>,
    redirect_hits: Arc<AtomicUsize>,
    mode: Arc<Mutex<JwksMode>>,
}

#[derive(Clone, Default)]
enum JwksMode {
    #[default]
    Ok,
    Status(StatusCode),
    Redirect(String),
    Delay(Duration),
}

async fn spawn_fake_jwks(initial_keys: Vec<Value>) -> (String, FakeJwksState) {
    let state = FakeJwksState {
        keys: Arc::new(Mutex::new(initial_keys)),
        fetches: Arc::new(AtomicUsize::new(0)),
        redirect_hits: Arc::new(AtomicUsize::new(0)),
        mode: Arc::new(Mutex::new(JwksMode::Ok)),
    };
    let app = Router::new()
        .route(
            "/.well-known/jwks.json",
            any(|State(st): State<FakeJwksState>| async move {
                st.fetches.fetch_add(1, Ordering::SeqCst);
                let mode = st.mode.lock().unwrap().clone();
                match mode {
                    JwksMode::Ok => {
                        let keys = st.keys.lock().unwrap().clone();
                        let body = serde_json::to_vec(&json!({ "keys": keys })).unwrap();
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(body))
                            .unwrap()
                    }
                    JwksMode::Status(code) => Response::builder()
                        .status(code)
                        .body(Body::from("error"))
                        .unwrap(),
                    JwksMode::Redirect(loc) => Response::builder()
                        .status(StatusCode::FOUND)
                        .header("location", loc)
                        .body(Body::empty())
                        .unwrap(),
                    JwksMode::Delay(dur) => {
                        tokio::time::sleep(dur).await;
                        let keys = st.keys.lock().unwrap().clone();
                        let body = serde_json::to_vec(&json!({ "keys": keys })).unwrap();
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(body))
                            .unwrap()
                    }
                }
            }),
        )
        .route(
            "/redirect-target",
            any(|State(st): State<FakeJwksState>| async move {
                st.redirect_hits.fetch_add(1, Ordering::SeqCst);
                StatusCode::OK
            }),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/.well-known/jwks.json"), state)
}

#[derive(Clone, Debug)]
struct RecordedUpstreamReq {
    method: String,
    raw_path: String,
    headers: Vec<(String, String)>,
    body_len: usize,
}

#[derive(Clone)]
struct FakeUpstreamState {
    tag: String,
    taken: Arc<Mutex<Vec<RecordedUpstreamReq>>>,
    sse_disconnects: Arc<AtomicUsize>,
}

async fn spawn_fake_upstream(tag: &str) -> (String, FakeUpstreamState) {
    let state = FakeUpstreamState {
        tag: tag.to_owned(),
        taken: Arc::new(Mutex::new(Vec::new())),
        sse_disconnects: Arc::new(AtomicUsize::new(0)),
    };
    let app = Router::new()
        .fallback(any(
            |State(st): State<FakeUpstreamState>, req: Request<Body>| async move {
                let (parts, body) = req.into_parts();
                let raw_path = parts
                    .uri
                    .path_and_query()
                    .map(|p| p.as_str().to_owned())
                    .unwrap_or_else(|| "/".to_owned());
                let headers: Vec<(String, String)> = parts
                    .headers
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.as_str().to_ascii_lowercase(),
                            v.to_str().unwrap_or("").to_owned(),
                        )
                    })
                    .collect();

                if raw_path.ends_with("/sse") {
                    let stream = async_stream_chunks(false, st.sse_disconnects.clone());
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "text/event-stream")
                        .body(Body::from_stream(stream))
                        .unwrap();
                }
                if raw_path.ends_with("/sse-forever") {
                    let stream = async_stream_chunks(true, st.sse_disconnects.clone());
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "text/event-stream")
                        .body(Body::from_stream(stream))
                        .unwrap();
                }
                if raw_path.ends_with("/redirect") {
                    return Response::builder()
                        .status(StatusCode::FOUND)
                        .header("location", "https://redirect.example.test/elsewhere")
                        .body(Body::empty())
                        .unwrap();
                }
                if raw_path.ends_with("/override-cors") {
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header("access-control-allow-origin", "https://evil.example.test")
                        .header("connection", "close")
                        .header("x-dup", "first")
                        .header("x-dup", "second")
                        .body(Body::from(r#"{"ok":true}"#))
                        .unwrap();
                }

                let bytes = body.collect().await.unwrap().to_bytes();
                let rec = RecordedUpstreamReq {
                    method: parts.method.as_str().to_owned(),
                    raw_path: raw_path.clone(),
                    headers: headers.clone(),
                    body_len: bytes.len(),
                };
                st.taken.lock().unwrap().push(rec.clone());
                let payload = json!({
                    "tag": st.tag,
                    "method": rec.method,
                    "raw_path": rec.raw_path,
                    "headers": rec.headers,
                    "body_len": rec.body_len,
                });
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                    .unwrap()
            },
        ))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/memory"), state)
}

fn async_stream_chunks(
    forever: bool,
    disconnects: Arc<AtomicUsize>,
) -> impl futures_util::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send + 'static {
    struct Guard(Arc<AtomicUsize>, bool);
    impl Drop for Guard {
        fn drop(&mut self) {
            if !self.1 {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(8);
    tokio::spawn(async move {
        let mut guard = Guard(disconnects, false);
        let limit = if forever { 1000 } else { 3 };
        for n in 0..limit {
            let chunk = format!("data: {{\"n\": {n}}}\n\n");
            if tx.send(Ok(bytes::Bytes::from(chunk))).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        guard.1 = true;
    });

    futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    })
}

fn test_config(jwks_url: String, upstream_url: String, sessions_url: Option<String>) -> Config {
    let mut audiences = HashSet::new();
    audiences.insert("memory".to_owned());
    audiences.insert("https://mcp.ohno.be/memory/mcp".to_owned());

    let mut allowed_subs = HashSet::new();
    allowed_subs.insert(TEST_OPERATOR.to_owned());

    let mut allowed_clients = HashSet::new();
    allowed_clients.insert("memory-mirror".to_owned());

    let (resource_id, resource_metadata_url) =
        resolve_resource_urls(TEST_ISSUER, "/memory", "", "");

    Config {
        oidc_issuer: TEST_ISSUER.to_owned(),
        oidc_jwks_url: jwks_url,
        upstream_url,
        upstream_sessions_url: sessions_url,
        port: 0,
        path_prefix: "/memory".to_owned(),
        resource_id,
        resource_metadata_url,
        memory_audiences: audiences,
        allowed_subs,
        allowed_client_ids: allowed_clients,
        proxy_shared_secret: TEST_PROXY_SECRET.to_owned(),
    }
}

async fn spawn_proxy(config: Config) -> SocketAddr {
    let jwks = JwksCache::new(config.oidc_jwks_url.clone()).unwrap();
    let verifier = TokenVerifier::new(jwks, config.oidc_issuer.clone());
    let state = AppState::new(config, verifier).unwrap();
    let app = build_router(state).into_make_service_with_connect_info::<SocketAddr>();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

#[test]
fn config_resource_urls_and_sessions_path() {
    let (res, meta) = resolve_resource_urls(
        "https://mcp.ohno.be",
        "/memory",
        " https://mcp.ohno.be/memory/mcp ",
        "",
    );
    assert_eq!(res, "https://mcp.ohno.be/memory/mcp");
    assert_eq!(
        meta,
        "https://mcp.ohno.be/memory/.well-known/oauth-protected-resource"
    );

    let (res2, meta2) = resolve_resource_urls("https://mcp.ohno.be", "", "", " https://m.test ");
    assert_eq!(res2, "https://mcp.ohno.be");
    assert_eq!(meta2, "https://m.test");

    assert!(is_clean_sessions_path("/sessions/v1/ingest?x=1"));
    assert!(!is_clean_sessions_path("/sessions/v1/%69ngest"));
    assert!(!is_clean_sessions_path("/sessions/v1/..\\..\\mcp"));
    assert!(!is_clean_sessions_path("/sessions/v1/./ingest"));
    assert!(!is_clean_sessions_path("/sessions/v1/../mcp"));
    assert!(!is_clean_sessions_path("/mcp"));

    // D6: non-UTF-8 env value is an error, never the default.
    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(vec![0xff, 0xfe]);
        assert!(
            crate::config::decode_env_var(Err(std::env::VarError::NotUnicode(bad)), "PORT", "8766")
                .is_err()
        );
    }

    // D7: invalid X-Proxy-Secret fails at startup (AppState::new).
    let mut bad_cfg = test_config(
        "http://127.0.0.1:1/jwks".to_owned(),
        "http://127.0.0.1:1/up".to_owned(),
        None,
    );
    bad_cfg.proxy_shared_secret = "bad\nsecret".to_owned();
    let jwks = JwksCache::new(bad_cfg.oidc_jwks_url.clone()).unwrap();
    let verifier = TokenVerifier::new(jwks, bad_cfg.oidc_issuer.clone());
    assert!(AppState::new(bad_cfg, verifier).is_err());
}

#[tokio::test]
async fn c_http_1_2_3_public_endpoints_and_well_known() {
    let key = TestRsaKey::generate(Some("k1"));
    let (jwks_url, _) = spawn_fake_jwks(vec![key.jwk(true)]).await;
    let (up_url, up_state) = spawn_fake_upstream("main").await;

    let mut cfg = test_config(jwks_url, up_url, None);
    cfg.resource_id = "https://mcp.ohno.be/memory/mcp".to_owned();
    let addr = spawn_proxy(cfg).await;
    let client = reqwest::Client::new();

    // C-HTTP-1: OPTIONS on any path
    for p in ["/mcp", "/sessions/v1/status", "/health"] {
        let resp = client
            .request(reqwest::Method::OPTIONS, format!("http://{addr}{p}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            resp.headers().get("access-control-allow-origin").unwrap(),
            "*"
        );
        assert_eq!(
            resp.headers().get("access-control-allow-methods").unwrap(),
            "GET, POST, PUT, DELETE, OPTIONS"
        );
        assert_eq!(
            resp.headers().get("access-control-allow-headers").unwrap(),
            "Content-Type, Authorization, Accept"
        );
        assert_eq!(
            resp.headers().get("access-control-expose-headers").unwrap(),
            "WWW-Authenticate"
        );
        assert_eq!(
            resp.headers().get("access-control-max-age").unwrap(),
            "86400"
        );
    }

    // C-HTTP-2: /health on GET and POST
    for method in [reqwest::Method::GET, reqwest::Method::POST] {
        let resp = client
            .request(method, format!("http://{addr}/health"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("access-control-allow-origin").unwrap(),
            "*"
        );
        let body: Value = resp_json(resp).await;
        assert_eq!(body, json!({"status": "ok"}));
    }

    // C-HTTP-3: /.well-known/oauth-protected-resource
    let resp = client
        .get(format!(
            "http://{addr}/.well-known/oauth-protected-resource"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("cache-control").unwrap(),
        "public, max-age=3600"
    );
    let meta: Value = resp_json(resp).await;
    assert_eq!(meta["resource"], "https://mcp.ohno.be/memory/mcp");
    assert_eq!(meta["authorization_servers"], json!([TEST_ISSUER]));

    // Other /.well-known/* including dot-segment escapes -> 404, never forwarded.
    for raw_path in [
        "/.well-known/openid-configuration",
        "/.well-known/../mcp",
        "/.well-known/%2e%2e/mcp",
    ] {
        let resp = send_raw_http(
            addr,
            &format!("GET {raw_path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 404"),
            "expected 404 for {raw_path}: {resp}"
        );
        assert!(resp.contains(r#"{"error":"not_found"}"#));
    }

    // Bare /.well-known (no trailing slash) requires auth -> 401.
    let resp = client
        .get(format!("http://{addr}/.well-known"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(up_state.taken.lock().unwrap().is_empty());
}

#[tokio::test]
async fn c_http_4_and_c_jwt_4_auth_errors_and_grant_matrix() {
    let key = TestRsaKey::generate(Some("k1"));
    let (jwks_url, _) = spawn_fake_jwks(vec![key.jwk(true)]).await;
    let (up_url, up_state) = spawn_fake_upstream("main").await;
    let addr = spawn_proxy(test_config(jwks_url, up_url, None)).await;
    let client = reqwest::Client::new();

    // Missing / lowercase bearer -> 401 unauthorized
    for auth in [None, Some("Basic dXNlcjpwYXNz"), Some("bearer xyz")] {
        let mut req = client.post(format!("http://{addr}/mcp")).body("{}");
        if let Some(a) = auth {
            req = req.header("Authorization", a);
        }
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers().get("www-authenticate").unwrap(),
            "Bearer resource_metadata=\"https://issuer.example.test/memory/.well-known/oauth-protected-resource\""
        );
        let body: Value = resp_json(resp).await;
        assert_eq!(body["error"]["code"], -32001);
        assert_eq!(body["error"]["message"], "unauthorized");
    }

    // Garbage / whitespace-only token -> 401 invalid_token
    // (Note: HTTP/1.1 trims trailing OWS on `Authorization: Bearer `, so `Bearer ` arrives as `Bearer`.)
    for tok in ["not-a-jwt", "x.y.z"] {
        let resp = client
            .post(format!("http://{addr}/mcp"))
            .header("Authorization", format!("Bearer {tok}"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers().get("www-authenticate").unwrap(),
            "Bearer error=\"invalid_token\", resource_metadata=\"https://issuer.example.test/memory/.well-known/oauth-protected-resource\""
        );
        let body: Value = resp_json(resp).await;
        assert_eq!(body["error"]["code"], -32001);
        assert_eq!(body["error"]["message"], "invalid_token");
    }

    // Issue #50: invalid aud type (object / number / list with non-string) -> 401 invalid_token, not 500
    for bad_aud in [json!(123), json!({"k": "v"}), json!(["memory", 42])] {
        let tok = key.sign(
            &base_claims(TEST_OPERATOR, "claude-connector", Some(bad_aud)),
            None,
        );
        let resp = client
            .get(format!("http://{addr}/mcp"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // client_credentials with wrong aud or disallowed client_id -> 403 forbidden_audience, no WWW-Authenticate
    let bad_aud_tok = key.sign(
        &base_claims("memory-mirror", "memory-mirror", Some(json!("other"))),
        None,
    );
    let resp = client
        .get(format!("http://{addr}/mcp"))
        .bearer_auth(bad_aud_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(resp.headers().get("www-authenticate").is_none());
    let body: Value = resp_json(resp).await;
    assert_eq!(body["error"]["code"], -32003);
    assert_eq!(body["error"]["message"], "forbidden_audience");

    let bad_client_tok = key.sign(
        &base_claims("stranger", "stranger", Some(json!(["memory"]))),
        None,
    );
    let resp = client
        .get(format!("http://{addr}/mcp"))
        .bearer_auth(bad_client_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // authorization_code with disallowed sub -> 403 forbidden_subject
    let bad_sub_tok = key.sign(
        &base_claims("intruder@example.test", "claude-connector", None),
        None,
    );
    let resp = client
        .get(format!("http://{addr}/mcp"))
        .bearer_auth(bad_sub_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(resp.headers().get("www-authenticate").is_none());
    let body: Value = resp_json(resp).await;
    assert_eq!(body["error"]["code"], -32003);
    assert_eq!(body["error"]["message"], "forbidden_subject");
    assert!(up_state.taken.lock().unwrap().is_empty());

    // Valid authorization_code without aud and valid client_credentials with aud -> 200
    let ok_human = key.sign(&base_claims(TEST_OPERATOR, "claude-connector", None), None);
    let resp = client
        .get(format!("http://{addr}/mcp"))
        .bearer_auth(ok_human)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let ok_machine = key.sign(
        &base_claims(
            "memory-mirror",
            "memory-mirror",
            Some(json!(["x", "memory"])),
        ),
        None,
    );
    let resp = client
        .get(format!("http://{addr}/mcp"))
        .bearer_auth(ok_machine)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(up_state.taken.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn c_http_5_and_6_body_limits_and_content_encoding() {
    let key = TestRsaKey::generate(Some("k1"));
    let (jwks_url, _) = spawn_fake_jwks(vec![key.jwk(true)]).await;
    let (up_url, _) = spawn_fake_upstream("main").await;
    let addr = spawn_proxy(test_config(jwks_url, up_url, None)).await;
    let client = reqwest::Client::new();
    let tok = key.sign(&base_claims(TEST_OPERATOR, "claude-connector", None), None);
    let mib = 1024 * 1024;

    // 1 MiB on /mcp -> 200; 1 MiB + 1 -> 413
    let r = client
        .post(format!("http://{addr}/mcp"))
        .bearer_auth(&tok)
        .body(vec![b'a'; mib])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    let r = client
        .post(format!("http://{addr}/mcp"))
        .bearer_auth(&tok)
        .body(vec![b'a'; mib + 1])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(resp_json(r).await, json!({"error": "too_large"}));

    // Chunked 1 MiB + 1 -> 413
    let chunks = vec![Ok::<_, std::io::Error>(bytes::Bytes::from(vec![
        b'a';
        mib + 1
    ]))];
    let r = client
        .post(format!("http://{addr}/mcp"))
        .bearer_auth(&tok)
        .body(reqwest::Body::wrap_stream(futures_util::stream::iter(
            chunks,
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 8 MiB on /sessions/v1/ingest -> 200; 8 MiB + 1 -> 413; escaped / dot segment -> 1 MiB limit -> 413
    let r = client
        .post(format!("http://{addr}/sessions/v1/ingest"))
        .bearer_auth(&tok)
        .body(vec![b'a'; 8 * mib])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    let r = client
        .post(format!("http://{addr}/sessions/v1/ingest"))
        .bearer_auth(&tok)
        .body(vec![b'a'; 8 * mib + 1])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);

    for escape_path in [
        "/sessions/v1/%69ngest",
        "/sessions/v1/..\\..\\mcp",
        "/sessions/v1/./ingest",
        "/sessions/v1/../v1/ingest",
    ] {
        let body = vec![b'a'; mib + 1];
        let raw = format!(
            "POST {escape_path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(raw.as_bytes()).await.unwrap();
        let _ = stream.write_all(&body).await;
        let mut resp_buf = vec![0u8; 1024];
        let n = stream.read(&mut resp_buf).await.unwrap();
        let resp = String::from_utf8_lossy(&resp_buf[..n]);
        assert!(
            resp.starts_with("HTTP/1.1 413"),
            "expected 413 for {escape_path}: {resp}"
        );
    }

    // Content-Encoding check runs before body limit: gzip + 1 MiB + 1 -> 415
    let r = client
        .post(format!("http://{addr}/mcp"))
        .bearer_auth(&tok)
        .header("Content-Encoding", "gzip")
        .body(vec![b'a'; mib + 1])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(
        resp_json(r).await,
        json!({"error": "unsupported_content_encoding"})
    );

    // Allowed Content-Encoding values
    for ce in ["", "identity", " IDENTITY "] {
        let r = client
            .post(format!("http://{addr}/mcp"))
            .bearer_auth(&tok)
            .header("Content-Encoding", ce)
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    // Upstream unreachable -> 502 JSON-RPC -32000
    let unused_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let (jwks_url2, _) = spawn_fake_jwks(vec![key.jwk(true)]).await;
    let dead_addr = spawn_proxy(test_config(
        jwks_url2,
        format!("http://127.0.0.1:{unused_port}/memory"),
        None,
    ))
    .await;
    let r = client
        .post(format!("http://{dead_addr}/mcp"))
        .bearer_auth(&tok)
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    let body: Value = resp_json(r).await;
    assert_eq!(body["error"]["code"], -32000);
    assert_eq!(body["error"]["message"], "upstream_error");
}

#[tokio::test]
async fn c_http_7_8_9_headers_sse_routing_and_redirects() {
    let key = TestRsaKey::generate(Some("k1"));
    let (jwks_url, _) = spawn_fake_jwks(vec![key.jwk(true)]).await;
    let (main_url, main_state) = spawn_fake_upstream("main").await;
    let (sess_url, sess_state) = spawn_fake_upstream("sessions").await;
    let addr = spawn_proxy(test_config(jwks_url, main_url, Some(sess_url))).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let tok = key.sign(&base_claims(TEST_OPERATOR, "claude-connector", None), None);

    // C-HTTP-7: spoofed headers stripped/replaced, X-Forwarded-Proto https only when https
    let r = client
        .post(format!("http://{addr}/mcp?x=1"))
        .bearer_auth(&tok)
        .header("X-Verified-Sub", "forged")
        .header("X-Verified-Extra", "forged")
        .header("X-Proxy-Secret", "forged")
        .header("X-Forwarded-For", "203.0.113.9")
        .header("X-Forwarded-Host", "evil.test")
        .header("Forwarded", "for=203.0.113.9")
        .header("X-Forwarded-Proto", "wss")
        .header("X-Custom", "first")
        .header("X-Custom", "second")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let body: Value = resp_json(r).await;
    let hdrs = body["headers"].as_array().unwrap();
    let map: std::collections::HashMap<String, String> = hdrs
        .iter()
        .map(|pair| {
            (
                pair[0].as_str().unwrap().to_owned(),
                pair[1].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(map.get("x-verified-sub").unwrap(), TEST_OPERATOR);
    assert_eq!(map.get("x-verified-grant").unwrap(), "authorization_code");
    assert_eq!(map.get("x-proxy-secret").unwrap(), TEST_PROXY_SECRET);
    assert_eq!(map.get("x-forwarded-proto").unwrap(), "http");
    assert_eq!(map.get("x-forwarded-for").unwrap(), "127.0.0.1");
    assert_eq!(map.get("x-custom").unwrap(), "second");
    assert!(!map.contains_key("x-verified-extra"));
    assert!(!map.contains_key("x-forwarded-host"));
    assert!(!map.contains_key("forwarded"));
    assert!(!map.contains_key("authorization"));

    // Response header rewriting: CORS overridden, hop-by-hop stripped, repeated header last value
    let r = client
        .get(format!("http://{addr}/override-cors"))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.headers().get("access-control-allow-origin").unwrap(), "*");
    assert!(r.headers().get("connection").is_none());
    assert_eq!(r.headers().get("x-dup").unwrap(), "second");

    // C-HTTP-9: UPSTREAM_SESSIONS_URL routing & empty `?` dropped & redirect not followed
    let r = client
        .get(format!("http://{addr}/sessions/v1/status?host=a"))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap();
    assert_eq!(resp_json(r).await["tag"], "sessions");
    assert_eq!(sess_state.taken.lock().unwrap().len(), 1);

    // Escaped / dot-segment / backslash /sessions/v1/ path does NOT route to sessions upstream
    for bad_sess_path in ["/sessions/v1/../mcp", "/sessions/v1/..\\..\\mcp"] {
        let raw_escape = format!(
            "GET {bad_sess_path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n"
        );
        let resp_escape = send_raw_http(addr, &raw_escape).await;
        assert!(
            resp_escape.contains(r#""tag":"main""#),
            "unexpected route for {bad_sess_path}: {resp_escape}"
        );
    }

    // Empty `?` dropped on forwarding
    let raw_q = format!(
        "GET /mcp? HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n"
    );
    let resp_q = send_raw_http(addr, &raw_q).await;
    assert!(resp_q.contains(r#""raw_path":"/memory/mcp""#));

    // Redirect returned as-is
    let r = client
        .get(format!("http://{addr}/redirect"))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FOUND);
    assert_eq!(
        r.headers().get("location").unwrap(),
        "https://redirect.example.test/elsewhere"
    );

    // C-HTTP-8: SSE streaming arrives incrementally and client disconnect closes upstream
    let mut sse_resp = client
        .get(format!("http://{addr}/mcp/sse"))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let mut arrival_times = Vec::new();
    let mut received = String::new();
    while let Some(chunk) = sse_resp.chunk().await.unwrap() {
        arrival_times.push(Instant::now());
        received.push_str(&String::from_utf8_lossy(&chunk));
    }
    assert!(received.contains(r#"{"n": 0}"#) && received.contains(r#"{"n": 2}"#));
    assert!(arrival_times.len() >= 3);
    let span = arrival_times
        .last()
        .unwrap()
        .duration_since(arrival_times[0]);
    assert!(
        span >= Duration::from_millis(350),
        "SSE was buffered: {span:?}"
    );

    // Client disconnect on forever SSE closes upstream
    let mut sse_forever = client
        .get(format!("http://{addr}/mcp/sse-forever"))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap();
    let _ = sse_forever.chunk().await.unwrap();
    drop(sse_forever);
    let deadline = Instant::now() + Duration::from_secs(3);
    while main_state.sse_disconnects.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(main_state.sse_disconnects.load(Ordering::SeqCst) >= 1);
}

#[tokio::test]
async fn c_http_10_no_query_strings_in_logs() {
    type LogBuffer = Arc<Mutex<Vec<String>>>;

    #[derive(Clone, Default)]
    struct GlobalTestSubscriber {
        capture: Arc<Mutex<Option<LogBuffer>>>,
    }

    struct MsgVisitor<'a>(&'a mut Vec<String>);
    impl tracing::field::Visit for MsgVisitor<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.push(format!("{}={:?}", field.name(), value));
        }
    }

    impl tracing::Subscriber for GlobalTestSubscriber {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut fields = Vec::new();
            event.record(&mut MsgVisitor(&mut fields));
            if let Some(ref buf) = *self.capture.lock().unwrap() {
                buf.lock().unwrap().push(fields.join(" "));
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    struct CaptureGuard(&'static GlobalTestSubscriber);
    impl Drop for CaptureGuard {
        fn drop(&mut self) {
            *self.0.capture.lock().unwrap() = None;
        }
    }

    static GLOBAL_SUB: std::sync::OnceLock<GlobalTestSubscriber> = std::sync::OnceLock::new();
    let sub = GLOBAL_SUB.get_or_init(|| {
        let s = GlobalTestSubscriber::default();
        let _ = tracing::subscriber::set_global_default(s.clone());
        s
    });
    tracing::callsite::rebuild_interest_cache();

    let key = TestRsaKey::generate(Some("k1"));
    let (jwks_url, _) = spawn_fake_jwks(vec![key.jwk(true)]).await;
    let unused_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let cfg = test_config(
        jwks_url,
        format!("http://127.0.0.1:{unused_port}/memory"),
        None,
    );
    let jwks = JwksCache::new(cfg.oidc_jwks_url.clone()).unwrap();
    let verifier = TokenVerifier::new(jwks, cfg.oidc_issuer.clone());
    let state = AppState::new(cfg, verifier).unwrap();
    let app = build_router(state);

    let capture = Arc::new(Mutex::new(Vec::new()));
    *sub.capture.lock().unwrap() = Some(capture.clone());
    let _guard = CaptureGuard(sub);
    let sentinel = "SENTINEL-query-secret-98765";
    let tok = key.sign(&base_claims(TEST_OPERATOR, "claude-connector", None), None);

    use tower::ServiceExt;
    let req1 = Request::builder()
        .uri(format!("/sessions/v1/preview?q={sentinel}"))
        .header("Authorization", format!("Bearer {tok}"))
        .body(Body::empty())
        .unwrap();
    let resp1 = app.clone().oneshot(req1).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::BAD_GATEWAY);

    let req2 = Request::builder()
        .uri(format!("/mcp?q={sentinel}"))
        .body(Body::empty())
        .unwrap();
    let resp2 = app.oneshot(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::UNAUTHORIZED);

    let joined = capture.lock().unwrap().join("\n");
    assert!(
        !joined.contains(sentinel),
        "query sentinel leaked to logs: {joined}"
    );
    assert!(!joined.contains(&tok), "bearer token leaked to logs");
    assert!(
        joined.contains("/sessions/v1/preview"),
        "path missing from logs: {joined}"
    );
    assert!(
        joined.contains(TEST_OPERATOR),
        "authenticated sub missing from logs: {joined}"
    );
}

#[tokio::test]
async fn c_jwt_1_2_3_5_6_verification_rotation_and_single_flight() {
    let k1 = TestRsaKey::generate(Some("k1"));
    let k2 = TestRsaKey::generate(Some("k2"));
    let k3 = TestRsaKey::generate(None);

    // D8 + C-JWT-2: JwkSet parsing rules (skip non-RSA, non-string kid, invalid n/e, repeated kid keeps earlier position)
    let doc = json!({
        "keys": [
            {"kty": "EC", "kid": "ec1"},
            {"kty": "RSA", "kid": 123, "n": k1.n_b64, "e": "AQAB"},
            {"kty": "RSA", "kid": "tiny", "n": "AQAB", "e": "AQAB"},
            {"kty": "RSA", "kid": "badb64", "n": "not!b64", "e": "AQAB"},
            k1.jwk(true),
            k3.jwk(false),
            k2.jwk(true),
            {"kty": "RSA", "kid": "default", "n": k2.n_b64, "e": "AQAB"}
        ]
    });
    let (jwk_set, skipped) = JwkSet::from_json_value(&doc).unwrap();
    assert_eq!(skipped, 4);
    assert_eq!(jwk_set.len(), 3); // k1, default (replaced by k2), k2

    // C-JWT-5: 50 concurrent requests -> 1 JWKS fetch; failed fetch keeps keys; redirect not followed
    let (jwks_url, jwks_state) = spawn_fake_jwks(vec![k1.jwk(true), k2.jwk(true)]).await;
    *jwks_state.mode.lock().unwrap() = JwksMode::Delay(Duration::from_millis(200));
    let cache = JwksCache::new(jwks_url.clone()).unwrap();
    let verifier = Arc::new(TokenVerifier::new(cache.clone(), TEST_ISSUER.to_owned()));
    let tok_k1 = k1.sign(&base_claims(TEST_OPERATOR, "claude-connector", None), None);

    let mut handles = Vec::new();
    for _ in 0..50 {
        let v = verifier.clone();
        let t = tok_k1.clone();
        handles.push(tokio::spawn(async move { v.verify(&t).await.is_some() }));
    }
    for h in handles {
        assert!(h.await.unwrap());
    }
    assert_eq!(jwks_state.fetches.load(Ordering::SeqCst), 1);

    // C-JWT-2: no kid / unknown kid falls back to first key (k1) only
    assert!(
        verifier
            .verify(&k1.sign(
                &base_claims(TEST_OPERATOR, "claude-connector", None),
                Some(None)
            ))
            .await
            .is_some()
    );
    assert!(
        verifier
            .verify(&k2.sign(
                &base_claims(TEST_OPERATOR, "claude-connector", None),
                Some(None)
            ))
            .await
            .is_none()
    );
    assert!(
        verifier
            .verify(&k2.sign(
                &base_claims(TEST_OPERATOR, "claude-connector", None),
                Some(Some("unknown"))
            ))
            .await
            .is_none()
    );

    // C-JWT-1 & C-JWT-6: alg=none, HS256, wrong issuer, missing exp, non-numeric exp, expired, future nbf/iat
    let none_hdr = b64url(br#"{"alg":"none","typ":"JWT"}"#);
    let none_claims = b64url(
        serde_json::to_vec(&base_claims(TEST_OPERATOR, "claude-connector", None))
            .unwrap()
            .as_slice(),
    );
    let none_tok = format!("{none_hdr}.{none_claims}.");
    assert!(verifier.verify(&none_tok).await.is_none());

    let hs_tok = encode(
        &Header::new(Algorithm::HS256),
        &base_claims(TEST_OPERATOR, "claude-connector", None),
        &EncodingKey::from_secret(b"hs-secret"),
    )
    .unwrap();
    assert!(verifier.verify(&hs_tok).await.is_none());

    let mut wrong_iss = base_claims(TEST_OPERATOR, "claude-connector", None);
    wrong_iss["iss"] = json!("https://wrong.example.test");
    assert!(verifier.verify(&k1.sign(&wrong_iss, None)).await.is_none());

    let mut no_exp = base_claims(TEST_OPERATOR, "claude-connector", None);
    no_exp.as_object_mut().unwrap().remove("exp");
    assert!(verifier.verify(&k1.sign(&no_exp, None)).await.is_none());

    let mut str_exp = base_claims(TEST_OPERATOR, "claude-connector", None);
    str_exp["exp"] = json!("9999999999");
    assert!(verifier.verify(&k1.sign(&str_exp, None)).await.is_none());

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut expired = base_claims(TEST_OPERATOR, "claude-connector", None);
    expired["exp"] = json!(now - 1);
    assert!(verifier.verify(&k1.sign(&expired, None)).await.is_none());

    let mut future_nbf = base_claims(TEST_OPERATOR, "claude-connector", None);
    future_nbf["nbf"] = json!(now + 30);
    assert!(verifier.verify(&k1.sign(&future_nbf, None)).await.is_none());

    let mut non_str_jti = base_claims(TEST_OPERATOR, "claude-connector", None);
    non_str_jti["jti"] = json!(7);
    assert!(
        verifier
            .verify(&k1.sign(&non_str_jti, None))
            .await
            .is_none()
    );

    // C-JWT-3: Rotation — use a fresh verifier so earlier mismatch tests don't hold the 30s window.
    let (rot_jwks_url, rot_state) = spawn_fake_jwks(vec![k1.jwk(true)]).await;
    let rot_verifier = TokenVerifier::new(
        JwksCache::new(rot_jwks_url).unwrap(),
        TEST_ISSUER.to_owned(),
    );
    assert!(rot_verifier.verify(&tok_k1).await.is_some());
    let after_first = rot_state.fetches.load(Ordering::SeqCst);
    *rot_state.keys.lock().unwrap() = vec![k2.jwk(true)];
    let tok_k2 = k2.sign(&base_claims(TEST_OPERATOR, "claude-connector", None), None);
    assert!(rot_verifier.verify(&tok_k2).await.is_some());
    assert_eq!(rot_state.fetches.load(Ordering::SeqCst) - after_first, 1);
    assert!(rot_verifier.verify(&tok_k1).await.is_none());
    let after_old1 = rot_state.fetches.load(Ordering::SeqCst);
    // Second mismatch inside 30s negative-cache window does not refetch.
    assert!(rot_verifier.verify(&tok_k1).await.is_none());
    assert_eq!(rot_state.fetches.load(Ordering::SeqCst), after_old1);

    // C-JWT-5: Redirected JWKS is not followed
    let (jwks_redir_url, redir_state) = spawn_fake_jwks(vec![k1.jwk(true)]).await;
    let target = jwks_redir_url.replace("/.well-known/jwks.json", "/redirect-target");
    *redir_state.mode.lock().unwrap() = JwksMode::Redirect(target);
    let redir_cache = JwksCache::new(jwks_redir_url).unwrap();
    let redir_verifier = TokenVerifier::new(redir_cache, TEST_ISSUER.to_owned());
    assert!(redir_verifier.verify(&tok_k1).await.is_none());
    assert_eq!(redir_state.redirect_hits.load(Ordering::SeqCst), 0);

    // C-JWT-5: Failed JWKS fetch (500) keeps existing keys past TTL; assert second fetch happened
    let (jwks_fail_url, fail_state) = spawn_fake_jwks(vec![k1.jwk(true)]).await;
    let short_cache = JwksCache::with_client(
        jwks_fail_url,
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        Duration::from_millis(10),
    );
    let fail_verifier = TokenVerifier::new(short_cache, TEST_ISSUER.to_owned());
    assert!(fail_verifier.verify(&tok_k1).await.is_some());
    assert_eq!(fail_state.fetches.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(20)).await;
    *fail_state.mode.lock().unwrap() = JwksMode::Status(StatusCode::INTERNAL_SERVER_ERROR);
    // Stale-while-revalidate spawns background fetch; wait until the 2nd fetch completes AND 500 is applied.
    assert!(fail_verifier.verify(&tok_k1).await.is_some());
    let deadline = Instant::now() + Duration::from_secs(2);
    while fail_state.fetches.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(fail_state.fetches.load(Ordering::SeqCst), 2);
    assert!(fail_verifier.verify(&tok_k1).await.is_some());
    assert_eq!(fail_state.fetches.load(Ordering::SeqCst), 2);

    // Authoritative empty JWKS replaces keys on a verifier that previously had keys.
    let (jwks_empty_url, empty_state) = spawn_fake_jwks(vec![k1.jwk(true)]).await;
    let empty_cache = JwksCache::with_client(
        jwks_empty_url,
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        Duration::from_millis(10),
    );
    let empty_verifier = TokenVerifier::new(empty_cache, TEST_ISSUER.to_owned());
    assert!(empty_verifier.verify(&tok_k1).await.is_some());
    tokio::time::sleep(Duration::from_millis(20)).await;
    *empty_state.keys.lock().unwrap() = vec![];
    // Trigger stale-while-revalidate background fetch, wait for it, then verify replacement.
    let _ = empty_verifier.verify(&tok_k1).await;
    let deadline = Instant::now() + Duration::from_secs(2);
    while empty_state.fetches.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(empty_state.fetches.load(Ordering::SeqCst), 2);
    assert!(empty_verifier.verify(&tok_k1).await.is_none());
}

async fn resp_json(resp: reqwest::Response) -> Value {
    let bytes = resp.bytes().await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn send_raw_http(addr: SocketAddr, req: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf))
        .await
        .expect("send_raw_http timed out waiting for EOF");
    String::from_utf8_lossy(&buf).into_owned()
}

#[test]
fn cli_version_exits_zero_before_config_or_bind() {
    let mut out = Vec::new();
    let code = crate::handle_cli_args(["ai-memory-auth-proxy", "--version"], &mut out);
    assert_eq!(code, Some(std::process::ExitCode::SUCCESS));
    let stdout = String::from_utf8(out).unwrap();
    let expected = format!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
    assert_eq!(stdout.trim(), expected);

    let mut out_none = Vec::new();
    assert_eq!(
        crate::handle_cli_args(["ai-memory-auth-proxy"], &mut out_none),
        None
    );
    assert!(out_none.is_empty());
}
