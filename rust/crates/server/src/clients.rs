//! Concrete `reqwest` implementations of `memory_core::EsBackend` and `EmbeddingTransport`.
//!
//! Owner: `S-A3`.

use std::fmt;
use std::time::Duration;

use memory_core::voyage::{
    CONNECT_TIMEOUT as EMBED_CONNECT_TIMEOUT, EmbeddingHttpResponse, EmbeddingTransport,
    READ_TIMEOUT as EMBED_READ_TIMEOUT,
};
use memory_core::{EsBackend, EsBody, EsError, EsRequest, EsResponse, Method};
use serde_json::Value;

#[derive(Clone)]
pub struct ReqwestEsBackend {
    client: reqwest::Client,
    base_url: String,
    user: String,
    password: String,
}

impl fmt::Debug for ReqwestEsBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReqwestEsBackend")
            .field("base_url", &self.base_url)
            .field("user", &self.user)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl ReqwestEsBackend {
    pub fn from_env() -> Result<Self, String> {
        let base_url = std::env::var("ES_URL")
            .map_err(|_| "ES_URL is not set".to_owned())?
            .trim_end_matches('/')
            .to_owned();
        if base_url.is_empty() {
            return Err("ES_URL is empty".to_owned());
        }
        let password =
            std::env::var("ES_PASSWORD").map_err(|_| "ES_PASSWORD is not set".to_owned())?;
        if password.is_empty() {
            return Err("ES_PASSWORD is empty".to_owned());
        }
        let user = std::env::var("ES_USER").unwrap_or_else(|_| "elastic".to_owned());
        let verify_certs = std::env::var("ES_VERIFY_CERTS")
            .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no"))
            .unwrap_or(true);

        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30))
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(!verify_certs)
            .build()
            .map_err(|e| format!("failed to build ES HTTP client: {e}"))?;

        Ok(Self {
            client,
            base_url,
            user,
            password,
        })
    }
}

impl EsBackend for ReqwestEsBackend {
    async fn call(&self, request: EsRequest) -> Result<EsResponse, EsError> {
        let method = match request.method {
            Method::Get => reqwest::Method::GET,
            Method::Head => reqwest::Method::HEAD,
            Method::Post => reqwest::Method::POST,
            Method::Put => reqwest::Method::PUT,
            Method::Delete => reqwest::Method::DELETE,
        };
        let path = if request.path.starts_with('/') {
            request.path
        } else {
            format!("/{}", request.path)
        };
        let mut url = format!("{}{path}", self.base_url);
        if !request.query.is_empty() {
            url.push('?');
            for (idx, (k, v)) in request.query.iter().enumerate() {
                if idx > 0 {
                    url.push('&');
                }
                push_percent_encoded(&mut url, k);
                url.push('=');
                push_percent_encoded(&mut url, v);
            }
        }

        let mut builder = self
            .client
            .request(method, url)
            .basic_auth(&self.user, Some(&self.password));

        builder = match request.body {
            EsBody::None => builder,
            EsBody::Json(val) => {
                let bytes = serde_json::to_vec(&val)
                    .map_err(|e| EsError::Decode(format!("serialize ES JSON: {e}")))?;
                builder
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(bytes)
            }
            EsBody::NdJson(ndjson) => builder
                .header(reqwest::header::CONTENT_TYPE, "application/x-ndjson")
                .body(ndjson),
        };

        let resp = builder
            .send()
            .await
            .map_err(|e| EsError::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| EsError::Transport(e.to_string()))?;

        if bytes.is_empty() {
            return Ok(EsResponse {
                status,
                body: Value::Null,
            });
        }
        let body = serde_json::from_slice::<Value>(&bytes)
            .map_err(|e| EsError::Decode(format!("invalid JSON from ES: {e}")))?;
        Ok(EsResponse { status, body })
    }
}

#[derive(Clone, Debug)]
pub struct ReqwestEmbeddingTransport {
    client: reqwest::Client,
}

impl ReqwestEmbeddingTransport {
    pub fn new() -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .connect_timeout(EMBED_CONNECT_TIMEOUT)
            .timeout(EMBED_READ_TIMEOUT)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("failed to build embedding HTTP client: {e}"))?;
        Ok(Self { client })
    }
}

impl EmbeddingTransport for ReqwestEmbeddingTransport {
    async fn post(
        &self,
        url: &str,
        bearer_token: &str,
        body: &Value,
    ) -> Result<EmbeddingHttpResponse, String> {
        let body_bytes = serde_json::to_vec(body).map_err(|e| e.to_string())?;
        let resp = self
            .client
            .post(url)
            .bearer_auth(bearer_token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body_bytes)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = resp.status().as_u16();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        Ok(EmbeddingHttpResponse { status, body: text })
    }
}

fn push_percent_encoded(out: &mut String, input: &str) {
    for &b in input.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push('%');
                out.push(
                    char::from_digit((b >> 4) as u32, 16)
                        .unwrap()
                        .to_ascii_uppercase(),
                );
                out.push(
                    char::from_digit((b & 0xf) as u32, 16)
                        .unwrap()
                        .to_ascii_uppercase(),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn es_backend_debug_redacts_password() {
        let es = ReqwestEsBackend {
            client: reqwest::Client::new(),
            base_url: "http://127.0.0.1:9200".into(),
            user: "elastic".into(),
            password: "super-secret-es-password".into(),
        };
        let dbg = format!("{es:?}");
        assert!(
            !dbg.contains("super-secret-es-password"),
            "password leaked: {dbg}"
        );
        assert!(dbg.contains("[REDACTED]"));
    }
}
