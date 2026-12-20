//! `reqwest`-based implementation of `memory_core::rerank::ClaudeClient`.
//!
//! Owner: `S-A3`.

use std::time::Duration;

use memory_core::rerank::{API_VERSION, ClaudeClient, ClaudeError, ClaudeRequest, MAX_TOKENS};
use serde_json::{Value, json};

const DEFAULT_BASE_URL: &str = "https://api.anthropic.com";

/// Messages API client over `reqwest` (`rerank.py:93-122`).
///
/// When `api_key` or `base_url` overrides are `None`, reads `ANTHROPIC_API_KEY` and
/// `CLAUDE_API_BASE_URL` from the environment on each call.
#[derive(Clone, Debug)]
pub struct ReqwestClaudeClient {
    client: reqwest::Client,
    api_key_override: Option<String>,
    base_url_override: Option<String>,
}

impl ReqwestClaudeClient {
    pub fn from_env() -> Result<Self, ClaudeError> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| ClaudeError("failed to build HTTP client".to_owned()))?;
        Ok(Self {
            client,
            api_key_override: None,
            base_url_override: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_overrides(
        api_key: impl Into<String>,
        base_url: impl Into<String>,
    ) -> Result<Self, ClaudeError> {
        let mut s = Self::from_env()?;
        s.api_key_override = Some(api_key.into());
        s.base_url_override = Some(base_url.into());
        Ok(s)
    }

    fn resolve_api_key(&self) -> Result<String, ClaudeError> {
        let key = match &self.api_key_override {
            Some(k) => k.clone(),
            None => std::env::var("ANTHROPIC_API_KEY").unwrap_or_default(),
        };
        if key.is_empty() {
            return Err(ClaudeError("ANTHROPIC_API_KEY is not set".to_owned()));
        }
        Ok(key)
    }

    fn resolve_base_url(&self) -> String {
        let raw = match &self.base_url_override {
            Some(u) => u.clone(),
            None => {
                std::env::var("CLAUDE_API_BASE_URL").unwrap_or_else(|_| DEFAULT_BASE_URL.to_owned())
            }
        };
        raw.trim_end_matches('/').to_owned()
    }
}

impl ClaudeClient for ReqwestClaudeClient {
    async fn ask(&self, request: ClaudeRequest<'_>) -> Result<Value, ClaudeError> {
        let key = self.resolve_api_key()?;
        let base = self.resolve_base_url();
        let payload_str = serde_json::to_string(request.payload)
            .map_err(|_| ClaudeError("payload serialization error".to_owned()))?;

        let body = json!({
            "model": request.model,
            "max_tokens": MAX_TOKENS,
            "system": request.system,
            "output_config": {
                "effort": "low",
                "format": {
                    "type": "json_schema",
                    "schema": request.schema,
                },
            },
            "messages": [
                {
                    "role": "user",
                    "content": payload_str,
                }
            ],
        });

        let body_bytes = serde_json::to_vec(&body)
            .map_err(|_| ClaudeError("payload serialization error".to_owned()))?;
        let url = format!("{base}/v1/messages");
        let send_fut = async {
            let resp = self
                .client
                .post(url)
                .header("x-api-key", key)
                .header("anthropic-version", API_VERSION)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body_bytes)
                .send()
                .await
                .map_err(|e| {
                    if e.is_timeout() {
                        ClaudeError("timeout".to_owned())
                    } else {
                        ClaudeError("transport error".to_owned())
                    }
                })?;

            let status = resp.status();
            if status != reqwest::StatusCode::OK {
                return Err(ClaudeError(format!("HTTP {}", status.as_u16())));
            }

            let resp_bytes = resp
                .bytes()
                .await
                .map_err(|_| ClaudeError("invalid response json".to_owned()))?;
            let message: Value = serde_json::from_slice(&resp_bytes)
                .map_err(|_| ClaudeError("invalid response json".to_owned()))?;

            if message.get("stop_reason").and_then(Value::as_str) != Some("end_turn") {
                return Err(ClaudeError("the response did not end normally".to_owned()));
            }

            let mut text = String::new();
            if let Some(blocks) = message.get("content").and_then(Value::as_array) {
                for block in blocks {
                    if block.get("type").and_then(Value::as_str) == Some("text")
                        && let Some(part) = block.get("text").and_then(Value::as_str)
                    {
                        text.push_str(part);
                    }
                }
            }

            serde_json::from_str::<Value>(&text)
                .map_err(|_| ClaudeError("invalid output json".to_owned()))
        };

        tokio::time::timeout(request.timeout, send_fut)
            .await
            .map_err(|_| ClaudeError("timeout".to_owned()))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_server(
        status: &'static str,
        body: &'static str,
        delay: Duration,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn ask_succeeds_and_parses_structured_json() {
        let url = spawn_mock_server(
            "200 OK",
            r#"{"stop_reason":"end_turn","content":[{"type":"text","text":"{\"order\":[1,0]}"}]}"#,
            Duration::ZERO,
        )
        .await;
        let client = ReqwestClaudeClient::with_overrides("sk-secret-value", url).unwrap();
        let payload = json!({"query": "tea"});
        let schema = memory_core::rerank::schema();
        let out = client
            .ask(ClaudeRequest {
                model: "claude-haiku-5-5",
                system: "sys",
                payload: &payload,
                schema: &schema,
                timeout: Duration::from_secs(2),
            })
            .await
            .unwrap();
        assert_eq!(out, json!({"order": [1, 0]}));
    }

    #[tokio::test]
    async fn ask_rejects_empty_key_and_non_200_without_leaking_secrets() {
        let client = ReqwestClaudeClient::with_overrides("", "http://127.0.0.1:1").unwrap();
        let payload = json!({});
        let schema = json!({});
        let err = client
            .ask(ClaudeRequest {
                model: "m",
                system: "s",
                payload: &payload,
                schema: &schema,
                timeout: Duration::from_secs(1),
            })
            .await
            .unwrap_err();
        assert_eq!(err, ClaudeError("ANTHROPIC_API_KEY is not set".to_owned()));

        let url = spawn_mock_server("502 Bad Gateway", "secret-body-text", Duration::ZERO).await;
        let client = ReqwestClaudeClient::with_overrides("sk-never-log-me", url).unwrap();
        let err = client
            .ask(ClaudeRequest {
                model: "m",
                system: "s",
                payload: &payload,
                schema: &schema,
                timeout: Duration::from_secs(1),
            })
            .await
            .unwrap_err();
        assert_eq!(err, ClaudeError("HTTP 502".to_owned()));
        assert!(!err.0.contains("sk-never-log-me"));
        assert!(!err.0.contains("secret-body-text"));
    }

    #[tokio::test]
    async fn ask_enforces_total_timeout() {
        let url = spawn_mock_server(
            "200 OK",
            r#"{"stop_reason":"end_turn","content":[{"type":"text","text":"{}"}]}"#,
            Duration::from_millis(400),
        )
        .await;
        let client = ReqwestClaudeClient::with_overrides("sk-key", url).unwrap();
        let payload = json!({});
        let schema = json!({});
        let err = client
            .ask(ClaudeRequest {
                model: "m",
                system: "s",
                payload: &payload,
                schema: &schema,
                timeout: Duration::from_millis(50),
            })
            .await
            .unwrap_err();
        assert_eq!(err, ClaudeError("timeout".to_owned()));
    }
}
