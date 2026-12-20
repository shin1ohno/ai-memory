//! Voyage and OpenAI-compatible embedding client (`voyage.py`, `C-EMB-1`).
//!
//! Owner: `S-A2`.

use std::fmt;
use std::future::Future;
use std::time::Duration;

use contracts::embedding::{
    ATTEMPTS, BATCH_MAX, DEFAULT_DIMENSIONS, DEFAULT_ENDPOINT, RETRY_DELAY_MS,
};
use serde_json::{Value, json};

use crate::{EmbedError, Embedder, InputType};

/// Default embedding model (`voyage.py:29`, `C-EMB-1`, `C-OPS-2`).
pub const DEFAULT_MODEL: &str = "voyage-4-large";

/// Connect timeout for embedding HTTP calls (`C-EMB-1`).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Read timeout for embedding HTTP calls (`C-EMB-1`).
pub const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Embedding API request shape (`C-EMB-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmbeddingProvider {
    Voyage,
    OpenAi,
}

impl EmbeddingProvider {
    /// Parse `EMBEDDING_PROVIDER` (`"openai"` case-insensitively, else `Voyage`).
    pub fn from_str_lossy(value: &str) -> Self {
        if value.trim().eq_ignore_ascii_case("openai") {
            EmbeddingProvider::OpenAi
        } else {
            EmbeddingProvider::Voyage
        }
    }
}

/// Configuration for [`VoyageClient`], read from environment variables (`C-EMB-1`, `C-OPS-2`).
#[derive(Clone, PartialEq, Eq)]
pub struct EmbeddingConfig {
    pub api_key: String,
    pub endpoint: String,
    pub model: String,
    pub provider: EmbeddingProvider,
    pub dimensions: usize,
}

impl fmt::Debug for EmbeddingConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmbeddingConfig")
            .field("api_key", &"[REDACTED]")
            .field("endpoint", &self.endpoint)
            .field("model", &self.model)
            .field("provider", &self.provider)
            .field("dimensions", &self.dimensions)
            .finish()
    }
}

impl EmbeddingConfig {
    /// Load configuration from environment variables (`VOYAGE_API_KEY` required).
    pub fn from_env() -> Result<Self, EmbedError> {
        let api_key = std::env::var("VOYAGE_API_KEY")
            .map_err(|_| EmbedError("VOYAGE_API_KEY is not set".to_owned()))?;
        if api_key.is_empty() {
            return Err(EmbedError("VOYAGE_API_KEY is empty".to_owned()));
        }
        let endpoint = std::env::var("VOYAGE_ENDPOINT")
            .unwrap_or_else(|_| DEFAULT_ENDPOINT.to_owned())
            .trim_end_matches('/')
            .to_owned();
        let model = std::env::var("EMBEDDING_MODEL").unwrap_or_else(|_| DEFAULT_MODEL.to_owned());
        let provider = std::env::var("EMBEDDING_PROVIDER")
            .map(|v| EmbeddingProvider::from_str_lossy(&v))
            .unwrap_or(EmbeddingProvider::Voyage);
        let dimensions = std::env::var("EMBEDDING_DIMENSIONS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(DEFAULT_DIMENSIONS);
        Ok(EmbeddingConfig {
            api_key,
            endpoint,
            model,
            provider,
            dimensions,
        })
    }

    pub fn embeddings_url(&self) -> String {
        format!("{}/embeddings", self.endpoint.trim_end_matches('/'))
    }
}

/// Response from [`EmbeddingTransport::post`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmbeddingHttpResponse {
    pub status: u16,
    pub body: String,
}

/// Minimal HTTP POST seam for `voyage.rs` so retry and parsing logic live in `memory-core`
/// without depending on `reqwest` or `tokio`.
pub trait EmbeddingTransport: Send + Sync {
    fn post(
        &self,
        url: &str,
        bearer_token: &str,
        body: &Value,
    ) -> impl Future<Output = Result<EmbeddingHttpResponse, String>> + Send;
}

/// Build the JSON request body for `/embeddings` (`C-EMB-1`).
pub fn build_request_body(
    config: &EmbeddingConfig,
    inputs: &[String],
    input_type: InputType,
) -> Value {
    match config.provider {
        EmbeddingProvider::OpenAi => json!({
            "model": config.model,
            "input": inputs,
            "dimensions": config.dimensions,
        }),
        EmbeddingProvider::Voyage => json!({
            "model": config.model,
            "input": inputs,
            "input_type": input_type.as_str(),
            "output_dimension": config.dimensions,
        }),
    }
}

/// Parse `/embeddings` JSON response and sort vectors by `index` (`C-EMB-1`).
pub fn parse_response_vectors(
    body: &str,
    expected_len: usize,
    expected_dims: usize,
) -> Result<Vec<Vec<f32>>, EmbedError> {
    let parsed: Value = serde_json::from_str(body)
        .map_err(|e| EmbedError(format!("invalid embedding JSON: {e}")))?;
    let data = parsed
        .get("data")
        .and_then(|v| v.as_array())
        .ok_or_else(|| EmbedError("missing data array in embedding response".to_owned()))?;

    let mut indexed: Vec<(usize, Vec<f32>)> = Vec::with_capacity(data.len());
    for item in data {
        let idx = item
            .get("index")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| EmbedError("missing index in embedding item".to_owned()))?
            as usize;
        let vec_vals = item
            .get("embedding")
            .and_then(|v| v.as_array())
            .ok_or_else(|| EmbedError("missing embedding array in item".to_owned()))?;
        let mut vec = Vec::with_capacity(vec_vals.len());
        for num in vec_vals {
            let f = num
                .as_f64()
                .ok_or_else(|| EmbedError("non-numeric embedding value".to_owned()))?;
            vec.push(f as f32);
        }
        if expected_dims > 0 && vec.len() != expected_dims {
            return Err(EmbedError(format!(
                "embedding dimension mismatch: got {}, expected {}",
                vec.len(),
                expected_dims
            )));
        }
        indexed.push((idx, vec));
    }

    indexed.sort_by_key(|(idx, _)| *idx);
    if indexed.len() != expected_len {
        return Err(EmbedError(format!(
            "embedding count mismatch: got {}, expected {}",
            indexed.len(),
            expected_len
        )));
    }
    Ok(indexed.into_iter().map(|(_, v)| v).collect())
}

/// [`Embedder`] implementation backed by an [`EmbeddingTransport`] and a sleep callback.
pub struct VoyageClient<T, S> {
    config: EmbeddingConfig,
    transport: T,
    sleep: S,
}

impl<T, S> VoyageClient<T, S> {
    pub fn new(config: EmbeddingConfig, transport: T, sleep: S) -> Self {
        VoyageClient {
            config,
            transport,
            sleep,
        }
    }

    pub fn config(&self) -> &EmbeddingConfig {
        &self.config
    }
}

impl<T, S, Fut> Embedder for VoyageClient<T, S>
where
    T: EmbeddingTransport,
    S: Fn(Duration) -> Fut + Send + Sync,
    Fut: Future<Output = ()> + Send,
{
    fn dimensions(&self) -> usize {
        self.config.dimensions
    }

    async fn embed_batch(
        &self,
        inputs: &[String],
        input_type: InputType,
    ) -> Result<Vec<Vec<f32>>, EmbedError> {
        if inputs.is_empty() {
            return Ok(Vec::new());
        }
        if inputs.len() > BATCH_MAX {
            return Err(EmbedError(format!(
                "batch size {} exceeds BATCH_MAX {}",
                inputs.len(),
                BATCH_MAX
            )));
        }
        let url = self.config.embeddings_url();
        let body = build_request_body(&self.config, inputs, input_type);
        let mut last_err = String::new();

        for attempt in 0..ATTEMPTS {
            match self.transport.post(&url, &self.config.api_key, &body).await {
                Ok(resp) if resp.status >= 500 => {
                    let preview: String = resp.body.chars().take(200).collect();
                    last_err = format!("Voyage {}: {preview}", resp.status);
                    if attempt + 1 < ATTEMPTS {
                        (self.sleep)(Duration::from_millis(RETRY_DELAY_MS)).await;
                    }
                }
                Ok(resp) if resp.status >= 400 => {
                    // 4xx is not retryable — surface immediately.
                    let preview: String = resp.body.chars().take(200).collect();
                    return Err(EmbedError(format!("Voyage {}: {preview}", resp.status)));
                }
                Ok(resp) => {
                    return parse_response_vectors(
                        &resp.body,
                        inputs.len(),
                        self.config.dimensions,
                    );
                }
                Err(err) => {
                    last_err = err;
                    if attempt + 1 < ATTEMPTS {
                        (self.sleep)(Duration::from_millis(RETRY_DELAY_MS)).await;
                    }
                }
            }
        }
        Err(EmbedError(format!(
            "Voyage embeddings unavailable after retry: {last_err}"
        )))
    }
}

/// Embed a single query string (`input_type = "query"`, `voyage.py:93`).
pub async fn embed_query(embedder: &impl Embedder, text: &str) -> Result<Vec<f32>, EmbedError> {
    let inputs = [text.to_owned()];
    let mut out = embedder.embed_batch(&inputs, InputType::Query).await?;
    out.pop()
        .ok_or_else(|| EmbedError("empty response for query embedding".to_owned()))
}

/// Embed stored content in batches of at most [`BATCH_MAX`] (`input_type = "document"`, `voyage.py:99`).
pub async fn embed_documents(
    embedder: &impl Embedder,
    texts: &[String],
) -> Result<Vec<Vec<f32>>, EmbedError> {
    if texts.is_empty() {
        return Ok(Vec::new());
    }
    let mut results = Vec::with_capacity(texts.len());
    for chunk in texts.chunks(BATCH_MAX) {
        let mut batch = embedder.embed_batch(chunk, InputType::Document).await?;
        results.append(&mut batch);
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::pin::pin;
    use std::sync::Mutex;
    use std::task::{Context, Poll, Waker};

    fn now<F: Future>(f: F) -> F::Output {
        let mut f = pin!(f);
        match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("future not ready"),
        }
    }

    struct RecordedCall {
        url: String,
        bearer: String,
        body: Value,
    }

    struct MockTransport {
        responses: Mutex<VecDeque<Result<EmbeddingHttpResponse, String>>>,
        calls: Mutex<Vec<RecordedCall>>,
    }

    impl MockTransport {
        fn new(responses: Vec<Result<EmbeddingHttpResponse, String>>) -> Self {
            MockTransport {
                responses: Mutex::new(responses.into()),
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl EmbeddingTransport for MockTransport {
        async fn post(
            &self,
            url: &str,
            bearer_token: &str,
            body: &Value,
        ) -> Result<EmbeddingHttpResponse, String> {
            self.calls.lock().unwrap().push(RecordedCall {
                url: url.to_owned(),
                bearer: bearer_token.to_owned(),
                body: body.clone(),
            });
            self.responses.lock().unwrap().pop_front().unwrap()
        }
    }

    fn test_config(provider: EmbeddingProvider) -> EmbeddingConfig {
        EmbeddingConfig {
            api_key: "test-key".to_owned(),
            endpoint: DEFAULT_ENDPOINT.to_owned(),
            model: DEFAULT_MODEL.to_owned(),
            provider,
            dimensions: 2,
        }
    }

    #[test]
    fn provider_selection_matches_contract() {
        assert_eq!(
            EmbeddingProvider::from_str_lossy("OpenAI"),
            EmbeddingProvider::OpenAi
        );
        assert_eq!(
            EmbeddingProvider::from_str_lossy("voyage"),
            EmbeddingProvider::Voyage
        );
        assert_eq!(
            EmbeddingProvider::from_str_lossy("unknown"),
            EmbeddingProvider::Voyage
        );
    }

    #[test]
    fn voyage_and_openai_request_shapes_and_index_ordering() {
        let transport = MockTransport::new(vec![Ok(EmbeddingHttpResponse {
            status: 200,
            body: json!({
                "data": [
                    {"index": 1, "embedding": [3.0, 4.0]},
                    {"index": 0, "embedding": [1.0, 2.0]},
                ]
            })
            .to_string(),
        })]);
        let client = VoyageClient::new(test_config(EmbeddingProvider::Voyage), transport, |_| {
            std::future::ready(())
        });
        let vecs = now(client.embed_batch(&["a".into(), "b".into()], InputType::Query)).unwrap();
        assert_eq!(vecs, vec![vec![1.0, 2.0], vec![3.0, 4.0]]);

        let calls = client.transport.calls.lock().unwrap();
        assert_eq!(calls[0].url, "https://api.voyageai.com/v1/embeddings");
        assert_eq!(calls[0].bearer, "test-key");
        assert_eq!(
            calls[0].body,
            json!({
                "model": DEFAULT_MODEL,
                "input": ["a", "b"],
                "input_type": "query",
                "output_dimension": 2,
            })
        );

        let openai_body = build_request_body(
            &test_config(EmbeddingProvider::OpenAi),
            &["a".into()],
            InputType::Document,
        );
        assert_eq!(
            openai_body,
            json!({
                "model": DEFAULT_MODEL,
                "input": ["a"],
                "dimensions": 2,
            })
        );
    }

    #[test]
    fn retries_once_on_5xx_or_transport_but_not_4xx() {
        let sleeps = Mutex::new(Vec::new());
        let transport = MockTransport::new(vec![
            Ok(EmbeddingHttpResponse {
                status: 503,
                body: "busy".to_owned(),
            }),
            Ok(EmbeddingHttpResponse {
                status: 200,
                body: json!({"data": [{"index": 0, "embedding": [0.5, 0.5]}]}).to_string(),
            }),
        ]);
        let client = VoyageClient::new(test_config(EmbeddingProvider::Voyage), transport, |d| {
            sleeps.lock().unwrap().push(d);
            std::future::ready(())
        });
        let vec = now(embed_query(&client, "hello")).unwrap();
        assert_eq!(vec, vec![0.5, 0.5]);
        assert_eq!(
            sleeps.lock().unwrap().as_slice(),
            &[Duration::from_millis(RETRY_DELAY_MS)]
        );

        // 4xx fails immediately with no retry and no sleep.
        let sleeps4 = Mutex::new(Vec::new());
        let transport4 = MockTransport::new(vec![Ok(EmbeddingHttpResponse {
            status: 401,
            body: "bad key".to_owned(),
        })]);
        let client4 = VoyageClient::new(test_config(EmbeddingProvider::Voyage), transport4, |d| {
            sleeps4.lock().unwrap().push(d);
            std::future::ready(())
        });
        let err = now(embed_query(&client4, "hello")).unwrap_err();
        assert!(err.0.contains("401"));
        assert!(sleeps4.lock().unwrap().is_empty());
        assert_eq!(client4.transport.calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn embed_documents_splits_into_128_batches() {
        let inputs: Vec<String> = (0..145).map(|i| format!("doc-{i}")).collect();
        let make_resp = |n: usize| {
            let data: Vec<Value> = (0..n)
                .map(|i| json!({"index": i, "embedding": [i as f32, 1.0]}))
                .collect();
            Ok(EmbeddingHttpResponse {
                status: 200,
                body: json!({"data": data}).to_string(),
            })
        };
        let transport = MockTransport::new(vec![make_resp(128), make_resp(17)]);
        let client = VoyageClient::new(test_config(EmbeddingProvider::Voyage), transport, |_| {
            std::future::ready(())
        });
        let out = now(embed_documents(&client, &inputs)).unwrap();
        assert_eq!(out.len(), 145);
        let calls = client.transport.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].body["input"].as_array().unwrap().len(), 128);
        assert_eq!(calls[1].body["input"].as_array().unwrap().len(), 17);
    }

    #[test]
    fn embedding_config_debug_redacts_api_key() {
        let cfg = test_config(EmbeddingProvider::Voyage);
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("test-key"), "api_key leaked in Debug: {dbg}");
    }
}
