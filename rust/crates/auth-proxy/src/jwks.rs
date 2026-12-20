use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use contracts::jwt::{
    DEFAULT_KID, FORCED_REFRESH_BACKOFF_SECS, JWKS_FETCH_TIMEOUT_SECS,
    JWKS_RETRY_AFTER_FAILURE_SECS, JWKS_TTL_SECS,
};
use jsonwebtoken::DecodingKey;
use reqwest::Client;
use serde_json::Value;
use tokio::sync::{Mutex, watch};

/// Ordered map from `kid` to RSA `DecodingKey` (C-JWT-2).
#[derive(Clone, Default)]
pub struct JwkSet {
    entries: Vec<(String, DecodingKey)>,
}

impl std::fmt::Debug for JwkSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kids: Vec<&str> = self.entries.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("JwkSet").field("kids", &kids).finish()
    }
}

impl JwkSet {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Parse a JWKS JSON document per C-JWT-2.
    ///
    /// Returns `(jwk_set, skipped_count)` or an error if the document is not a JSON object with a
    /// `keys` array.
    pub fn from_json_value(doc: &Value) -> Result<(Self, usize), &'static str> {
        let obj = doc.as_object().ok_or("JWKS document is not an object")?;
        let keys_arr = obj
            .get("keys")
            .and_then(Value::as_array)
            .ok_or("JWKS document missing keys array")?;

        let mut entries: Vec<(String, DecodingKey)> = Vec::new();
        let mut skipped = 0usize;

        for entry in keys_arr {
            let Some(entry_obj) = entry.as_object() else {
                skipped += 1;
                continue;
            };
            if entry_obj.get("kty").and_then(Value::as_str) != Some("RSA") {
                skipped += 1;
                continue;
            }
            let kid = match entry_obj.get("kid") {
                None => DEFAULT_KID.to_owned(),
                Some(Value::String(s)) => s.clone(),
                Some(_) => {
                    skipped += 1;
                    continue;
                }
            };
            let Some(n) = entry_obj.get("n").and_then(Value::as_str) else {
                skipped += 1;
                continue;
            };
            let Some(e) = entry_obj.get("e").and_then(Value::as_str) else {
                skipped += 1;
                continue;
            };
            if !valid_rsa_components(n, e) {
                skipped += 1;
                continue;
            }
            let Ok(key) = DecodingKey::from_rsa_components(n, e) else {
                skipped += 1;
                continue;
            };

            // Repeated `kid` replaces the earlier key while keeping its earlier position.
            if let Some(pos) = entries.iter().position(|(k, _)| k == &kid) {
                entries[pos].1 = key;
            } else {
                entries.push((kid, key));
            }
        }

        Ok((Self { entries }, skipped))
    }

    /// Pick the key matching `kid`, or fall back to the first kept entry (C-JWT-2).
    pub fn pick_key(&self, kid: Option<&str>) -> Option<&DecodingKey> {
        if self.entries.is_empty() {
            return None;
        }
        if let Some(k) = kid
            && !k.is_empty()
            && let Some((_, key)) = self.entries.iter().find(|(id, _)| id == k)
        {
            return Some(key);
        }
        Some(&self.entries[0].1)
    }
}

struct FetchState {
    fetched_at: Option<Instant>,
    retry_after: Option<Instant>,
    force_after: Option<Instant>,
    in_flight: Option<watch::Receiver<bool>>,
}

/// Single-flight JWKS fetcher with atomic `Arc<JwkSet>` swap and stale-while-revalidate.
#[derive(Clone)]
pub struct JwksCache {
    jwks_url: String,
    cache_ttl: Duration,
    client: Client,
    keys: Arc<RwLock<Arc<JwkSet>>>,
    state: Arc<Mutex<FetchState>>,
}

impl JwksCache {
    pub fn new(jwks_url: String) -> Result<Self, reqwest::Error> {
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(JWKS_FETCH_TIMEOUT_SECS))
            .build()?;
        Ok(Self::with_client(
            jwks_url,
            client,
            Duration::from_secs(JWKS_TTL_SECS),
        ))
    }

    pub fn with_client(jwks_url: String, client: Client, cache_ttl: Duration) -> Self {
        Self {
            jwks_url,
            cache_ttl,
            client,
            keys: Arc::new(RwLock::new(Arc::new(JwkSet::default()))),
            state: Arc::new(Mutex::new(FetchState {
                fetched_at: None,
                retry_after: None,
                force_after: None,
                in_flight: None,
            })),
        }
    }

    pub fn current_keys(&self) -> Arc<JwkSet> {
        self.keys
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Ensure keys are populated or refreshed according to C-JWT-3 and C-JWT-5.
    pub async fn ensure_keys(&self, force: bool) -> Arc<JwkSet> {
        let wait_rx = {
            let mut state = self.state.lock().await;
            let now = Instant::now();
            let current = self.current_keys();

            if !force
                && !current.is_empty()
                && state
                    .fetched_at
                    .is_some_and(|t| now.saturating_duration_since(t) <= self.cache_ttl)
            {
                return current;
            }

            if let Some(ref rx) = state.in_flight {
                if !current.is_empty() && !force {
                    return current;
                }
                rx.clone()
            } else {
                if state.retry_after.is_some_and(|t| now < t)
                    || (force && state.force_after.is_some_and(|t| now < t))
                {
                    return current;
                }

                let (tx, rx) = watch::channel(false);
                state.in_flight = Some(rx.clone());

                let cache = self.clone();
                tokio::spawn(async move {
                    cache.run_fetch().await;
                    let _ = tx.send(true);
                });

                if !current.is_empty() && !force {
                    return current;
                }
                rx
            }
        };

        let mut rx = wait_rx;
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                break;
            }
        }
        self.current_keys()
    }

    /// Open the 30-second negative-cache window after a post-refresh signature mismatch (C-JWT-3).
    ///
    /// Does not extend an already-open window.
    pub async fn record_forced_mismatch(&self) {
        let mut state = self.state.lock().await;
        let now = Instant::now();
        if state.force_after.is_none_or(|t| now >= t) {
            state.force_after = Some(now + Duration::from_secs(FORCED_REFRESH_BACKOFF_SECS));
        }
    }

    async fn run_fetch(&self) {
        let result = self.fetch_once().await;
        let now = Instant::now();

        let mut state = self.state.lock().await;
        match result {
            Ok((new_keys, skipped)) => {
                let count = new_keys.len();
                let is_empty = new_keys.is_empty();
                // Atomic swap: readers holding an earlier Arc<JwkSet> finish undisturbed.
                *self
                    .keys
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::new(new_keys);
                state.fetched_at = Some(now);
                state.retry_after = if is_empty {
                    Some(now + Duration::from_secs(JWKS_RETRY_AFTER_FAILURE_SECS))
                } else {
                    None
                };
                tracing::info!(fetched = count, skipped = skipped, "JWKS fetch succeeded");
            }
            Err(reason) => {
                state.retry_after = Some(now + Duration::from_secs(JWKS_RETRY_AFTER_FAILURE_SECS));
                tracing::warn!(reason = reason, "JWKS fetch rejected");
            }
        }
        state.in_flight = None;
    }

    async fn fetch_once(&self) -> Result<(JwkSet, usize), &'static str> {
        let resp = self
            .client
            .get(&self.jwks_url)
            .send()
            .await
            .map_err(|_| "request_failed")?;
        if resp.status() != reqwest::StatusCode::OK {
            return Err("non_200_status");
        }
        let bytes = resp.bytes().await.map_err(|_| "read_failed")?;
        let doc: Value = serde_json::from_slice(&bytes).map_err(|_| "invalid_json")?;
        JwkSet::from_json_value(&doc)
    }
}

fn valid_rsa_components(n_b64: &str, e_b64: &str) -> bool {
    let Some(n) = decode_b64url(n_b64) else {
        return false;
    };
    let Some(e) = decode_b64url(e_b64) else {
        return false;
    };
    // RSA modulus must be at least 1024 bits (128 bytes) and odd, with non-zero MSB.
    if n.len() < 128 || n[0] == 0 || (n[n.len() - 1] & 1) == 0 {
        return false;
    }
    // RSA public exponent must be >= 3 and odd, with non-zero MSB.
    if e.is_empty() || e[0] == 0 || (e[e.len() - 1] & 1) == 0 || (e.len() == 1 && e[0] < 3) {
        return false;
    }
    true
}

fn decode_b64url(input: &str) -> Option<Vec<u8>> {
    let s = input.trim_end_matches('=');
    if s.is_empty() || s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((s.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in s.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}
