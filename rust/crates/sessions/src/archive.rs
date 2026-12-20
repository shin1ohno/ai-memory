//! S3/GCS archive backend and zstd/tar framing (`sessions_archive.py`).
//!
//! Owner: `S-B2` (implements [`crate::seam::ArchiveNames`], [`crate::seam::ArchiveCodec`],
//! [`crate::seam::ObjectStore`], and [`crate::seam::ArchiveConfig`]).

use std::collections::BTreeMap;
use std::io::Read as _;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock};

use crate::seam::{
    ARCHIVE_ZSTD_LEVEL, ArchiveCodec, ArchiveConfig, ArchiveConfigError, ArchiveError,
    ArchiveNames, Env, ObjectKind, ObjectStore, SigV4, SignParams,
};
use crate::sigv4::{AwsSigV4, percent_encode};

pub const PREFIX: &str = "sessions/";
pub const MAX_OFFSET: u64 = 1_000_000_000_000;

const READ_CHUNK_SIZE: usize = 65_536;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(60);

const GCS_METADATA_TOKEN_URL: &str =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";
const GCS_API_BASE: &str = "https://storage.googleapis.com";

fn host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A[a-z0-9-]{1,63}\z").expect("valid HOST_RE"))
}

fn session_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A[0-9a-f-]{36}\z").expect("valid SESSION_ID_RE"))
}

fn tool_result_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\A[A-Za-z0-9_][A-Za-z0-9._-]{0,127}\z").expect("valid TOOL_RESULT_NAME_RE")
    })
}

fn session_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\Ask_[a-z2-7]{32}\z").expect("valid SESSION_KEY_RE"))
}

/// Default [`ArchiveNames`] implementation matching `sessions_archive.py`.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultArchiveNames;

impl ArchiveNames for DefaultArchiveNames {
    fn object_name(
        &self,
        host: &str,
        session_key: &str,
        kind: &ObjectKind,
    ) -> Result<String, ArchiveError> {
        object_name(host, session_key, kind)
    }

    fn is_valid_host(&self, host: &str) -> bool {
        host_re().is_match(host)
    }

    fn is_valid_session_id(&self, session_id: &str) -> bool {
        session_id_re().is_match(session_id)
    }

    fn is_valid_tool_result_name(&self, name: &str) -> bool {
        tool_result_name_re().is_match(name)
    }

    fn is_valid_session_key(&self, session_key: &str) -> bool {
        session_key_re().is_match(session_key)
    }
}

/// Build a validated, percent-encoded archive object name under `sessions/`.
pub fn object_name(
    host: &str,
    session_key: &str,
    kind: &ObjectKind,
) -> Result<String, ArchiveError> {
    if !host_re().is_match(host) {
        return Err(ArchiveError::InvalidName("invalid host".to_string()));
    }
    if !session_key_re().is_match(session_key) {
        return Err(ArchiveError::InvalidName("invalid session_key".to_string()));
    }

    let mut segs: Vec<String> = Vec::with_capacity(4);
    segs.push(host.to_string());
    segs.push(session_key.to_string());
    let mut tail = "";

    match kind {
        ObjectKind::Prefix => {
            tail = "/";
        }
        ObjectKind::Segment { generation, offset } => {
            if *offset >= MAX_OFFSET {
                return Err(ArchiveError::InvalidName(
                    "invalid generation/offset".to_string(),
                ));
            }
            segs.push(format!("g{generation}"));
            segs.push(format!("{offset:012}.jsonl.zst"));
        }
        ObjectKind::ToolResult { name } => {
            if !tool_result_name_re().is_match(name) {
                return Err(ArchiveError::InvalidName(
                    "invalid tool-results name".to_string(),
                ));
            }
            segs.push("tool-results".to_string());
            segs.push(format!("{name}.zst"));
        }
    }

    for seg in &segs {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains('/') {
            return Err(ArchiveError::InvalidName("invalid segment".to_string()));
        }
    }

    let encoded: Vec<String> = segs.iter().map(|s| percent_encode(s, b"-_.~")).collect();
    let name = format!("{PREFIX}{}{tail}", encoded.join("/"));
    if !name.starts_with(PREFIX) || name.split('/').any(|p| p == "." || p == "..") {
        return Err(ArchiveError::InvalidName(
            "name escapes sessions/".to_string(),
        ));
    }
    Ok(name)
}

/// zstd archive codec: level 3 with content size in the frame header, bounded decompression.
#[derive(Clone, Copy, Debug, Default)]
pub struct ZstdArchiveCodec;

impl ArchiveCodec for ZstdArchiveCodec {
    fn compress(&self, data: &[u8]) -> Result<Vec<u8>, ArchiveError> {
        // `zstd::bulk::compress` writes the pledged content size into the frame header.
        zstd::bulk::compress(data, ARCHIVE_ZSTD_LEVEL)
            .map_err(|e| ArchiveError::Unavailable(format!("zstd compress failed: {e}")))
    }

    fn decompress(&self, data: &[u8], max_output: usize) -> Result<Vec<u8>, ArchiveError> {
        if data.is_empty() {
            return Err(ArchiveError::Corrupt(
                "archive object is not valid zstd".to_string(),
            ));
        }
        let mut decoder = zstd::stream::read::Decoder::new(data)
            .map_err(|_| ArchiveError::Corrupt("archive object is not valid zstd".to_string()))?;
        let mut out = Vec::new();
        let mut buf = [0u8; READ_CHUNK_SIZE];
        loop {
            let n = decoder.read(&mut buf).map_err(|_| {
                ArchiveError::Corrupt("archive object is not valid zstd".to_string())
            })?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > max_output {
                return Err(ArchiveError::Corrupt(
                    "archive object exceeds the decompression limit".to_string(),
                ));
            }
            out.extend_from_slice(&buf[..n]);
        }
        Ok(out)
    }
}

/// Build an uncompressed `application/x-tar` archive for `GET /archive/tool-results`.
///
/// Entries are sorted by name, written as regular files with mode `0600`.
pub fn build_tool_results_tar<'a>(
    entries: &[(&'a str, &'a [u8])],
) -> Result<Vec<u8>, ArchiveError> {
    let mut sorted: Vec<(&'a str, &'a [u8])> = entries.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(b.0));

    let mut builder = tar::Builder::new(Vec::new());
    for (name, data) in sorted {
        if !tool_result_name_re().is_match(name) {
            return Err(ArchiveError::InvalidName(
                "invalid tool-results name".to_string(),
            ));
        }
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o600);
        header.set_size(data.len() as u64);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_cksum();
        builder
            .append_data(&mut header, name, data)
            .map_err(|e| ArchiveError::Unavailable(format!("tar build failed: {e}")))?;
    }
    builder
        .into_inner()
        .map_err(|e| ArchiveError::Unavailable(format!("tar finalize failed: {e}")))
}

fn check_status(status: reqwest::StatusCode, what: &str) -> Result<(), ArchiveError> {
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(ArchiveError::NotFound);
    }
    if !status.is_success() {
        return Err(ArchiveError::Unavailable(format!(
            "{what}: storage answered {}",
            status.as_u16()
        )));
    }
    Ok(())
}

fn amz_date_utc(now: SystemTime) -> String {
    let secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;
    format!("{year:04}{month:02}{day:02}T{hour:02}{min:02}{sec:02}Z")
}

// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

struct CachedToken {
    token: String,
    expires_at: Option<Instant>,
}

impl std::fmt::Debug for CachedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedToken")
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Deserialize)]
struct MetadataTokenResponse {
    access_token: String,
    #[serde(default = "default_expires_in")]
    expires_in: f64,
}

fn default_expires_in() -> f64 {
    300.0
}

#[derive(Deserialize)]
struct GcsListResponse {
    #[serde(default)]
    items: Vec<GcsListItem>,
    #[serde(default, rename = "nextPageToken")]
    next_page_token: String,
}

#[derive(Deserialize)]
struct GcsListItem {
    name: String,
}

/// Google Cloud Storage JSON API backend with GCE metadata-server token caching.
#[derive(Clone)]
pub struct GCSBackend {
    bucket: String,
    api_base: String,
    metadata_url: String,
    client: reqwest::Client,
    token_cache: Arc<Mutex<CachedToken>>,
}

impl std::fmt::Debug for GCSBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GCSBackend")
            .field("bucket", &self.bucket)
            .field("api_base", &self.api_base)
            .field("metadata_url", &self.metadata_url)
            .field("client", &self.client)
            .field("token_cache", &"<redacted>")
            .finish()
    }
}

impl GCSBackend {
    pub fn new(bucket: impl Into<String>, client: reqwest::Client) -> Self {
        Self::with_endpoints(bucket, client, GCS_API_BASE, GCS_METADATA_TOKEN_URL)
    }

    pub fn with_endpoints(
        bucket: impl Into<String>,
        client: reqwest::Client,
        api_base: impl Into<String>,
        metadata_url: impl Into<String>,
    ) -> Self {
        Self {
            bucket: bucket.into(),
            api_base: api_base.into().trim_end_matches('/').to_string(),
            metadata_url: metadata_url.into(),
            client,
            token_cache: Arc::new(Mutex::new(CachedToken {
                token: String::new(),
                expires_at: None,
            })),
        }
    }

    async fn auth_header(&self) -> Result<String, ArchiveError> {
        let mut cache = self.token_cache.lock().await;
        let now = Instant::now();
        let needs_refresh = cache.token.is_empty()
            || cache
                .expires_at
                .is_none_or(|exp| now + TOKEN_REFRESH_MARGIN >= exp);

        if needs_refresh {
            let resp = self
                .client
                .get(&self.metadata_url)
                .header("Metadata-Flavor", "Google")
                .send()
                .await
                .map_err(|_| ArchiveError::Unavailable("metadata token unavailable".to_string()))?;

            let status = resp.status();
            if status != reqwest::StatusCode::OK {
                return Err(ArchiveError::Unavailable(format!(
                    "metadata token: {}",
                    status.as_u16()
                )));
            }
            let body = resp
                .bytes()
                .await
                .map_err(|_| ArchiveError::Unavailable("metadata token unavailable".to_string()))?;
            let parsed: MetadataTokenResponse = serde_json::from_slice(&body)
                .map_err(|_| ArchiveError::Unavailable("metadata token unavailable".to_string()))?;
            const MAX_TOKEN_TTL_SECS: f64 = 24.0 * 60.0 * 60.0;
            let ttl = if parsed.expires_in.is_finite() && parsed.expires_in > 0.0 {
                Duration::from_secs_f64(parsed.expires_in.min(MAX_TOKEN_TTL_SECS))
            } else {
                Duration::ZERO
            };
            cache.token = parsed.access_token;
            cache.expires_at = Some(Instant::now() + ttl);
        }

        Ok(format!("Bearer {}", cache.token))
    }

    fn obj_url(&self, name: &str) -> String {
        format!(
            "{}/storage/v1/b/{}/o/{}",
            self.api_base,
            percent_encode(&self.bucket, b"-_.~"),
            percent_encode(name, b"-_.~")
        )
    }

    async fn send_authed(
        &self,
        method: reqwest::Method,
        url: &str,
        what: &str,
        body: Option<Vec<u8>>,
    ) -> Result<reqwest::Response, ArchiveError> {
        let auth = self.auth_header().await?;
        let mut req = self
            .client
            .request(method, url)
            .header("Authorization", auth);
        if let Some(bytes) = body {
            req = req.body(bytes);
        }
        req.send()
            .await
            .map_err(|_| ArchiveError::Unavailable(format!("{what}: reqwest error")))
    }
}

impl ObjectStore for GCSBackend {
    async fn put(&self, name: &str, data: &[u8]) -> Result<(), ArchiveError> {
        let url = format!(
            "{}/upload/storage/v1/b/{}/o?uploadType=media&name={}",
            self.api_base,
            percent_encode(&self.bucket, b"-_.~"),
            percent_encode(name, b"-_.~")
        );
        let resp = self
            .send_authed(reqwest::Method::POST, &url, "put", Some(data.to_vec()))
            .await?;
        check_status(resp.status(), "put")
    }

    async fn get(&self, name: &str) -> Result<Vec<u8>, ArchiveError> {
        let url = format!("{}?alt=media", self.obj_url(name));
        let resp = self
            .send_authed(reqwest::Method::GET, &url, "get", None)
            .await?;
        check_status(resp.status(), "get")?;
        let bytes = resp
            .bytes()
            .await
            .map_err(|_| ArchiveError::Unavailable("get: reqwest error".to_string()))?;
        Ok(bytes.to_vec())
    }

    async fn delete(&self, name: &str) -> Result<(), ArchiveError> {
        let url = self.obj_url(name);
        let resp = self
            .send_authed(reqwest::Method::DELETE, &url, "delete", None)
            .await?;
        if resp.status() != reqwest::StatusCode::NOT_FOUND {
            check_status(resp.status(), "delete")?;
        }
        Ok(())
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, ArchiveError> {
        let mut names = Vec::new();
        let mut token = String::new();
        loop {
            let mut url = format!(
                "{}/storage/v1/b/{}/o?prefix={}&fields=items(name),nextPageToken",
                self.api_base,
                percent_encode(&self.bucket, b"-_.~"),
                percent_encode(prefix, b"-_.~")
            );
            if !token.is_empty() {
                url.push_str("&pageToken=");
                url.push_str(&percent_encode(&token, b"-_.~"));
            }
            let resp = self
                .send_authed(reqwest::Method::GET, &url, "list", None)
                .await?;
            check_status(resp.status(), "list")?;
            let bytes = resp
                .bytes()
                .await
                .map_err(|_| ArchiveError::Unavailable("list: reqwest error".to_string()))?;
            let parsed: GcsListResponse = serde_json::from_slice(&bytes)
                .map_err(|_| ArchiveError::Unavailable("list: invalid json".to_string()))?;
            names.extend(parsed.items.into_iter().map(|i| i.name));
            if parsed.next_page_token.is_empty() {
                return Ok(names);
            }
            token = parsed.next_page_token;
        }
    }
}

/// S3 REST API (virtual-hosted style) signed with SigV4.
#[derive(Clone)]
pub struct S3Backend {
    bucket: String,
    region: String,
    host: String,
    endpoint: String,
    access_key: String,
    secret_key: String,
    client: reqwest::Client,
}

impl std::fmt::Debug for S3Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Backend")
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("host", &self.host)
            .field("endpoint", &self.endpoint)
            .field("access_key", &"<redacted>")
            .field("secret_key", &"<redacted>")
            .field("client", &self.client)
            .finish()
    }
}

impl S3Backend {
    pub fn new(
        bucket: impl Into<String>,
        region: impl Into<String>,
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
        client: reqwest::Client,
    ) -> Self {
        let bucket = bucket.into();
        let region = region.into();
        let host = format!("{bucket}.s3.{region}.amazonaws.com");
        let endpoint = format!("https://{host}");
        Self {
            bucket,
            region,
            host,
            endpoint,
            access_key: access_key.into(),
            secret_key: secret_key.into(),
            client,
        }
    }

    pub fn with_endpoint(
        bucket: impl Into<String>,
        region: impl Into<String>,
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
        client: reqwest::Client,
        endpoint: impl Into<String>,
    ) -> Self {
        let mut s = Self::new(bucket, region, access_key, secret_key, client);
        s.endpoint = endpoint.into().trim_end_matches('/').to_string();
        s
    }

    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    fn object_path(name: &str) -> String {
        format!("/{}", percent_encode(name, b"/-_.~%"))
    }

    async fn send_signed(
        &self,
        method: reqwest::Method,
        path: &str,
        query: &[(String, String)],
        payload: &[u8],
        what: &str,
    ) -> Result<reqwest::Response, ArchiveError> {
        let amz_date = amz_date_utc(SystemTime::now());
        let q = AwsSigV4.canonical_query(query);
        let signed_headers = AwsSigV4.sign_headers(&SignParams {
            method: method.as_str(),
            host: &self.host,
            path,
            query: &q,
            payload,
            access_key: &self.access_key,
            secret_key: &self.secret_key,
            region: &self.region,
            service: "s3",
            amz_date: &amz_date,
            extra_headers: &[],
        });

        let url = if q.is_empty() {
            format!("{}{}", self.endpoint, path)
        } else {
            format!("{}{}?{}", self.endpoint, path, q)
        };

        let mut req = self.client.request(method, &url);
        for (k, v) in signed_headers {
            req = req.header(&k, v);
        }
        if !payload.is_empty() {
            req = req.body(payload.to_vec());
        }
        req.send()
            .await
            .map_err(|_| ArchiveError::Unavailable(format!("{what}: reqwest error")))
    }
}

impl ObjectStore for S3Backend {
    async fn put(&self, name: &str, data: &[u8]) -> Result<(), ArchiveError> {
        let path = Self::object_path(name);
        let resp = self
            .send_signed(reqwest::Method::PUT, &path, &[], data, "put")
            .await?;
        check_status(resp.status(), "put")
    }

    async fn get(&self, name: &str) -> Result<Vec<u8>, ArchiveError> {
        let path = Self::object_path(name);
        let resp = self
            .send_signed(reqwest::Method::GET, &path, &[], b"", "get")
            .await?;
        check_status(resp.status(), "get")?;
        let bytes = resp
            .bytes()
            .await
            .map_err(|_| ArchiveError::Unavailable("get: reqwest error".to_string()))?;
        Ok(bytes.to_vec())
    }

    async fn delete(&self, name: &str) -> Result<(), ArchiveError> {
        let path = Self::object_path(name);
        let resp = self
            .send_signed(reqwest::Method::DELETE, &path, &[], b"", "delete")
            .await?;
        if resp.status() != reqwest::StatusCode::NOT_FOUND {
            check_status(resp.status(), "delete")?;
        }
        Ok(())
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, ArchiveError> {
        let mut names = Vec::new();
        let mut token = String::new();
        loop {
            let mut query = vec![
                ("list-type".to_string(), "2".to_string()),
                ("prefix".to_string(), prefix.to_string()),
            ];
            if !token.is_empty() {
                query.push(("continuation-token".to_string(), token.clone()));
            }
            let resp = self
                .send_signed(reqwest::Method::GET, "/", &query, b"", "list")
                .await?;
            check_status(resp.status(), "list")?;
            let bytes = resp
                .bytes()
                .await
                .map_err(|_| ArchiveError::Unavailable("list: reqwest error".to_string()))?;
            let xml = std::str::from_utf8(&bytes)
                .map_err(|_| ArchiveError::Unavailable("list: invalid utf8 xml".to_string()))?;
            if !has_list_bucket_result_element(xml) {
                return Err(ArchiveError::Unavailable("list: invalid xml".to_string()));
            }
            names.extend(extract_xml_tag_values(xml, "Key"));
            let next = extract_xml_tag_values(xml, "NextContinuationToken");
            let next_token = next.into_iter().find(|s| !s.is_empty());
            let truncated = extract_xml_tag_values(xml, "IsTruncated")
                .into_iter()
                .any(|v| v.trim().eq_ignore_ascii_case("true"));
            match next_token {
                Some(t) => token = t,
                None if truncated => {
                    return Err(ArchiveError::Unavailable(
                        "list: truncated response without continuation token".to_string(),
                    ));
                }
                None => return Ok(names),
            }
        }
    }
}

fn has_list_bucket_result_element(xml: &str) -> bool {
    !extract_xml_tag_values(xml, "ListBucketResult").is_empty()
}

/// Extract text values for XML elements whose local name matches `tag`,
/// handling optional namespace prefixes (e.g. `<ns:Key>`) and XML entities.
fn extract_xml_tag_values(xml: &str, tag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(open_idx) = rest.find('<') {
        rest = &rest[open_idx + 1..];
        let Some(gt_idx) = rest.find('>') else {
            break;
        };
        let header = &rest[..gt_idx];
        rest = &rest[gt_idx + 1..];

        if header.starts_with('/')
            || header.starts_with('?')
            || header.starts_with('!')
            || header.ends_with('/')
        {
            continue;
        }
        let tag_part = header.split_whitespace().next().unwrap_or("");
        let local = tag_part.rsplit(':').next().unwrap_or(tag_part);
        if local != tag {
            continue;
        }

        // Find matching closing tag `</...:tag>` or `</tag>`.
        let mut scan = rest;
        let mut found_end = None;
        let mut offset = 0;
        while let Some(close_start) = scan.find("</") {
            let after_slash = &scan[close_start + 2..];
            if let Some(close_gt) = after_slash.find('>') {
                let close_name = after_slash[..close_gt].trim();
                let close_local = close_name.rsplit(':').next().unwrap_or(close_name);
                if close_local == tag {
                    found_end = Some((
                        offset + close_start,
                        offset + close_start + 2 + close_gt + 1,
                    ));
                    break;
                }
                let step = close_start + 2 + close_gt + 1;
                offset += step;
                scan = &scan[step..];
            } else {
                break;
            }
        }

        if let Some((end_text, skip_to)) = found_end {
            out.push(unescape_xml(&rest[..end_text]));
            rest = &rest[skip_to..];
        }
    }
    out
}

fn unescape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp + 1..];
        if let Some(semi) = rest.find(';') {
            let entity = &rest[..semi];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => {
                    entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &rest[semi + 1..];
            } else {
                out.push('&');
            }
        } else {
            out.push('&');
            break;
        }
    }
    out.push_str(rest);
    out
}

/// Concrete [`ObjectStore`] over the supported production backends (S3 and GCS).
#[derive(Clone, Debug)]
pub enum ArchiveBackend {
    S3(S3Backend),
    Gcs(GCSBackend),
}

impl ObjectStore for ArchiveBackend {
    async fn put(&self, name: &str, data: &[u8]) -> Result<(), ArchiveError> {
        match self {
            ArchiveBackend::S3(s3) => s3.put(name, data).await,
            ArchiveBackend::Gcs(gcs) => gcs.put(name, data).await,
        }
    }

    async fn get(&self, name: &str) -> Result<Vec<u8>, ArchiveError> {
        match self {
            ArchiveBackend::S3(s3) => s3.get(name).await,
            ArchiveBackend::Gcs(gcs) => gcs.get(name).await,
        }
    }

    async fn delete(&self, name: &str) -> Result<(), ArchiveError> {
        match self {
            ArchiveBackend::S3(s3) => s3.delete(name).await,
            ArchiveBackend::Gcs(gcs) => gcs.delete(name).await,
        }
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, ArchiveError> {
        match self {
            ArchiveBackend::S3(s3) => s3.list(prefix).await,
            ArchiveBackend::Gcs(gcs) => gcs.list(prefix).await,
        }
    }
}

/// In-memory [`ObjectStore`] for unit and integration tests.
#[derive(Clone, Debug, Default)]
pub struct MemoryBackend {
    objects: Arc<RwLock<BTreeMap<String, Vec<u8>>>>,
}

impl MemoryBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ObjectStore for MemoryBackend {
    async fn put(&self, name: &str, data: &[u8]) -> Result<(), ArchiveError> {
        self.objects
            .write()
            .await
            .insert(name.to_string(), data.to_vec());
        Ok(())
    }

    async fn get(&self, name: &str) -> Result<Vec<u8>, ArchiveError> {
        self.objects
            .read()
            .await
            .get(name)
            .cloned()
            .ok_or(ArchiveError::NotFound)
    }

    async fn delete(&self, name: &str) -> Result<(), ArchiveError> {
        self.objects.write().await.remove(name);
        Ok(())
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, ArchiveError> {
        Ok(self
            .objects
            .read()
            .await
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }
}

/// Environment-based [`ArchiveConfig`] selecting S3, GCS, or disabled (`none`).
#[derive(Clone, Copy, Debug, Default)]
pub struct EnvArchiveConfig;

impl EnvArchiveConfig {
    fn build_http_client(env: &Env) -> Result<reqwest::Client, ArchiveConfigError> {
        let mut builder = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none());

        let cert_path = env
            .get("SSL_CERT_FILE")
            .filter(|v| !v.is_empty())
            .cloned()
            .or_else(|| {
                std::env::var("SSL_CERT_FILE")
                    .ok()
                    .filter(|v| !v.is_empty())
            });

        if let Some(path) = cert_path {
            let pem = std::fs::read(&path).map_err(|e| {
                ArchiveConfigError(format!("failed to read SSL_CERT_FILE {path}: {e}"))
            })?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem)
                .map_err(|e| ArchiveConfigError(format!("invalid SSL_CERT_FILE {path}: {e}")))?;
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }

        builder
            .build()
            .map_err(|e| ArchiveConfigError(format!("failed to build http client: {e}")))
    }
}

impl ArchiveConfig for EnvArchiveConfig {
    type Store = ArchiveBackend;

    fn disabled(&self, env: &Env) -> bool {
        env.get("SESSION_ARCHIVE_BACKEND").map(String::as_str) == Some("none")
    }

    fn backend_from_env(&self, env: &Env) -> Result<Option<Self::Store>, ArchiveConfigError> {
        let kind = env
            .get("SESSION_ARCHIVE_BACKEND")
            .map(String::as_str)
            .unwrap_or("");
        if kind.is_empty() || kind == "none" {
            return Ok(None);
        }

        let bucket = env
            .get("SESSION_ARCHIVE_BUCKET")
            .map(String::as_str)
            .unwrap_or("");
        if bucket.is_empty() {
            return Err(ArchiveConfigError(
                "SESSION_ARCHIVE_BUCKET is required".to_string(),
            ));
        }

        let client = Self::build_http_client(env)?;

        match kind {
            "gcs" => Ok(Some(ArchiveBackend::Gcs(GCSBackend::new(bucket, client)))),
            "s3" => {
                let ak = env
                    .get("SESSION_ARCHIVE_AWS_ACCESS_KEY_ID")
                    .map(String::as_str)
                    .unwrap_or("");
                let sk = env
                    .get("SESSION_ARCHIVE_AWS_SECRET_ACCESS_KEY")
                    .map(String::as_str)
                    .unwrap_or("");
                let region = env
                    .get("SESSION_ARCHIVE_AWS_REGION")
                    .map(String::as_str)
                    .unwrap_or("");
                if ak.is_empty() || sk.is_empty() || region.is_empty() {
                    return Err(ArchiveConfigError(
                        "s3 archive needs SESSION_ARCHIVE_AWS_{ACCESS_KEY_ID,SECRET_ACCESS_KEY,REGION}"
                            .to_string(),
                    ));
                }
                Ok(Some(ArchiveBackend::S3(S3Backend::new(
                    bucket, region, ak, sk, client,
                ))))
            }
            _ => Err(ArchiveConfigError(format!(
                "unknown SESSION_ARCHIVE_BACKEND {kind:?}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::seam::ARCHIVE_MAX_CHUNK_OUTPUT;

    const VALID_KEY: &str = "sk_abcdefghijklmnopqrstuvwxyz234567";

    #[test]
    fn object_names_and_validation() {
        let names = DefaultArchiveNames;
        assert!(names.is_valid_host("pro-dev"));
        assert!(!names.is_valid_host("pro-dev\n"));
        assert!(!names.is_valid_host("PRO-DEV"));
        assert!(names.is_valid_session_id("01234567-89ab-cdef-0123-456789abcdef"));
        assert!(!names.is_valid_session_id("short"));
        assert!(names.is_valid_session_key(VALID_KEY));
        assert!(!names.is_valid_session_key("sk_1234"));
        assert!(names.is_valid_tool_result_name("toolu_01ABC.txt"));
        assert!(!names.is_valid_tool_result_name("../escape"));

        assert_eq!(
            names
                .object_name("pro-dev", VALID_KEY, &ObjectKind::Prefix)
                .unwrap(),
            format!("sessions/pro-dev/{VALID_KEY}/")
        );
        assert_eq!(
            names
                .object_name(
                    "pro-dev",
                    VALID_KEY,
                    &ObjectKind::Segment {
                        generation: 2,
                        offset: 42
                    }
                )
                .unwrap(),
            format!("sessions/pro-dev/{VALID_KEY}/g2/000000000042.jsonl.zst")
        );
        assert_eq!(
            names
                .object_name(
                    "pro-dev",
                    VALID_KEY,
                    &ObjectKind::ToolResult {
                        name: "toolu_01.json".to_string()
                    }
                )
                .unwrap(),
            format!("sessions/pro-dev/{VALID_KEY}/tool-results/toolu_01.json.zst")
        );

        assert!(matches!(
            names.object_name("bad host", VALID_KEY, &ObjectKind::Prefix),
            Err(ArchiveError::InvalidName(_))
        ));
        assert!(matches!(
            names.object_name(
                "pro-dev",
                VALID_KEY,
                &ObjectKind::Segment {
                    generation: 0,
                    offset: MAX_OFFSET
                }
            ),
            Err(ArchiveError::InvalidName(_))
        ));
    }

    #[test]
    fn zstd_compress_has_content_size_and_bounded_decompress() {
        let codec = ZstdArchiveCodec;
        for input in [
            b"".as_slice(),
            b"{\"type\":\"user\"}\n".as_slice(),
            &vec![b'x'; 16_384],
        ] {
            let compressed = codec.compress(input).unwrap();
            let content_size = zstd::zstd_safe::get_frame_content_size(&compressed).unwrap();
            assert_eq!(content_size, Some(input.len() as u64));
            let roundtrip = codec
                .decompress(&compressed, ARCHIVE_MAX_CHUNK_OUTPUT)
                .unwrap();
            assert_eq!(roundtrip, input);
        }

        // Frame without content size in header (streaming encoder without pledged size) is accepted.
        let mut encoder = zstd::stream::Encoder::new(Vec::new(), 3).unwrap();
        std::io::Write::write_all(&mut encoder, b"hello streaming").unwrap();
        let streaming = encoder.finish().unwrap();
        assert_eq!(
            zstd::zstd_safe::get_frame_content_size(&streaming).unwrap(),
            None
        );
        assert_eq!(
            codec.decompress(&streaming, 1024).unwrap(),
            b"hello streaming"
        );

        // Over max_output returns ArchiveError::Corrupt.
        let big = codec.compress(&vec![b'a'; 1024]).unwrap();
        assert!(matches!(
            codec.decompress(&big, 512),
            Err(ArchiveError::Corrupt(_))
        ));

        // Garbage or empty returns ArchiveError::Corrupt.
        assert!(matches!(
            codec.decompress(b"not-zstd", 1024),
            Err(ArchiveError::Corrupt(_))
        ));
        assert!(matches!(
            codec.decompress(b"", 1024),
            Err(ArchiveError::Corrupt(_))
        ));
    }

    #[test]
    fn tool_results_tar_sorted_and_mode_0600() {
        let long_name = "a".repeat(128);
        let tar_bytes = build_tool_results_tar(&[
            ("zeta.txt", b"last"),
            (long_name.as_str(), b"long"),
            ("alpha.txt", b"first"),
        ])
        .unwrap();

        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        let mut got = Vec::new();
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            let mode = entry.header().mode().unwrap();
            assert_eq!(mode, 0o600);
            assert_eq!(entry.header().entry_type(), tar::EntryType::Regular);
            let path = entry.path().unwrap().to_string_lossy().into_owned();
            let mut content = Vec::new();
            entry.read_to_end(&mut content).unwrap();
            got.push((path, content));
        }
        assert_eq!(
            got,
            vec![
                (long_name, b"long".to_vec()),
                ("alpha.txt".to_string(), b"first".to_vec()),
                ("zeta.txt".to_string(), b"last".to_vec()),
            ]
        );
    }

    #[test]
    fn env_config_selection_and_validation() {
        let cfg = EnvArchiveConfig;
        let mut env = Env::new();
        assert!(!cfg.disabled(&env));
        assert!(cfg.backend_from_env(&env).unwrap().is_none());

        env.insert("SESSION_ARCHIVE_BACKEND".into(), "none".into());
        assert!(cfg.disabled(&env));
        assert!(cfg.backend_from_env(&env).unwrap().is_none());

        env.insert("SESSION_ARCHIVE_BACKEND".into(), "s3".into());
        assert!(cfg.backend_from_env(&env).is_err());

        env.insert("SESSION_ARCHIVE_BUCKET".into(), "my-bucket".into());
        assert!(cfg.backend_from_env(&env).is_err());

        env.insert("SESSION_ARCHIVE_AWS_ACCESS_KEY_ID".into(), "ak".into());
        env.insert("SESSION_ARCHIVE_AWS_SECRET_ACCESS_KEY".into(), "sk".into());
        env.insert("SESSION_ARCHIVE_AWS_REGION".into(), "ap-northeast-1".into());
        assert!(matches!(
            cfg.backend_from_env(&env).unwrap(),
            Some(ArchiveBackend::S3(_))
        ));

        env.insert("SESSION_ARCHIVE_BACKEND".into(), "gcs".into());
        assert!(matches!(
            cfg.backend_from_env(&env).unwrap(),
            Some(ArchiveBackend::Gcs(_))
        ));

        env.insert("SESSION_ARCHIVE_BACKEND".into(), "typo".into());
        assert!(cfg.backend_from_env(&env).is_err());
    }

    #[test]
    fn xml_key_extraction_handles_namespaces_and_entities() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Contents><Key>sessions/h/sk_1/g0/000000000000.jsonl.zst</Key></Contents>
  <Contents><Key>sessions/h/sk_1/a&amp;b.zst</Key></Contents>
  <NextContinuationToken>tok&lt;1&gt;</NextContinuationToken>
</ListBucketResult>"#;
        assert_eq!(
            extract_xml_tag_values(xml, "Key"),
            vec![
                "sessions/h/sk_1/g0/000000000000.jsonl.zst",
                "sessions/h/sk_1/a&b.zst",
            ]
        );
        assert_eq!(
            extract_xml_tag_values(xml, "NextContinuationToken"),
            vec!["tok<1>"]
        );
    }

    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio current-thread runtime")
            .block_on(fut)
    }

    #[test]
    fn memory_backend_crud_and_prefix_list() {
        block_on(async {
            let store = MemoryBackend::new();
            assert!(matches!(
                store.get("missing").await,
                Err(ArchiveError::NotFound)
            ));
            store.put("sessions/a/1", b"one").await.unwrap();
            store.put("sessions/a/2", b"two").await.unwrap();
            store.put("sessions/b/1", b"three").await.unwrap();
            assert_eq!(store.get("sessions/a/1").await.unwrap(), b"one");
            assert_eq!(
                store.list("sessions/a/").await.unwrap(),
                vec!["sessions/a/1", "sessions/a/2"]
            );
            store.delete("sessions/a/1").await.unwrap();
            store.delete("sessions/a/1").await.unwrap();
            assert!(matches!(
                store.get("sessions/a/1").await,
                Err(ArchiveError::NotFound)
            ));
        });
    }

    async fn spawn_fake_http<F>(handler: F) -> String
    where
        F: Fn(&str, &str, &[(String, String)], &[u8]) -> (u16, &'static str, Vec<u8>)
            + Send
            + Sync
            + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end;
                    loop {
                        let n = stream.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                    let mut lines = head_str.split("\r\n");
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let target = parts.next().unwrap_or("/");
                    let mut headers = Vec::new();
                    let mut content_len = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let kl = k.trim().to_ascii_lowercase();
                            let vt = v.trim().to_string();
                            if kl == "content-length" {
                                content_len = vt.parse().unwrap_or(0);
                            }
                            headers.push((kl, vt));
                        }
                    }
                    while buf.len() < header_end + content_len {
                        let n = stream.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = &buf[header_end..header_end + content_len];
                    let (status, ctype, resp_body) = handler(method, target, &headers, body);
                    let resp_head = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp_head.as_bytes()).await;
                    let _ = stream.write_all(&resp_body).await;
                });
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn s3_backend_signs_and_roundtrips_with_fake() {
        block_on(async {
            let objects = Arc::new(std::sync::Mutex::new(BTreeMap::<String, Vec<u8>>::new()));
            let objects_c = Arc::clone(&objects);
            let endpoint = spawn_fake_http(move |method, target, headers, body| {
                let auth = headers
                    .iter()
                    .find(|(k, _)| k == "authorization")
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                assert!(
                    auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIDTEST/"),
                    "missing sigv4 auth header: {auth}"
                );
                assert!(auth.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date"));
                let host = headers
                    .iter()
                    .find(|(k, _)| k == "host")
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                assert_eq!(host, "test-bucket.s3.ap-northeast-1.amazonaws.com");

                let (path, query) = target.split_once('?').unwrap_or((target, ""));
                match (method, path) {
                    ("PUT", p) => {
                        let key = p.trim_start_matches('/').to_string();
                        objects_c.lock().unwrap().insert(key, body.to_vec());
                        (200, "text/plain", Vec::new())
                    }
                    ("GET", "/") => {
                        let mut keys: Vec<String> =
                            objects_c.lock().unwrap().keys().cloned().collect();
                        keys.sort();
                        if query.contains("continuation-token=page2") {
                            let xml = format!(
                                "<ListBucketResult><Contents><Key>{}</Key></Contents></ListBucketResult>",
                                keys[1]
                            );
                            (200, "application/xml", xml.into_bytes())
                        } else {
                            let xml = format!(
                                "<ListBucketResult><Contents><Key>{}</Key></Contents><NextContinuationToken>page2</NextContinuationToken></ListBucketResult>",
                                keys[0]
                            );
                            (200, "application/xml", xml.into_bytes())
                        }
                    }
                    ("GET", p) => {
                        let key = p.trim_start_matches('/');
                        match objects_c.lock().unwrap().get(key) {
                            Some(data) => (200, "application/octet-stream", data.clone()),
                            None => (404, "application/xml", Vec::new()),
                        }
                    }
                    ("DELETE", p) => {
                        let key = p.trim_start_matches('/');
                        let removed = objects_c.lock().unwrap().remove(key).is_some();
                        if removed {
                            (204, "text/plain", Vec::new())
                        } else {
                            (404, "application/xml", Vec::new())
                        }
                    }
                    _ => (400, "text/plain", Vec::new()),
                }
            })
            .await;

            let s3 = S3Backend::with_endpoint(
                "test-bucket",
                "ap-northeast-1",
                "AKIDTEST",
                "SECRETTEST",
                reqwest::Client::new(),
                endpoint,
            );

            assert!(matches!(
                s3.get("sessions/missing").await,
                Err(ArchiveError::NotFound)
            ));
            s3.put("sessions/h/k/a", b"payload-a").await.unwrap();
            s3.put("sessions/h/k/b", b"payload-b").await.unwrap();
            assert_eq!(s3.get("sessions/h/k/a").await.unwrap(), b"payload-a");
            assert_eq!(
                s3.list("sessions/h/k/").await.unwrap(),
                vec!["sessions/h/k/a", "sessions/h/k/b"]
            );
            s3.delete("sessions/h/k/a").await.unwrap();
            s3.delete("sessions/h/k/a").await.unwrap();
            assert!(matches!(
                s3.get("sessions/h/k/a").await,
                Err(ArchiveError::NotFound)
            ));
        });
    }

    #[test]
    fn gcs_backend_caches_token_and_roundtrips_with_fake() {
        block_on(async {
            let token_fetches = Arc::new(AtomicUsize::new(0));
            let token_fetches_c = Arc::clone(&token_fetches);
            let meta_url = spawn_fake_http(move |_method, _target, headers, _body| {
                let flavor = headers
                    .iter()
                    .find(|(k, _)| k == "metadata-flavor")
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                assert_eq!(flavor, "Google");
                token_fetches_c.fetch_add(1, Ordering::SeqCst);
                (
                    200,
                    "application/json",
                    br#"{"access_token":"tok-123","expires_in":300}"#.to_vec(),
                )
            })
            .await;

            let objects = Arc::new(std::sync::Mutex::new(BTreeMap::<String, Vec<u8>>::new()));
            let objects_c = Arc::clone(&objects);
            let api_base = spawn_fake_http(move |method, target, headers, body| {
                let auth = headers
                    .iter()
                    .find(|(k, _)| k == "authorization")
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                assert_eq!(auth, "Bearer tok-123");

                let (path, query) = target.split_once('?').unwrap_or((target, ""));
                match method {
                    "POST" if path.starts_with("/upload/storage/v1/b/bkt/o") => {
                        let name = query
                            .split('&')
                            .find_map(|kv| kv.strip_prefix("name="))
                            .unwrap()
                            .replace("%2F", "/");
                        objects_c.lock().unwrap().insert(name, body.to_vec());
                        (200, "application/json", b"{}".to_vec())
                    }
                    "GET" if query.contains("alt=media") => {
                        let name = path
                            .strip_prefix("/storage/v1/b/bkt/o/")
                            .unwrap()
                            .replace("%2F", "/");
                        match objects_c.lock().unwrap().get(&name) {
                            Some(data) => (200, "application/octet-stream", data.clone()),
                            None => (404, "application/json", b"{}".to_vec()),
                        }
                    }
                    "GET" => {
                        let keys: Vec<String> = objects_c.lock().unwrap().keys().cloned().collect();
                        if query.contains("pageToken=p2") {
                            let json = format!(r#"{{"items":[{{"name":"{}"}}]}}"#, keys[1]);
                            (200, "application/json", json.into_bytes())
                        } else {
                            let json = format!(
                                r#"{{"items":[{{"name":"{}"}}],"nextPageToken":"p2"}}"#,
                                keys[0]
                            );
                            (200, "application/json", json.into_bytes())
                        }
                    }
                    "DELETE" => {
                        let name = path
                            .strip_prefix("/storage/v1/b/bkt/o/")
                            .unwrap()
                            .replace("%2F", "/");
                        if objects_c.lock().unwrap().remove(&name).is_some() {
                            (204, "text/plain", Vec::new())
                        } else {
                            (404, "application/json", b"{}".to_vec())
                        }
                    }
                    _ => (400, "text/plain", Vec::new()),
                }
            })
            .await;

            let gcs =
                GCSBackend::with_endpoints("bkt", reqwest::Client::new(), api_base, &meta_url);
            gcs.put("sessions/h/k/1", b"one").await.unwrap();
            gcs.put("sessions/h/k/2", b"two").await.unwrap();
            assert_eq!(gcs.get("sessions/h/k/1").await.unwrap(), b"one");
            assert_eq!(
                gcs.list("sessions/h/k/").await.unwrap(),
                vec!["sessions/h/k/1", "sessions/h/k/2"]
            );
            gcs.delete("sessions/h/k/1").await.unwrap();
            gcs.delete("sessions/h/k/1").await.unwrap();
            assert!(matches!(
                gcs.get("sessions/h/k/1").await,
                Err(ArchiveError::NotFound)
            ));
            assert_eq!(token_fetches.load(Ordering::SeqCst), 1);

            // Error status mapping: 403/500 -> Unavailable, never NotFound.
            let err_api = spawn_fake_http(move |_method, _target, _headers, _body| {
                (403, "application/json", b"{}".to_vec())
            })
            .await;
            let gcs_err =
                GCSBackend::with_endpoints("bkt", reqwest::Client::new(), err_api, meta_url);
            assert!(matches!(
                gcs_err.get("sessions/h/k/1").await,
                Err(ArchiveError::Unavailable(_))
            ));
        });
    }

    #[test]
    fn tar_empty_and_invalid_name() {
        let empty_tar = build_tool_results_tar(&[]).unwrap();
        let mut archive = tar::Archive::new(empty_tar.as_slice());
        assert_eq!(archive.entries().unwrap().count(), 0);

        assert!(matches!(
            build_tool_results_tar(&[("../bad", b"x")]),
            Err(ArchiveError::InvalidName(_))
        ));
    }

    #[test]
    fn debug_redacts_secrets_and_tokens() {
        block_on(async {
            let s3 = S3Backend::new(
                "bkt",
                "ap-northeast-1",
                "AKID_SECRET_TEST",
                "SK_SECRET_TEST",
                reqwest::Client::new(),
            );
            let s3_dbg = format!("{s3:?}");
            assert!(!s3_dbg.contains("AKID_SECRET_TEST"), "leaked ak: {s3_dbg}");
            assert!(!s3_dbg.contains("SK_SECRET_TEST"), "leaked sk: {s3_dbg}");

            let meta_url = spawn_fake_http(move |_m, _t, _h, _b| {
                (
                    200,
                    "application/json",
                    br#"{"access_token":"tok-secret-value","expires_in":300}"#.to_vec(),
                )
            })
            .await;
            let api_base =
                spawn_fake_http(move |_m, _t, _h, _b| (200, "application/json", b"{}".to_vec()))
                    .await;
            let gcs = GCSBackend::with_endpoints("bkt", reqwest::Client::new(), api_base, meta_url);
            gcs.put("sessions/h/k/1", b"x").await.unwrap();
            let gcs_dbg = format!("{gcs:?}");
            assert!(
                !gcs_dbg.contains("tok-secret-value"),
                "leaked token: {gcs_dbg}"
            );
        });
    }

    #[test]
    fn redirect_3xx_and_failed_put_and_s3_errors_are_unavailable() {
        block_on(async {
            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            let redir_ep =
                spawn_fake_http(move |_m, _t, _h, _b| (302, "text/plain", Vec::new())).await;
            let s3_redir =
                S3Backend::with_endpoint("bkt", "us-east-1", "ak", "sk", client.clone(), &redir_ep);
            assert!(matches!(
                s3_redir.put("sessions/h/k/1", b"x").await,
                Err(ArchiveError::Unavailable(_))
            ));
            assert!(matches!(
                s3_redir.list("sessions/h/k/").await,
                Err(ArchiveError::Unavailable(_))
            ));

            let meta_url = spawn_fake_http(move |_m, _t, _h, _b| {
                (
                    200,
                    "application/json",
                    br#"{"access_token":"tok","expires_in":999999}"#.to_vec(),
                )
            })
            .await;
            let gcs_redir = GCSBackend::with_endpoints("bkt", client.clone(), &redir_ep, &meta_url);
            assert!(matches!(
                gcs_redir.put("sessions/h/k/1", b"x").await,
                Err(ArchiveError::Unavailable(_))
            ));
            assert!(matches!(
                gcs_redir.list("sessions/h/k/").await,
                Err(ArchiveError::Unavailable(_))
            ));

            let err500_ep =
                spawn_fake_http(move |_m, _t, _h, _b| (500, "text/plain", Vec::new())).await;
            let s3_500 = S3Backend::with_endpoint(
                "bkt",
                "us-east-1",
                "ak",
                "sk",
                client.clone(),
                &err500_ep,
            );
            assert!(matches!(
                s3_500.put("sessions/h/k/1", b"x").await,
                Err(ArchiveError::Unavailable(_))
            ));
            assert!(matches!(
                s3_500.get("sessions/h/k/1").await,
                Err(ArchiveError::Unavailable(_))
            ));

            let gcs_500 = GCSBackend::with_endpoints("bkt", client.clone(), &err500_ep, &meta_url);
            assert!(matches!(
                gcs_500.put("sessions/h/k/1", b"x").await,
                Err(ArchiveError::Unavailable(_))
            ));

            let err403_ep =
                spawn_fake_http(move |_m, _t, _h, _b| (403, "text/plain", Vec::new())).await;
            let s3_403 =
                S3Backend::with_endpoint("bkt", "us-east-1", "ak", "sk", client, &err403_ep);
            assert!(matches!(
                s3_403.get("sessions/h/k/1").await,
                Err(ArchiveError::Unavailable(_))
            ));
        });
    }

    #[test]
    fn s3_list_rejects_bad_xml_and_truncated_without_token_and_checks_prefix() {
        block_on(async {
            let mode = Arc::new(AtomicUsize::new(0));
            let mode_c = Arc::clone(&mode);
            let ep = spawn_fake_http(move |_m, target, _h, _b| {
                assert!(target.contains("list-type=2"));
                assert!(target.contains("prefix=sessions%2Fh%2Fk%2F"));
                match mode_c.load(Ordering::SeqCst) {
                    0 => (200, "application/xml", b"<NotListBucket/>".to_vec()),
                    1 => (
                        200,
                        "application/xml",
                        b"<ListBucketResult><Contents><Key>a</Key></Contents>".to_vec(),
                    ),
                    _ => (
                        200,
                        "application/xml",
                        b"<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>"
                            .to_vec(),
                    ),
                }
            })
            .await;
            let s3 = S3Backend::with_endpoint(
                "bkt",
                "us-east-1",
                "ak",
                "sk",
                reqwest::Client::new(),
                ep,
            );

            assert!(matches!(
                s3.list("sessions/h/k/").await,
                Err(ArchiveError::Unavailable(_))
            ));
            mode.store(1, Ordering::SeqCst);
            assert!(matches!(
                s3.list("sessions/h/k/").await,
                Err(ArchiveError::Unavailable(_))
            ));
            mode.store(2, Ordering::SeqCst);
            assert!(matches!(
                s3.list("sessions/h/k/").await,
                Err(ArchiveError::Unavailable(_))
            ));
        });
    }

    #[test]
    fn s3_object_path_preserves_percent_and_encodes_space_plus() {
        assert_eq!(
            S3Backend::object_path("sessions/a%20b c+d"),
            "/sessions/a%20b%20c%2Bd"
        );
    }
}
