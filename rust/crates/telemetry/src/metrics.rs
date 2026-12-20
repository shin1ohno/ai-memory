//! Bounded Prometheus textfile metrics for `memory_proxy_*` and `memory_mcp_*`.
//!
//! Request contents never become label values; client IDs are restricted to
//! configured allowlists or a bounded set of validated dynamic OAuth clients.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Default histogram buckets shared by `memory_mcp_*` and `memory_proxy_*`
/// request/phase/lag histograms.
pub const BUCKETS: [f64; 14] = [
    0.001,
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
    30.0,
    f64::INFINITY,
];

/// Histogram buckets for `memory_proxy_jwks_fetch_seconds`.
pub const JWKS_BUCKETS: [f64; 8] = [0.01, 0.05, 0.1, 0.5, 1.0, 5.0, 10.0, f64::INFINITY];

/// Known MCP tool names allowed as `tool` labels.
pub const TOOLS: [&str; 8] = [
    "recall",
    "remember",
    "ingest",
    "revise",
    "forget",
    "get",
    "browse",
    "memory_stats",
];

/// Known MCP protocol versions allowed as `protocol_version` labels.
pub const VERSIONS: [&str; 4] = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];

const MAX_VERIFIED_CLIENTS: usize = 128;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Service component whose textfile metrics are being recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Component {
    /// Upstream `memory-mcp` / `ai-memory-server` (`memory_mcp_*`).
    Mcp,
    /// `ai-memory-auth-proxy` (`memory_proxy_*`).
    Proxy,
}

impl Component {
    /// Metric name prefix (`memory_mcp` or `memory_proxy`).
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Mcp => "memory_mcp",
            Self::Proxy => "memory_proxy",
        }
    }

    /// Environment variable overriding the textfile path.
    #[must_use]
    pub const fn env_var(self) -> &'static str {
        match self {
            Self::Mcp => "MEMORY_MCP_METRICS_FILE",
            Self::Proxy => "MEMORY_PROXY_METRICS_FILE",
        }
    }

    /// Default node_exporter textfile collector path.
    #[must_use]
    pub const fn default_path(self) -> &'static str {
        match self {
            Self::Mcp => "/var/lib/node_exporter/textfile/memory_mcp.prom",
            Self::Proxy => "/var/lib/node_exporter/textfile/memory_proxy.prom",
        }
    }
}

type LabelSet = Vec<(String, String)>;
type MetricKey = (String, LabelSet);

#[derive(Debug, Clone)]
struct HistogramState {
    sum: f64,
    count: u64,
    buckets: Vec<u64>,
}

impl HistogramState {
    fn new(bucket_len: usize) -> Self {
        Self {
            sum: 0.0,
            count: 0,
            buckets: vec![0; bucket_len],
        }
    }

    fn observe(&mut self, seconds: f64, bounds: &[f64]) {
        let secs = if seconds.is_nan() {
            0.0
        } else {
            seconds.max(0.0)
        };
        self.sum += secs;
        self.count += 1;
        for (slot, bound) in self.buckets.iter_mut().zip(bounds.iter()) {
            if secs <= *bound {
                *slot += 1;
            }
        }
    }
}

#[derive(Debug, Default)]
struct MetricsInner {
    histograms: BTreeMap<MetricKey, HistogramState>,
    counters: BTreeMap<MetricKey, u64>,
    gauges: BTreeMap<String, i64>,
    verified_clients: HashSet<String>,
}

/// Thread-safe, bounded Prometheus textfile metrics collector.
#[derive(Debug)]
pub struct Metrics {
    component: Component,
    path: Option<PathBuf>,
    configured_clients: HashSet<String>,
    inner: Mutex<MetricsInner>,
    write_lock: Mutex<()>,
}

impl Metrics {
    /// Construct a collector using environment variables for the output path
    /// (`MEMORY_{MCP,PROXY}_METRICS_FILE`) and configured client allowlists
    /// (`ALLOWED_CLIENT_IDS`, `CLIENT_POLICY`).
    #[must_use]
    pub fn from_env(component: Component) -> Self {
        let path = match std::env::var(component.env_var()) {
            Ok(val) if val.is_empty() => None,
            Ok(val) => Some(PathBuf::from(val)),
            Err(_) => Some(PathBuf::from(component.default_path())),
        };
        let allowed = std::env::var("ALLOWED_CLIENT_IDS").unwrap_or_default();
        let policy = std::env::var("CLIENT_POLICY").unwrap_or_default();
        Self::with_config(component, path, &allowed, &policy)
    }

    /// Construct a collector with an explicit output path (`None` disables
    /// disk writes) and environment-derived client allowlists.
    #[must_use]
    pub fn with_path(component: Component, path: Option<PathBuf>) -> Self {
        let allowed = std::env::var("ALLOWED_CLIENT_IDS").unwrap_or_default();
        let policy = std::env::var("CLIENT_POLICY").unwrap_or_default();
        Self::with_config(component, path, &allowed, &policy)
    }

    /// Construct a collector with explicit path and allowlist strings.
    #[must_use]
    pub fn with_config(
        component: Component,
        path: Option<PathBuf>,
        allowed_client_ids: &str,
        client_policy: &str,
    ) -> Self {
        let normalized_path = path.filter(|p| !p.as_os_str().is_empty());
        let mut configured_clients = HashSet::new();
        for item in allowed_client_ids.split(',') {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                configured_clients.insert(trimmed.to_owned());
            }
        }
        for rule in client_policy.split(';') {
            if let Some((client, _)) = rule.split_once('=') {
                let trimmed = client.trim();
                if !trimmed.is_empty() {
                    configured_clients.insert(trimmed.to_owned());
                }
            }
        }
        Self {
            component,
            path: normalized_path,
            configured_clients,
            inner: Mutex::new(MetricsInner::default()),
            write_lock: Mutex::new(()),
        }
    }

    /// Metric prefix (`memory_mcp` or `memory_proxy`).
    #[must_use]
    pub const fn prefix(&self) -> &'static str {
        self.component.prefix()
    }

    /// Target textfile path, or `None` when file publication is disabled.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Resolve a `client_id` label against configured allowlists or (when
    /// `verified` is true) a bounded dynamic OAuth client set.
    #[must_use]
    pub fn client(&self, value: Option<&str>, verified: bool) -> String {
        let Some(raw) = value else {
            return "other".to_owned();
        };
        if self.configured_clients.contains(raw) {
            return raw.to_owned();
        }
        if !verified || !is_valid_dynamic_client(raw) {
            return "other".to_owned();
        }
        let mut inner = self.inner.lock().expect("metrics mutex poisoned");
        if inner.verified_clients.contains(raw) {
            return raw.to_owned();
        }
        if inner.verified_clients.len() < MAX_VERIFIED_CLIENTS {
            inner.verified_clients.insert(raw.to_owned());
            return raw.to_owned();
        }
        "other".to_owned()
    }

    /// Normalize an MCP protocol version to a known value or `"other"`.
    #[must_use]
    pub fn version(value: Option<&str>) -> &'static str {
        let Some(v) = value else {
            return "other";
        };
        VERSIONS
            .iter()
            .copied()
            .find(|&k| k == v)
            .unwrap_or("other")
    }

    /// Normalize an MCP tool name to a known value or `"other"`.
    #[must_use]
    pub fn tool_name(value: &str) -> &'static str {
        TOOLS
            .iter()
            .copied()
            .find(|&k| k == value)
            .unwrap_or("other")
    }

    /// Record a histogram observation (in seconds).
    pub fn observe(&self, name: &str, seconds: f64, labels: &[(&str, &str)]) {
        let key = make_key(name, labels);
        let mut inner = self.inner.lock().expect("metrics mutex poisoned");
        let state = inner
            .histograms
            .entry(key)
            .or_insert_with(|| HistogramState::new(BUCKETS.len()));
        state.observe(seconds, &BUCKETS);
    }

    /// Increment a counter by 1.
    pub fn count(&self, name: &str, labels: &[(&str, &str)]) {
        let key = make_key(name, labels);
        let mut inner = self.inner.lock().expect("metrics mutex poisoned");
        *inner.counters.entry(key).or_insert(0) += 1;
    }

    /// Set a gauge value.
    pub fn gauge(&self, name: &str, value: i64) {
        let mut inner = self.inner.lock().expect("metrics mutex poisoned");
        inner.gauges.insert(name.to_owned(), value);
    }

    /// Record `requests_total` and `request_seconds` for a completed HTTP request.
    pub fn record_request(
        &self,
        client_id: &str,
        protocol_version: Option<&str>,
        status: u16,
        elapsed: Duration,
    ) {
        let version = Self::version(protocol_version);
        let status_str = status.to_string();
        let labels = [
            ("client_id", client_id),
            ("protocol_version", version),
            ("status", status_str.as_str()),
        ];
        self.count("requests_total", &labels);
        self.observe("request_seconds", elapsed.as_secs_f64(), &labels);
    }

    /// Record `phase_seconds` for an MCP tool execution phase.
    pub fn record_phase(&self, tool: &str, phase: &str, elapsed: Duration) {
        let normalized_tool = Self::tool_name(tool);
        let labels = [("phase", phase), ("tool", normalized_tool)];
        self.observe("phase_seconds", elapsed.as_secs_f64(), &labels);
    }

    /// Record `event_loop_lag_seconds`.
    pub fn record_event_loop_lag(&self, lag: Duration) {
        self.observe("event_loop_lag_seconds", lag.as_secs_f64(), &[]);
    }

    /// Update the `sessions` gauge.
    pub fn set_sessions(&self, count: i64) {
        self.gauge("sessions", count);
    }

    /// Render all recorded metrics in Prometheus textfile exposition format.
    #[must_use]
    pub fn render(&self) -> String {
        let prefix = self.component.prefix();
        let inner = self.inner.lock().expect("metrics mutex poisoned");
        let mut out = String::new();
        let mut emitted_types: HashSet<String> = HashSet::new();

        for ((name, tags), state) in &inner.histograms {
            let full = format!("{prefix}_{name}");
            if emitted_types.insert(full.clone()) {
                let _ = writeln!(out, "# TYPE {full} histogram");
            }
            for (bound, count) in BUCKETS.iter().zip(state.buckets.iter()) {
                let le = if bound.is_infinite() {
                    "+Inf".to_owned()
                } else {
                    format_float(*bound)
                };
                let mut bucket_tags = tags.clone();
                bucket_tags.push(("le".to_owned(), le));
                let _ = writeln!(out, "{full}_bucket{} {count}", format_labels(&bucket_tags));
            }
            let tag_str = format_labels(tags);
            let _ = writeln!(out, "{full}_sum{tag_str} {}", format_float(state.sum));
            let _ = writeln!(out, "{full}_count{tag_str} {}", state.count);
        }

        for ((name, tags), count) in &inner.counters {
            let full = format!("{prefix}_{name}");
            if emitted_types.insert(full.clone()) {
                let _ = writeln!(out, "# TYPE {full} counter");
            }
            let _ = writeln!(out, "{full}{} {count}", format_labels(tags));
        }

        for (name, value) in &inner.gauges {
            let full = format!("{prefix}_{name}");
            let _ = writeln!(out, "# TYPE {full} gauge");
            let _ = writeln!(out, "{full} {value}");
        }

        out
    }

    /// Atomically publish the rendered metrics to `self.path`.
    ///
    /// Performs synchronous file I/O; async callers should run periodic
    /// flushes via `tokio::task::spawn_blocking`. Returns `Ok(())` without
    /// writing if no path is configured.
    pub fn flush(&self) -> io::Result<()> {
        let Some(path) = self.path.as_deref() else {
            return Ok(());
        };
        let _write_guard = self.write_lock.lock().expect("metrics write lock poisoned");
        let content = self.render();
        atomic_write_textfile(path, ".memory-", content.as_bytes())
    }

    /// Publish metrics, logging a warning (without sensitive values) on failure.
    ///
    /// Performs synchronous file I/O; async callers should invoke this inside
    /// `tokio::task::spawn_blocking`.
    pub fn flush_logging_errors(&self) {
        if let Err(err) = self.flush() {
            tracing::warn!(kind = ?err.kind(), "Metric write failed");
        }
    }
}

/// Outcome of a JWKS fetch operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchOutcome {
    Success,
    Failure,
}

impl FetchOutcome {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
        }
    }
}

#[derive(Debug)]
struct JwksInner {
    success: HistogramState,
    failure: HistogramState,
}

impl Default for JwksInner {
    fn default() -> Self {
        Self {
            success: HistogramState::new(JWKS_BUCKETS.len()),
            failure: HistogramState::new(JWKS_BUCKETS.len()),
        }
    }
}

/// Dedicated textfile metrics for JWKS fetches (`memory_proxy_jwks.prom`).
#[derive(Debug)]
pub struct JwksMetrics {
    path: Option<PathBuf>,
    inner: Mutex<JwksInner>,
    write_lock: Mutex<()>,
}

impl JwksMetrics {
    /// Default node_exporter textfile path for JWKS metrics.
    pub const DEFAULT_PATH: &'static str = "/var/lib/node_exporter/textfile/memory_proxy_jwks.prom";
    /// Environment variable overriding the JWKS textfile path.
    pub const ENV_VAR: &'static str = "MEMORY_PROXY_JWKS_METRICS_FILE";

    /// Construct from `MEMORY_PROXY_JWKS_METRICS_FILE` (or the default path).
    #[must_use]
    pub fn from_env() -> Self {
        let path = match std::env::var(Self::ENV_VAR) {
            Ok(val) if val.is_empty() => None,
            Ok(val) => Some(PathBuf::from(val)),
            Err(_) => Some(PathBuf::from(Self::DEFAULT_PATH)),
        };
        Self::with_path(path)
    }

    /// Construct with an explicit path (`None` or empty path disables writes).
    #[must_use]
    pub fn with_path(path: Option<PathBuf>) -> Self {
        Self {
            path: path.filter(|p| !p.as_os_str().is_empty()),
            inner: Mutex::new(JwksInner::default()),
            write_lock: Mutex::new(()),
        }
    }

    /// Record a JWKS fetch attempt and publish the updated textfile.
    ///
    /// Calls [`Self::flush`] synchronously; async callers should wrap this in
    /// `tokio::task::spawn_blocking` so textfile I/O never blocks the executor.
    pub fn record_fetch(&self, elapsed: Duration, outcome: FetchOutcome) {
        {
            let mut inner = self.inner.lock().expect("jwks metrics mutex poisoned");
            let target = match outcome {
                FetchOutcome::Success => &mut inner.success,
                FetchOutcome::Failure => &mut inner.failure,
            };
            target.observe(elapsed.as_secs_f64(), &JWKS_BUCKETS);
        }
        if let Err(err) = self.flush() {
            tracing::warn!(kind = ?err.kind(), "JWKS metric write failed");
        }
    }

    /// Render `memory_proxy_jwks_fetch_seconds` and
    /// `memory_proxy_jwks_fetch_failures_total`.
    #[must_use]
    pub fn render(&self) -> String {
        let inner = self.inner.lock().expect("jwks metrics mutex poisoned");
        let mut out = String::from("# TYPE memory_proxy_jwks_fetch_seconds histogram\n");
        for (outcome, state) in [
            (FetchOutcome::Success, &inner.success),
            (FetchOutcome::Failure, &inner.failure),
        ] {
            let label = outcome.as_str();
            for (bound, count) in JWKS_BUCKETS.iter().zip(state.buckets.iter()) {
                let le = if bound.is_infinite() {
                    "+Inf".to_owned()
                } else {
                    format_float(*bound)
                };
                let _ = writeln!(
                    out,
                    "memory_proxy_jwks_fetch_seconds_bucket{{outcome=\"{label}\",le=\"{le}\"}} {count}"
                );
            }
            let _ = writeln!(
                out,
                "memory_proxy_jwks_fetch_seconds_count{{outcome=\"{label}\"}} {}",
                state.count
            );
            let _ = writeln!(
                out,
                "memory_proxy_jwks_fetch_seconds_sum{{outcome=\"{label}\"}} {}",
                format_float(state.sum)
            );
        }
        out.push_str("# TYPE memory_proxy_jwks_fetch_failures_total counter\n");
        let _ = writeln!(
            out,
            "memory_proxy_jwks_fetch_failures_total {}",
            inner.failure.count
        );
        out
    }

    /// Atomically publish JWKS metrics to `self.path`.
    pub fn flush(&self) -> io::Result<()> {
        let Some(path) = self.path.as_deref() else {
            return Ok(());
        };
        let _write_guard = self.write_lock.lock().expect("jwks write lock poisoned");
        let content = self.render();
        atomic_write_textfile(path, ".jwks-", content.as_bytes())
    }
}

fn make_key(name: &str, labels: &[(&str, &str)]) -> MetricKey {
    let mut owned: LabelSet = labels
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    owned.sort();
    (name.to_owned(), owned)
}

fn is_valid_dynamic_client(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'/' | b'@' | b'-'))
}

fn format_labels(values: &[(String, String)]) -> String {
    if values.is_empty() {
        return String::new();
    }
    let mut out = String::from("{");
    for (idx, (k, v)) in values.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(k);
        out.push_str("=\"");
        escape_label_value_into(v, &mut out);
        out.push('"');
    }
    out.push('}');
    out
}

fn escape_label_value_into(value: &str, out: &mut String) {
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

fn format_float(value: f64) -> String {
    if value == 0.0 {
        return "0".to_owned();
    }
    value.to_string()
}

fn atomic_write_textfile(path: &Path, prefix: &str, bytes: &[u8]) -> io::Result<()> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!("{prefix}{}-{seq}.tmp", std::process::id());
    let tmp_path = dir.join(tmp_name);

    let write_result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&tmp_path)?;
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        file.write_all(bytes)?;
        file.flush()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_result.is_err()
        && let Err(cleanup_err) = fs::remove_file(&tmp_path)
        && cleanup_err.kind() != io::ErrorKind::NotFound
    {
        tracing::warn!(kind = ?cleanup_err.kind(), "Metric cleanup failed");
    }
    write_result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(label: &str) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "ai-memory-telemetry-{label}-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn component_prefixes_and_defaults_match_contract() {
        assert_eq!(Component::Mcp.prefix(), "memory_mcp");
        assert_eq!(Component::Mcp.env_var(), "MEMORY_MCP_METRICS_FILE");
        assert_eq!(
            Component::Mcp.default_path(),
            "/var/lib/node_exporter/textfile/memory_mcp.prom"
        );

        assert_eq!(Component::Proxy.prefix(), "memory_proxy");
        assert_eq!(Component::Proxy.env_var(), "MEMORY_PROXY_METRICS_FILE");
        assert_eq!(
            Component::Proxy.default_path(),
            "/var/lib/node_exporter/textfile/memory_proxy.prom"
        );
    }

    #[test]
    fn histogram_and_atomic_publication() {
        let dir = TestDir::new("hist");
        let path = dir.path.join("metric.prom");
        let metric = Metrics::with_config(Component::Mcp, Some(path.clone()), "", "");

        metric.observe(
            "phase_seconds",
            0.04,
            &[("phase", "embed"), ("tool", "recall")],
        );
        metric.observe(
            "phase_seconds",
            0.2,
            &[("phase", "embed"), ("tool", "recall")],
        );
        metric.flush().expect("flush succeeds");

        let published = fs::read_to_string(&path).expect("read metric file");
        assert!(published.contains("# TYPE memory_mcp_phase_seconds histogram"));
        assert!(published.contains(
            "memory_mcp_phase_seconds_bucket{phase=\"embed\",tool=\"recall\",le=\"0.05\"} 1"
        ));
        assert!(published.contains(
            "memory_mcp_phase_seconds_bucket{phase=\"embed\",tool=\"recall\",le=\"+Inf\"} 2"
        ));
        assert!(
            published.contains("memory_mcp_phase_seconds_count{phase=\"embed\",tool=\"recall\"} 2")
        );

        let mode = fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);

        let entries: Vec<_> = fs::read_dir(&dir.path)
            .expect("readdir")
            .map(|e| e.expect("entry").path())
            .collect();
        assert_eq!(entries, vec![path]);
    }

    #[test]
    fn flush_failure_returns_err_and_does_not_panic() {
        let missing = PathBuf::from("/nonexistent-telemetry-dir-xyz/metric.prom");
        let metric = Metrics::with_config(Component::Proxy, Some(missing), "", "");
        metric.count("requests_total", &[]);
        assert!(metric.flush().is_err());
        metric.flush_logging_errors();
    }

    #[test]
    fn labels_cannot_expand_with_untrusted_values() {
        let metric = Metrics::with_config(
            Component::Proxy,
            None,
            "allowed, second-client ",
            "policy-client=recall,remember;other-p=get",
        );

        assert_eq!(metric.client(Some("allowed"), false), "allowed");
        assert_eq!(metric.client(Some("second-client"), false), "second-client");
        assert_eq!(metric.client(Some("policy-client"), false), "policy-client");
        assert_eq!(metric.client(Some("other-p"), false), "other-p");

        let too_long = "x".repeat(1000);
        for bad in ["SECRET", too_long.as_str(), "", "allowed\n"] {
            assert_eq!(metric.client(Some(bad), false), "other");
        }
        assert_eq!(metric.client(None, false), "other");

        for bad_ver in ["SECRET", "", "2024-01-01"] {
            assert_eq!(Metrics::version(Some(bad_ver)), "other");
        }
        assert_eq!(Metrics::version(None), "other");
        assert_eq!(Metrics::version(Some("2025-11-25")), "2025-11-25");

        assert_eq!(Metrics::tool_name("recall"), "recall");
        assert_eq!(Metrics::tool_name("unknown_tool"), "other");
    }

    #[test]
    fn dynamic_clients_require_verified_flag_and_have_hard_cap() {
        let metric = Metrics::with_config(Component::Proxy, None, "", "");
        assert_eq!(metric.client(Some("new-client"), false), "other");
        assert_eq!(metric.client(Some("new-client"), true), "new-client");

        for i in 0..127 {
            let name = format!("client-{i}");
            assert_eq!(metric.client(Some(&name), true), name);
        }
        assert_eq!(metric.client(Some("overflow"), true), "other");
        assert_eq!(metric.client(Some("new-client"), true), "new-client");

        for invalid in ["with spaces", "a\nsecret", "-starts-with-dash", ""] {
            assert_eq!(metric.client(Some(invalid), true), "other");
        }
    }

    #[test]
    fn proxy_and_mcp_metric_names_match_python_baseline() {
        let dir = TestDir::new("proxy_mcp");
        let proxy_path = dir.path.join("memory_proxy.prom");
        let proxy = Metrics::with_config(Component::Proxy, Some(proxy_path.clone()), "", "");

        let client = proxy.client(Some("dynamic-client"), true);
        proxy.record_request(&client, Some("2025-11-25"), 200, Duration::from_millis(12));
        proxy.record_event_loop_lag(Duration::from_millis(3));
        proxy.flush().expect("flush proxy");

        let proxy_out = fs::read_to_string(&proxy_path).expect("read proxy prom");
        assert!(proxy_out.contains(
            "memory_proxy_requests_total{client_id=\"dynamic-client\",protocol_version=\"2025-11-25\",status=\"200\"} 1"
        ));
        assert!(proxy_out.contains("# TYPE memory_proxy_request_seconds histogram"));
        assert!(proxy_out.contains(
            "memory_proxy_request_seconds_count{client_id=\"dynamic-client\",protocol_version=\"2025-11-25\",status=\"200\"} 1"
        ));
        assert!(proxy_out.contains("memory_proxy_event_loop_lag_seconds_count 1"));

        let mcp_path = dir.path.join("memory_mcp.prom");
        let mcp = Metrics::with_config(Component::Mcp, Some(mcp_path.clone()), "claude", "");
        mcp.record_request("claude", Some("2024-11-05"), 200, Duration::from_millis(20));
        mcp.record_phase("recall", "embed", Duration::from_millis(5));
        mcp.record_phase("recall", "total", Duration::from_millis(15));
        mcp.record_event_loop_lag(Duration::from_millis(2));
        mcp.set_sessions(3);
        mcp.flush().expect("flush mcp");

        let mcp_out = fs::read_to_string(&mcp_path).expect("read mcp prom");
        assert!(mcp_out.contains(
            "memory_mcp_requests_total{client_id=\"claude\",protocol_version=\"2024-11-05\",status=\"200\"} 1"
        ));
        assert!(mcp_out.contains("memory_mcp_request_seconds_count{client_id=\"claude\",protocol_version=\"2024-11-05\",status=\"200\"} 1"));
        assert!(
            mcp_out.contains("memory_mcp_phase_seconds_count{phase=\"embed\",tool=\"recall\"} 1")
        );
        assert!(
            mcp_out.contains("memory_mcp_phase_seconds_count{phase=\"total\",tool=\"recall\"} 1")
        );
        assert!(mcp_out.contains("memory_mcp_event_loop_lag_seconds_count 1"));
        assert!(mcp_out.contains("# TYPE memory_mcp_sessions gauge\nmemory_mcp_sessions 3"));
    }

    #[test]
    fn jwks_metrics_emit_histogram_and_failure_counter() {
        let dir = TestDir::new("jwks");
        let path = dir.path.join("memory_proxy_jwks.prom");
        let jwks = JwksMetrics::with_path(Some(path.clone()));

        jwks.record_fetch(Duration::from_millis(25), FetchOutcome::Success);
        jwks.record_fetch(Duration::from_millis(150), FetchOutcome::Failure);

        let text = fs::read_to_string(&path).expect("read jwks prom");
        assert!(text.contains("# TYPE memory_proxy_jwks_fetch_seconds histogram"));
        assert!(text.contains("memory_proxy_jwks_fetch_seconds_count{outcome=\"success\"} 1"));
        assert!(
            text.contains(
                "memory_proxy_jwks_fetch_seconds_bucket{outcome=\"success\",le=\"+Inf\"} 1"
            )
        );
        assert!(text.contains("memory_proxy_jwks_fetch_seconds_count{outcome=\"failure\"} 1"));
        assert!(text.contains("# TYPE memory_proxy_jwks_fetch_failures_total counter"));
        assert!(text.contains("memory_proxy_jwks_fetch_failures_total 1"));

        let mode = fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
    }

    #[test]
    fn label_escaping_prevents_prometheus_line_injection() {
        let metric = Metrics::with_config(Component::Mcp, None, "", "");
        metric.count("requests_total", &[("custom", "a\"b\\c\nd")]);
        let rendered = metric.render();
        assert!(rendered.contains("memory_mcp_requests_total{custom=\"a\\\"b\\\\c\\nd\"} 1"));
    }

    #[test]
    fn flush_ignores_restrictive_umask() {
        unsafe extern "C" {
            fn umask(mask: u32) -> u32;
        }
        let dir = TestDir::new("umask");
        let path = dir.path.join("metric.prom");
        let metric = Metrics::with_config(Component::Proxy, Some(path.clone()), "", "");
        metric.count("requests_total", &[]);

        // SAFETY: process-wide umask is restored immediately after flush().
        let prev = unsafe { umask(0o077) };
        let res = metric.flush();
        unsafe { umask(prev) };
        res.expect("flush succeeds under umask 077");

        let mode = fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
    }
}
