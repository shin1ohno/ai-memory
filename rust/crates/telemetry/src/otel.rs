//! OpenTelemetry and `tracing` initialization.
//!
//! OTel export is disabled unless `OTEL_EXPORTER_OTLP_ENDPOINT` is set to a
//! non-empty value. Structured JSON logs are always emitted to stderr.

use std::fmt;

use opentelemetry::KeyValue;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::SpanExporter;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::trace::SdkTracerProvider;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

/// Resolved OpenTelemetry configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtelConfig {
    /// `service.name` resource attribute.
    pub service_name: String,
    /// `deployment.environment` resource attribute.
    pub deployment_environment: String,
    /// OTLP endpoint if enabled; `None` disables OTel export completely.
    pub otlp_endpoint: Option<String>,
}

impl OtelConfig {
    /// Read configuration from environment variables, using
    /// `default_service_name` if `OTEL_SERVICE_NAME` is unset or empty.
    #[must_use]
    pub fn from_env(default_service_name: &str) -> Self {
        let service_name = std::env::var("OTEL_SERVICE_NAME").ok();
        let deployment_environment = std::env::var("DEPLOYMENT_ENVIRONMENT").ok();
        let otlp_endpoint = std::env::var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok());
        Self::from_values(
            default_service_name,
            service_name.as_deref(),
            deployment_environment.as_deref(),
            otlp_endpoint.as_deref(),
        )
    }

    /// Pure constructor for deterministic configuration resolution.
    #[must_use]
    pub fn from_values(
        default_service_name: &str,
        service_name: Option<&str>,
        deployment_environment: Option<&str>,
        otlp_endpoint: Option<&str>,
    ) -> Self {
        let service_name = non_empty(service_name)
            .unwrap_or(default_service_name)
            .to_owned();
        let deployment_environment = non_empty(deployment_environment)
            .unwrap_or("home")
            .to_owned();
        let otlp_endpoint = non_empty(otlp_endpoint).map(str::to_owned);
        Self {
            service_name,
            deployment_environment,
            otlp_endpoint,
        }
    }

    /// Returns `true` when `OTEL_EXPORTER_OTLP_ENDPOINT` is configured.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.otlp_endpoint.is_some()
    }
}

/// Errors that can occur when initializing telemetry.
#[derive(Debug)]
pub enum TelemetryError {
    /// Failed to build the OTLP span exporter.
    ExporterBuild(opentelemetry_otlp::ExporterBuildError),
    /// Failed to install the global tracing subscriber.
    SubscriberInit(tracing_subscriber::util::TryInitError),
}

impl fmt::Display for TelemetryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExporterBuild(err) => write!(f, "failed to build OTLP exporter: {err}"),
            Self::SubscriberInit(err) => {
                write!(f, "failed to initialize tracing subscriber: {err}")
            }
        }
    }
}

impl std::error::Error for TelemetryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ExporterBuild(err) => Some(err),
            Self::SubscriberInit(err) => Some(err),
        }
    }
}

/// Guard holding the active [`SdkTracerProvider`] (if OTel was enabled).
///
/// Dropping this guard flushes and shuts down the tracer provider.
#[derive(Debug)]
pub struct TelemetryGuard {
    provider: Option<SdkTracerProvider>,
}

impl TelemetryGuard {
    /// Returns `true` if OpenTelemetry tracing was enabled.
    #[must_use]
    pub fn is_otel_enabled(&self) -> bool {
        self.provider.is_some()
    }

    /// Flush pending spans and shut down the tracer provider if active.
    pub fn shutdown(&mut self) {
        if let Some(provider) = self.provider.take()
            && let Err(err) = provider.shutdown()
        {
            tracing::warn!(error = %err, "OTel tracer provider shutdown failed");
        }
    }
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Initialize global `tracing` subscriber (JSON to stderr) and, if
/// `OTEL_EXPORTER_OTLP_ENDPOINT` is set, the OpenTelemetry OTLP tracer.
pub fn try_init_tracing(default_service_name: &str) -> Result<TelemetryGuard, TelemetryError> {
    let config = OtelConfig::from_env(default_service_name);
    try_init_tracing_with_config(&config)
}

/// Initialize global `tracing` subscriber with an explicit [`OtelConfig`].
pub fn try_init_tracing_with_config(config: &OtelConfig) -> Result<TelemetryGuard, TelemetryError> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let fmt_layer = tracing_subscriber::fmt::layer()
        .json()
        .with_writer(std::io::stderr);

    if config.is_enabled() {
        let provider = build_tracer_provider(config)?;
        let tracer = provider.tracer(config.service_name.clone());
        opentelemetry::global::set_tracer_provider(provider.clone());
        let otel_layer = tracing_opentelemetry::layer().with_tracer(tracer);

        tracing_subscriber::registry()
            .with(filter)
            .with(fmt_layer)
            .with(otel_layer)
            .try_init()
            .map_err(TelemetryError::SubscriberInit)?;

        Ok(TelemetryGuard {
            provider: Some(provider),
        })
    } else {
        tracing_subscriber::registry()
            .with(filter)
            .with(fmt_layer)
            .try_init()
            .map_err(TelemetryError::SubscriberInit)?;

        Ok(TelemetryGuard { provider: None })
    }
}

fn build_tracer_provider(config: &OtelConfig) -> Result<SdkTracerProvider, TelemetryError> {
    let resource = Resource::builder()
        .with_service_name(config.service_name.clone())
        .with_attribute(KeyValue::new(
            "deployment.environment",
            config.deployment_environment.clone(),
        ))
        .build();

    // Let opentelemetry-otlp read OTEL_EXPORTER_OTLP_TRACES_ENDPOINT (verbatim)
    // and OTEL_EXPORTER_OTLP_ENDPOINT (base URL, appends /v1/traces) from env.
    let exporter = SpanExporter::builder()
        .with_http()
        .build()
        .map_err(TelemetryError::ExporterBuild)?;

    Ok(SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_resource(resource)
        .build())
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn otel_is_disabled_when_endpoint_unset_or_blank() {
        let unset = OtelConfig::from_values("ai-memory-auth-proxy", None, None, None);
        assert!(!unset.is_enabled());
        assert_eq!(unset.service_name, "ai-memory-auth-proxy");
        assert_eq!(unset.deployment_environment, "home");
        assert_eq!(unset.otlp_endpoint, None);

        let empty = OtelConfig::from_values("ai-memory-auth-proxy", Some(""), Some("  "), Some(""));
        assert!(!empty.is_enabled());
        assert_eq!(empty.service_name, "ai-memory-auth-proxy");
        assert_eq!(empty.deployment_environment, "home");
        assert_eq!(empty.otlp_endpoint, None);

        let whitespace = OtelConfig::from_values("ai-memory-server", None, None, Some("   \t\n  "));
        assert!(!whitespace.is_enabled());
        assert_eq!(whitespace.otlp_endpoint, None);
    }

    #[test]
    fn otel_is_enabled_when_endpoint_is_set_and_respects_overrides() {
        let cfg = OtelConfig::from_values(
            "ai-memory-auth-proxy",
            Some(" custom-proxy "),
            Some(" production "),
            Some(" http://127.0.0.1:4318/v1/traces "),
        );
        assert!(cfg.is_enabled());
        assert_eq!(cfg.service_name, "custom-proxy");
        assert_eq!(cfg.deployment_environment, "production");
        assert_eq!(
            cfg.otlp_endpoint.as_deref(),
            Some("http://127.0.0.1:4318/v1/traces")
        );
    }

    #[test]
    fn try_init_tracing_disabled_succeeds_without_network() {
        let cfg = OtelConfig::from_values("ai-memory-auth-proxy", None, None, None);
        assert!(!cfg.is_enabled());
        let mut guard = try_init_tracing_with_config(&cfg).expect("init with OTel disabled");
        assert!(!guard.is_otel_enabled());
        tracing::info!("structured log smoke check with OTel disabled");
        guard.shutdown();
        assert!(!guard.is_otel_enabled());
    }

    #[test]
    fn otel_base_url_builds_exporter_without_network() {
        // Verify base URL (without /v1/traces) is accepted by opentelemetry-otlp
        // when read from env, and no network connection is made at build time.
        let cfg = OtelConfig::from_values(
            "ai-memory-auth-proxy",
            None,
            None,
            Some("http://127.0.0.1:4318"),
        );
        assert!(cfg.is_enabled());
        // SAFETY: unit test runs without other threads mutating OTEL_EXPORTER_OTLP_ENDPOINT.
        unsafe {
            std::env::set_var("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318");
        }
        let provider = build_tracer_provider(&cfg).expect("build provider with base URL");
        unsafe {
            std::env::remove_var("OTEL_EXPORTER_OTLP_ENDPOINT");
        }
        let _ = provider.shutdown();
    }
}
