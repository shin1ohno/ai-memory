//! Shared telemetry: bounded Prometheus textfile metrics and OTLP tracing.
//!
//! OpenTelemetry export is inert unless `OTEL_EXPORTER_OTLP_ENDPOINT` is set.

pub mod metrics;
pub mod otel;

pub use metrics::{
    BUCKETS, Component, FetchOutcome, JWKS_BUCKETS, JwksMetrics, Metrics, TOOLS, VERSIONS,
};
pub use otel::{
    OtelConfig, TelemetryError, TelemetryGuard, try_init_tracing, try_init_tracing_with_config,
};
