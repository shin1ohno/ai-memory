//! Adapter from `memory_core::identity::IdentityGate` to `sessions::seam::SessionsGate`.
//!
//! Owner: `S-A3` (wraps `IdentityGate` in a local newtype `CoreSessionsGate` so
//! `memory-core` does not depend on `sessions`).
