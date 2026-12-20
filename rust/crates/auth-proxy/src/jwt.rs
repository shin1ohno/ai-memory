use std::time::{SystemTime, UNIX_EPOCH};

use contracts::identity::Grant;
use contracts::jwt::check_time_claims;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde_json::{Map, Value};

use crate::jwks::{JwkSet, JwksCache};

/// Verified identity claims extracted from a valid RS256 JWT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedClaims {
    pub sub: String,
    pub client_id: String,
    pub grant: Grant,
    pub aud: Vec<String>,
}

/// Verifies RS256 JWTs against a single-flight JWKS cache.
pub struct TokenVerifier {
    jwks: JwksCache,
    issuer: String,
}

impl TokenVerifier {
    pub fn new(jwks: JwksCache, issuer: String) -> Self {
        Self { jwks, issuer }
    }

    /// Verify `token` and return `VerifiedClaims` on success, or `None` on any rejection.
    ///
    /// Every rejection path logs its reason without logging the token itself.
    pub async fn verify(&self, token: &str) -> Option<VerifiedClaims> {
        if token.is_empty() {
            tracing::warn!(reason = "empty_token", issuer = %self.issuer, "Token verification rejected");
            return None;
        }

        let keys = self.jwks.ensure_keys(false).await;
        let kid = decode_header(token)
            .ok()
            .and_then(|h| h.kid)
            .filter(|k| !k.is_empty());

        let Some(key) = keys.pick_key(kid.as_deref()) else {
            tracing::warn!(reason = "no_key", issuer = %self.issuer, "Token verification rejected");
            return None;
        };

        let claims_map = match self.decode_signature(token, key) {
            Ok(claims) => claims,
            Err(DecodeOutcome::InvalidSignature) => {
                // C-JWT-3: force one JWKS refetch and retry once.
                let refreshed: std::sync::Arc<JwkSet> = self.jwks.ensure_keys(true).await;
                let Some(retry_key) = refreshed.pick_key(kid.as_deref()) else {
                    tracing::warn!(
                        reason = "no_key_after_refresh",
                        issuer = %self.issuer,
                        "Token verification rejected"
                    );
                    return None;
                };
                match self.decode_signature(token, retry_key) {
                    Ok(claims) => claims,
                    Err(DecodeOutcome::InvalidSignature) => {
                        self.jwks.record_forced_mismatch().await;
                        tracing::warn!(
                            reason = "invalid_signature_after_refresh",
                            issuer = %self.issuer,
                            "Token verification rejected"
                        );
                        return None;
                    }
                    Err(DecodeOutcome::Other(reason)) => {
                        tracing::warn!(
                            reason = reason,
                            issuer = %self.issuer,
                            "Token verification rejected after refresh"
                        );
                        return None;
                    }
                }
            }
            Err(DecodeOutcome::Other(reason)) => {
                tracing::warn!(
                    reason = reason,
                    issuer = %self.issuer,
                    "Token verification rejected"
                );
                return None;
            }
        };

        self.validate_claims(&claims_map)
    }

    fn decode_signature(
        &self,
        token: &str,
        key: &DecodingKey,
    ) -> Result<Map<String, Value>, DecodeOutcome> {
        let mut validation = Validation::new(Algorithm::RS256);
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.validate_aud = false;
        validation.required_spec_claims.clear();

        match decode::<Map<String, Value>>(token, key, &validation) {
            Ok(data) => Ok(data.claims),
            Err(err) => match err.kind() {
                ErrorKind::InvalidSignature => Err(DecodeOutcome::InvalidSignature),
                ErrorKind::InvalidAlgorithm => Err(DecodeOutcome::Other("invalid_algorithm")),
                ErrorKind::InvalidToken => Err(DecodeOutcome::Other("invalid_token_format")),
                ErrorKind::Base64(_) => Err(DecodeOutcome::Other("invalid_base64")),
                ErrorKind::Json(_) => Err(DecodeOutcome::Other("invalid_claims_json")),
                _ => Err(DecodeOutcome::Other("decode_error")),
            },
        }
    }

    fn validate_claims(&self, claims: &Map<String, Value>) -> Option<VerifiedClaims> {
        // C-JWT-1, C-JWT-6: `iss` must be a string equal to OIDC_ISSUER.
        match claims.get("iss") {
            Some(Value::String(iss)) if iss == &self.issuer => {}
            Some(Value::String(_)) => {
                tracing::warn!(reason = "wrong_issuer", issuer = %self.issuer, "Token verification rejected");
                return None;
            }
            Some(_) => {
                tracing::warn!(reason = "non_string_issuer", issuer = %self.issuer, "Token verification rejected");
                return None;
            }
            None => {
                tracing::warn!(reason = "missing_issuer", issuer = %self.issuer, "Token verification rejected");
                return None;
            }
        }

        // C-JWT-6 (plan 2.3): `exp` is required and numeric; `nbf` and `iat` if present must be numeric.
        let exp = match parse_required_numeric_claim(claims, "exp") {
            Ok(v) => v,
            Err(reason) => {
                tracing::warn!(reason = reason, issuer = %self.issuer, "Token verification rejected");
                return None;
            }
        };
        let nbf = match parse_optional_numeric_claim(claims, "nbf") {
            Ok(v) => v,
            Err(reason) => {
                tracing::warn!(reason = reason, issuer = %self.issuer, "Token verification rejected");
                return None;
            }
        };
        let iat = match parse_optional_numeric_claim(claims, "iat") {
            Ok(v) => v,
            Err(reason) => {
                tracing::warn!(reason = reason, issuer = %self.issuer, "Token verification rejected");
                return None;
            }
        };

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);

        if let Err(err) = check_time_claims(Some(exp), nbf, iat, now) {
            let reason = match err {
                contracts::jwt::TimeClaimError::Expired => "expired",
                contracts::jwt::TimeClaimError::NotYetValid => "not_yet_valid",
                contracts::jwt::TimeClaimError::IssuedInFuture => "issued_in_future",
            };
            tracing::warn!(reason = reason, issuer = %self.issuer, "Token verification rejected");
            return None;
        }

        // C-JWT-6: `sub`, `jti`, `client_id` when present must be strings.
        let sub = match parse_optional_string_claim(claims, "sub") {
            Ok(s) => s,
            Err(reason) => {
                tracing::warn!(reason = reason, issuer = %self.issuer, "Token verification rejected");
                return None;
            }
        };
        if let Err(reason) = parse_optional_string_claim(claims, "jti") {
            tracing::warn!(reason = reason, issuer = %self.issuer, "Token verification rejected");
            return None;
        }
        let client_id = match parse_optional_string_claim(claims, "client_id") {
            Ok(s) => s,
            Err(reason) => {
                tracing::warn!(reason = reason, issuer = %self.issuer, "Token verification rejected");
                return None;
            }
        };

        // C-JWT-4 (issue #50): `aud` must be absent, null, a string, or a list of strings.
        let aud = match parse_aud_claim(claims.get("aud")) {
            Ok(a) => a,
            Err(reason) => {
                tracing::warn!(reason = reason, issuer = %self.issuer, "Token verification rejected");
                return None;
            }
        };

        let grant = Grant::classify(&sub, &client_id);

        Some(VerifiedClaims {
            sub,
            client_id,
            grant,
            aud,
        })
    }
}

enum DecodeOutcome {
    InvalidSignature,
    Other(&'static str),
}

fn parse_required_numeric_claim(
    claims: &Map<String, Value>,
    name: &'static str,
) -> Result<f64, &'static str> {
    match claims.get(name) {
        None => Err("missing_exp"),
        Some(Value::Number(n)) => n
            .as_f64()
            .filter(|v| v.is_finite())
            .ok_or("non_finite_time_claim"),
        Some(_) => Err("non_numeric_time_claim"),
    }
}

fn parse_optional_numeric_claim(
    claims: &Map<String, Value>,
    name: &'static str,
) -> Result<Option<f64>, &'static str> {
    match claims.get(name) {
        None => Ok(None),
        Some(Value::Number(n)) => n
            .as_f64()
            .filter(|v| v.is_finite())
            .map(Some)
            .ok_or("non_finite_time_claim"),
        Some(_) => Err("non_numeric_time_claim"),
    }
}

fn parse_optional_string_claim(
    claims: &Map<String, Value>,
    name: &'static str,
) -> Result<String, &'static str> {
    match claims.get(name) {
        None => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(_) => Err("non_string_claim"),
    }
}

fn parse_aud_claim(raw: Option<&Value>) -> Result<Vec<String>, &'static str> {
    match raw {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(s)) => Ok(vec![s.clone()]),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err("invalid_aud_claim");
                };
                out.push(s.to_owned());
            }
            Ok(out)
        }
        Some(_) => Err("invalid_aud_claim"),
    }
}
