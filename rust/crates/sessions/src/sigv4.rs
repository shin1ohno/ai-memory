//! AWS Signature Version 4 request signing (`sessions_sigv4.py`).
//!
//! Owner: `S-B2` (implements [`crate::seam::SigV4`]).

use std::collections::BTreeMap;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac;

use crate::seam::{SigV4, SignParams};

pub const ALGORITHM: &str = "AWS4-HMAC-SHA256";
pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// AWS Signature Version 4 signer using `aws-lc-rs` SHA-256 and HMAC-SHA256.
#[derive(Clone, Copy, Debug, Default)]
pub struct AwsSigV4;

impl SigV4 for AwsSigV4 {
    fn sha256_hex(&self, data: &[u8]) -> String {
        sha256_hex(data)
    }

    fn canonical_query(&self, params: &[(String, String)]) -> String {
        canonical_query(params)
    }

    fn sign_headers(&self, p: &SignParams<'_>) -> BTreeMap<String, String> {
        sign_headers(p)
    }
}

/// Lowercase hex-encoded SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let d = digest(&SHA256, data);
    hex_lower(d.as_ref())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, msg);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Percent-encode UTF-8 bytes of `input`, keeping ASCII alphanumerics and bytes in `safe`.
pub(crate) fn percent_encode(input: &str, safe: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || safe.contains(&b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Sorted, RFC 3986 percent-encoded `k=v&...` query string.
pub fn canonical_query(params: &[(String, String)]) -> String {
    let mut pairs: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (percent_encode(k, b"-_.~"), percent_encode(v, b"-_.~")))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn canonical_headers(headers: &[(String, String)]) -> (String, String) {
    let mut norm: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in headers {
        let name = k.trim().to_ascii_lowercase();
        let val = v.split_whitespace().collect::<Vec<_>>().join(" ");
        norm.entry(name)
            .and_modify(|existing| {
                existing.push(',');
                existing.push_str(&val);
            })
            .or_insert(val);
    }
    let mut canon = String::new();
    let mut names = Vec::with_capacity(norm.len());
    for (name, val) in &norm {
        canon.push_str(name);
        canon.push(':');
        canon.push_str(val);
        canon.push('\n');
        names.push(name.as_str());
    }
    (canon, names.join(";"))
}

pub fn canonical_request(
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    payload_hash: &str,
) -> (String, String) {
    let (canon_headers, signed) = canonical_headers(headers);
    let uri = if path.is_empty() { "/" } else { path };
    let creq = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        uri,
        query,
        canon_headers,
        signed,
        payload_hash
    );
    (creq, signed)
}

pub fn string_to_sign(amz_date: &str, scope: &str, creq: &str) -> String {
    format!(
        "{ALGORITHM}\n{amz_date}\n{scope}\n{}",
        sha256_hex(creq.as_bytes())
    )
}

pub fn signing_key(secret_key: &str, date: &str, region: &str, service: &str) -> [u8; 32] {
    let k_secret = format!("AWS4{secret_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

#[allow(clippy::too_many_arguments)]
pub fn authorization(
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    payload_hash: &str,
    access_key: &str,
    secret_key: &str,
    region: &str,
    service: &str,
    amz_date: &str,
) -> String {
    let date = amz_date.get(..8).unwrap_or(amz_date);
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let (creq, signed) = canonical_request(method, path, query, headers, payload_hash);
    let sts = string_to_sign(amz_date, &scope, &creq);
    let key = signing_key(secret_key, date, region, service);
    let sig = hex_lower(&hmac_sha256(&key, sts.as_bytes()));
    format!("{ALGORITHM} Credential={access_key}/{scope}, SignedHeaders={signed}, Signature={sig}")
}

pub fn sign_headers(p: &SignParams<'_>) -> BTreeMap<String, String> {
    let payload_hash = sha256_hex(p.payload);
    let mut headers_map: BTreeMap<String, String> = BTreeMap::new();
    headers_map.insert("host".to_string(), p.host.to_string());
    headers_map.insert("x-amz-date".to_string(), p.amz_date.to_string());
    headers_map.insert("x-amz-content-sha256".to_string(), payload_hash.clone());
    for (k, v) in p.extra_headers {
        headers_map.insert(k.to_ascii_lowercase(), v.clone());
    }
    let header_pairs: Vec<(String, String)> = headers_map
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let auth = authorization(
        p.method,
        p.path,
        p.query,
        &header_pairs,
        &payload_hash,
        p.access_key,
        p.secret_key,
        p.region,
        p.service,
        p.amz_date,
    );
    headers_map.insert("authorization".to_string(), auth);
    headers_map
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCESS_KEY: &str = "AKIDEXAMPLE";
    const SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
    const AMZ_DATE: &str = "20150830T123600Z";

    const EXPECTED_CREQ: &str = "GET\n/\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const EXPECTED_STS: &str = "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\nbb579772317eb040ac9ed261061d46c1f17a8133879d6129b6e1c25292927e63";
    const EXPECTED_AUTH: &str = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31";

    fn vanilla_headers() -> Vec<(String, String)> {
        vec![
            ("Host".to_string(), "example.amazonaws.com".to_string()),
            ("X-Amz-Date".to_string(), AMZ_DATE.to_string()),
        ]
    }

    #[test]
    fn get_vanilla_canonical_request() {
        let (creq, signed) = canonical_request("GET", "/", "", &vanilla_headers(), EMPTY_SHA256);
        assert_eq!(creq, EXPECTED_CREQ);
        assert_eq!(signed, "host;x-amz-date");
    }

    #[test]
    fn get_vanilla_string_to_sign() {
        let (creq, _) = canonical_request("GET", "/", "", &vanilla_headers(), EMPTY_SHA256);
        let sts = string_to_sign(AMZ_DATE, "20150830/us-east-1/service/aws4_request", &creq);
        assert_eq!(sts, EXPECTED_STS);
    }

    #[test]
    fn get_vanilla_authorization() {
        let got = authorization(
            "GET",
            "/",
            "",
            &vanilla_headers(),
            EMPTY_SHA256,
            ACCESS_KEY,
            SECRET_KEY,
            "us-east-1",
            "service",
            AMZ_DATE,
        );
        assert_eq!(got, EXPECTED_AUTH);
    }

    #[test]
    fn query_is_sorted_and_encoded() {
        let q = AwsSigV4.canonical_query(&[
            ("prefix".to_string(), "sessions/a b".to_string()),
            ("list-type".to_string(), "2".to_string()),
        ]);
        assert_eq!(q, "list-type=2&prefix=sessions%2Fa%20b");
    }

    #[test]
    fn sign_headers_s3_shape() {
        let h = AwsSigV4.sign_headers(&SignParams {
            method: "PUT",
            host: "b.s3.ap-northeast-1.amazonaws.com",
            path: "/sessions/x",
            query: "",
            payload: b"data",
            access_key: ACCESS_KEY,
            secret_key: SECRET_KEY,
            region: "ap-northeast-1",
            service: "s3",
            amz_date: AMZ_DATE,
            extra_headers: &[],
        });
        assert_eq!(h["x-amz-content-sha256"], sha256_hex(b"data"));
        assert!(
            h["authorization"].contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date"),
            "unexpected auth: {}",
            h["authorization"]
        );
        assert!(h["authorization"].contains("/ap-northeast-1/s3/aws4_request"));
    }

    #[test]
    fn header_whitespace_collapsed_and_duplicates_joined() {
        let headers = vec![
            ("X-Custom".to_string(), "  a   b  ".to_string()),
            ("x-custom".to_string(), "c".to_string()),
        ];
        let (canon, signed) = canonical_headers(&headers);
        assert_eq!(canon, "x-custom:a b,c\n");
        assert_eq!(signed, "x-custom");
    }
}
