//! Pure RRF and composite recall scoring (`scoring.py`).
//!
//! Owner: `S-A2`.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use contracts::es::{
    FRESHNESS_OFFSET_DAYS_EPISODE, FRESHNESS_OFFSET_DAYS_OTHER, RRF_K, freshness, use_boost,
};
use serde_json::Value;

/// Current UTC time as Unix timestamp seconds.
pub fn now_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Format a Unix timestamp (seconds) as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_iso_utc(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Reciprocal Rank Fusion over one or more ranked legs (`scoring.py:27`).
///
/// Each leg is an ordered slice of document/chunk IDs (0-based rank).
/// Returns `(id, score)` pairs in first-seen insertion order so downstream
/// tie-breaking (BM25 leg first) matches Python `dict` insertion order (C-ES-3).
pub fn rrf_fuse<I, L, S>(legs: I, k: f64) -> Vec<(String, f64)>
where
    I: IntoIterator<Item = L>,
    L: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut out: Vec<(String, f64)> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for leg in legs {
        for (rank, item) in leg.into_iter().enumerate() {
            let id = item.as_ref();
            if id.is_empty() {
                continue;
            }
            let term = if (k - RRF_K).abs() < f64::EPSILON {
                contracts::es::rrf_term(rank)
            } else {
                1.0 / (k + rank as f64 + 1.0)
            };
            if let Some(&pos) = index.get(id) {
                out[pos].1 += term;
            } else {
                let pos = out.len();
                let owned = id.to_owned();
                index.insert(owned.clone(), pos);
                out.push((owned, term));
            }
        }
    }
    out
}

/// Parse an ISO-8601 date or timestamp string into UTC Unix seconds (`scoring.py:44`).
pub fn parse_iso_utc_secs(ts: &str) -> Option<f64> {
    let s = ts.trim();
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes.len() < 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if bytes.len() == 10 {
        return Some((days * 86_400) as f64);
    }
    if bytes[10] != b'T' && bytes[10] != b't' && bytes[10] != b' ' {
        return None;
    }
    let rest = &s[11..];
    if rest.len() < 8 || rest.as_bytes()[2] != b':' || rest.as_bytes()[5] != b':' {
        return None;
    }
    let hour: i64 = rest[0..2].parse().ok()?;
    let minute: i64 = rest[3..5].parse().ok()?;
    let second: i64 = rest[6..8].parse().ok()?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=59).contains(&second) {
        return None;
    }
    let mut tail = &rest[8..];
    let mut frac = 0.0_f64;
    if let Some(after_dot) = tail.strip_prefix('.') {
        let digits_len = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_len == 0 {
            return None;
        }
        let frac_str = &after_dot[..digits_len];
        let val: f64 = frac_str.parse().ok()?;
        frac = val / 10_f64.powi(digits_len as i32);
        tail = &after_dot[digits_len..];
    }

    let offset_secs: i64 = if tail.is_empty() || tail.eq_ignore_ascii_case("Z") {
        0
    } else {
        let (dir, tz) = tail
            .strip_prefix('+')
            .map(|t| (1_i64, t))
            .or_else(|| tail.strip_prefix('-').map(|t| (-1_i64, t)))?;
        let (oh, om) = if tz.len() == 5 && tz.as_bytes()[2] == b':' {
            (tz[0..2].parse::<i64>().ok()?, tz[3..5].parse::<i64>().ok()?)
        } else if tz.len() == 4 {
            (tz[0..2].parse::<i64>().ok()?, tz[2..4].parse::<i64>().ok()?)
        } else {
            return None;
        };
        if !(0..=23).contains(&oh) || !(0..=59).contains(&om) {
            return None;
        }
        dir * (oh * 3_600 + om * 60)
    };

    let base_secs = days * 86_400 + hour * 3_600 + minute * 60 + second - offset_secs;
    Some(base_secs as f64 + frac)
}

/// Gaussian recency decay in `(0, 1]` (`scoring.py:64`).
///
/// A missing or unparseable timestamp yields `1.0`.
pub fn freshness_from_ts(ts: Option<&str>, now_unix_secs: f64, offset_days: f64) -> f64 {
    let Some(raw) = ts else {
        return 1.0;
    };
    let Some(dt_secs) = parse_iso_utc_secs(raw) else {
        return 1.0;
    };
    let age_days = (now_unix_secs - dt_secs).abs() / 86_400.0;
    freshness(age_days, offset_days)
}

/// Multiplicative composite score for a single hit (`scoring.py:99`).
pub fn composite(rrf: f64, source: &Value, now_unix_secs: f64, memory_type: Option<&str>) -> f64 {
    let last_used = source
        .get("last_used_at")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let written = source
        .get("provenance")
        .and_then(|p| p.get("written_at"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let ts = last_used.or(written);
    let offset = if memory_type == Some("episode") {
        FRESHNESS_OFFSET_DAYS_EPISODE
    } else {
        FRESHNESS_OFFSET_DAYS_OTHER
    };
    let fresh = freshness_from_ts(ts, now_unix_secs, offset);
    let uc = source
        .get("use_count")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let boost = use_boost(uc);
    rrf * fresh * boost
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant's `days_from_civil` (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's `civil_from_days` (days since 1970-01-01 -> `(year, month, day)`).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rrf_fuse_preserves_order_and_sums_legs() {
        let leg1 = vec!["a", "b", "c"];
        let leg2 = vec!["b", "d", "a"];
        let fused = rrf_fuse([leg1, leg2], RRF_K);
        let keys: Vec<&str> = fused.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, vec!["a", "b", "c", "d"]);

        let map: HashMap<_, _> = fused.into_iter().collect();
        assert!((map["a"] - (1.0 / 61.0 + 1.0 / 63.0)).abs() < 1e-12);
        assert!((map["b"] - (1.0 / 62.0 + 1.0 / 61.0)).abs() < 1e-12);
        assert!((map["c"] - (1.0 / 63.0)).abs() < 1e-12);
        assert!((map["d"] - (1.0 / 62.0)).abs() < 1e-12);
    }

    #[test]
    fn parse_and_format_iso_roundtrip() {
        let ts = "2026-12-20T13:02:16Z";
        let secs = parse_iso_utc_secs(ts).unwrap();
        assert_eq!(format_iso_utc(secs as i64), ts);

        let with_offset = parse_iso_utc_secs("2026-12-20T22:02:16+09:00").unwrap();
        assert!((with_offset - secs).abs() < 1e-9);

        let with_frac = parse_iso_utc_secs("2026-12-20T13:02:16.500Z").unwrap();
        assert!((with_frac - (secs + 0.5)).abs() < 1e-9);

        let date_only = parse_iso_utc_secs("2026-01-01").unwrap();
        assert_eq!(format_iso_utc(date_only as i64), "2026-01-01T00:00:00Z");

        assert!(parse_iso_utc_secs("").is_none());
        assert!(parse_iso_utc_secs("2026-02-29T00:00:00Z").is_none());
        assert!(parse_iso_utc_secs("not-a-date").is_none());
    }

    #[test]
    fn freshness_handles_missing_and_decay() {
        let now = parse_iso_utc_secs("2026-12-20T00:00:00Z").unwrap();
        assert_eq!(freshness_from_ts(None, now, 30.0), 1.0);
        assert_eq!(freshness_from_ts(Some("bogus"), now, 30.0), 1.0);
        assert_eq!(
            freshness_from_ts(Some("2026-12-20T00:00:00Z"), now, 30.0),
            1.0
        );

        let thirty_days_ago = "2026-11-20T00:00:00Z";
        let f = freshness_from_ts(Some(thirty_days_ago), now, 30.0);
        assert!((f - (-0.5_f64).exp()).abs() < 1e-12);
    }

    #[test]
    fn composite_uses_last_used_or_written_at_and_episode_offset() {
        let now = parse_iso_utc_secs("2026-12-20T00:00:00Z").unwrap();
        let src = json!({
            "use_count": 99,
            "last_used_at": "2026-11-20T00:00:00Z",
            "provenance": { "written_at": "2026-01-01T00:00:00Z" }
        });
        let ep = composite(1.0, &src, now, Some("episode"));
        let expected_ep = (-0.5_f64).exp() * 1.4;
        assert!((ep - expected_ep).abs() < 1e-12);

        let fact = composite(1.0, &src, now, Some("fact"));
        let expected_fact = (-0.5 * (30.0_f64 / 180.0).powi(2)).exp() * 1.4;
        assert!((fact - expected_fact).abs() < 1e-12);

        // Empty last_used_at falls back to written_at.
        let src_fallback = json!({
            "use_count": 0,
            "last_used_at": "",
            "provenance": { "written_at": "2026-11-20T00:00:00Z" }
        });
        let fb = composite(0.5, &src_fallback, now, Some("episode"));
        assert!((fb - 0.5 * (-0.5_f64).exp()).abs() < 1e-12);
    }
}
