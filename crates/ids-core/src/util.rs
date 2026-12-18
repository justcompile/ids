use chrono::{DateTime, TimeZone, Utc};

/// Seconds since the Unix epoch as f64 (microsecond precision).
pub fn ts_secs(ts: DateTime<Utc>) -> f64 {
    ts.timestamp() as f64 + f64::from(ts.timestamp_subsec_micros()) / 1e6
}

/// Inverse of [`ts_secs`].
pub fn secs_to_ts(secs: f64) -> DateTime<Utc> {
    let whole = secs.floor();
    let micros = ((secs - whole) * 1e6).round() as u32;
    Utc.timestamp_opt(whole as i64, micros.min(999_999) * 1000).single().unwrap_or_else(Utc::now)
}

/// The local host name, used as the default sensor name.
pub fn hostname() -> String {
    gethostname::gethostname().to_string_lossy().into_owned()
}

/// Shannon entropy in bits per symbol.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Printable excerpt of a payload: non-printable bytes become '.'.
pub fn printable_excerpt(data: &[u8], max: usize) -> String {
    data.iter().take(max).map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_bounds() {
        assert_eq!(shannon_entropy(b""), 0.0);
        assert_eq!(shannon_entropy(b"aaaa"), 0.0);
        assert!((shannon_entropy(b"ab") - 1.0).abs() < 1e-9);
        assert!(shannon_entropy(b"q8z3k1x9v7m2n4b6") > 3.5);
    }

    #[test]
    fn ts_roundtrip() {
        let now = Utc::now();
        let back = secs_to_ts(ts_secs(now));
        assert!((back - now).num_microseconds().unwrap().abs() <= 1);
    }

    #[test]
    fn excerpt() {
        assert_eq!(printable_excerpt(b"GET /\r\n", 10), "GET /..");
    }
}
