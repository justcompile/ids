use jiff::Timestamp;

/// Seconds since the Unix epoch as f64 (microsecond precision).
pub fn ts_secs(ts: Timestamp) -> f64 {
    ts.as_second() as f64 + f64::from(ts.subsec_microsecond()) / 1e6
}

/// Inverse of [`ts_secs`].
pub fn secs_to_ts(secs: f64) -> Timestamp {
    let whole = secs.floor();
    let micros = ((secs - whole) * 1e6).round() as i32;
    Timestamp::new(whole as i64, micros.min(999_999) * 1000).unwrap_or_else(|_| Timestamp::now())
}

/// The timestamp format of alert logs and the HTTP API, for fields marked
/// `#[serde(with = "ids_core::util::rfc3339")]`: UTC with a `Z`, and no, 3, 6
/// or 9 decimals, whichever loses nothing. jiff's own format trims every
/// trailing zero, which would change what existing consumers see.
pub mod rfc3339 {
    use jiff::Timestamp;
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn format(ts: Timestamp) -> String {
        let decimals = match ts.subsec_nanosecond() {
            0 => 0,
            n if n % 1_000_000 == 0 => 3,
            n if n % 1_000 == 0 => 6,
            _ => 9,
        };
        format!("{ts:.decimals$}")
    }

    pub fn serialize<S: Serializer>(ts: &Timestamp, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format(*ts))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Timestamp, D::Error> {
        String::deserialize(d)?.parse().map_err(D::Error::custom)
    }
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
        let now = Timestamp::now();
        let back = secs_to_ts(ts_secs(now));
        assert!(back.duration_since(now).as_micros().abs() <= 1);
    }

    #[test]
    fn timestamp_format_is_stable() {
        for (nanos, want) in [
            (0, "2026-12-17T23:26:21Z"),
            (30_000_000, "2026-12-17T23:26:21.030Z"),
            (38_750_000, "2026-12-17T23:26:21.038750Z"),
            (38_750_100, "2026-12-17T23:26:21.038750100Z"),
        ] {
            let ts = Timestamp::new(1_797_549_981, nanos).unwrap();
            assert_eq!(rfc3339::format(ts), want);
            assert_eq!(want.parse::<Timestamp>().unwrap(), ts);
        }
    }

    #[test]
    fn excerpt() {
        assert_eq!(printable_excerpt(b"GET /\r\n", 10), "GET /..");
    }
}
