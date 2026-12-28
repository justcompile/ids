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

/// Opens `path` for appending, creating it (and its directory) readable by
/// its owner only: alerts quote log lines and name hosts. A file that exists
/// keeps its permissions, which may be wider on purpose (for a log shipper).
pub fn open_private_append(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// Replaces `path` with `data` in one step (through a temporary file),
/// readable by its owner only.
pub fn write_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    let mut options = std::fs::OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut f = options.open(&tmp)?;
    // A temporary file left by an older version may be wider.
    #[cfg(unix)]
    f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// Whether `name` (an interface's) matches `pattern`, where `*` stands for
/// any run of characters and `?` for one.
pub fn name_matches(pattern: &str, name: &str) -> bool {
    fn go(p: &[u8], n: &[u8]) -> bool {
        match p.split_first() {
            None => n.is_empty(),
            Some((b'*', rest)) => (0..=n.len()).any(|i| go(rest, &n[i..])),
            Some((b'?', rest)) => !n.is_empty() && go(rest, &n[1..]),
            Some((c, rest)) => n.first() == Some(c) && go(rest, &n[1..]),
        }
    }
    go(pattern.as_bytes(), name.as_bytes())
}

/// Whether `pattern` can match several names rather than one.
pub fn is_pattern(pattern: &str) -> bool {
    pattern.contains(['*', '?'])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_interface_patterns() {
        assert!(name_matches("br-*", "br-3f2a1b2c3d4e"));
        assert!(name_matches("veth*", "veth"));
        assert!(name_matches("eth?", "eth1"));
        assert!(name_matches("eth0", "eth0"));
        assert!(!name_matches("eth0", "eth0.10"));
        assert!(!name_matches("br-*", "docker0"));
        assert!(!name_matches("eth?", "eth10"));
        assert!(name_matches("*", "anything"));
        assert!(is_pattern("br-*") && is_pattern("eth?") && !is_pattern("eth0"));
    }

    #[cfg(unix)]
    #[test]
    fn private_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let log = dir.path().join("sub/alerts.jsonl");
        drop(open_private_append(&log).unwrap());
        assert_eq!(mode(&log), 0o600);
        let base = dir.path().join("baseline.json");
        std::fs::write(base.with_extension("tmp"), "old").unwrap(); // 0644, left behind
        write_private(&base, b"{}").unwrap();
        assert_eq!((mode(&base), std::fs::read(&base).unwrap()), (0o600, b"{}".to_vec()));
        // An existing log keeps the permissions someone gave it.
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o640)).unwrap();
        drop(open_private_append(&log).unwrap());
        assert_eq!(mode(&log), 0o640);
    }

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
