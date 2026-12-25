//! Threat-intelligence lists: known-bad IP addresses, networks, domains and
//! JA4 fingerprints, from local files or HTTPS feeds, matched against traffic.
//!
//! A list has one indicator per line; its kind is recognised per line, so
//! lists may mix them. Text after `#` or `;` is a comment, and hosts-file
//! lines (`0.0.0.0 bad.example`) give their name. URLs and anything else
//! unrecognised are skipped and counted.
//!
//! * Addresses and networks match the outside end of each new flow (never an
//!   address inside `$HOME_NET`, so bogon lists that include private ranges
//!   are harmless).
//! * Domains match DNS queries, TLS server names and HTTP `Host` headers,
//!   including their subdomains.
//! * JA4 fingerprints match TLS and QUIC ClientHellos.
//!
//! [`load`] reads local files and the cached copies of downloads; [`update`]
//! downloads; [`spawn_refresher`] does both periodically for a running sensor
//! and hands new sets to the engine through an [`IntelFeed`].

use crate::rules::addr::IpList;
use ids_core::config::{IntelConfig, IntelListConfig};
use ids_core::{Alert, AlertSource, DetectionKind, Severity};
use ids_net::{AppLayer, FlowUpdate, Packet};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

/// Largest list read or downloaded.
const MAX_LIST_BYTES: u64 = 64 << 20;
/// Most (indicator, host) pairs remembered for alert suppression.
const MAX_RECENT: usize = 65_536;

/// What was loaded from one list.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ListInfo {
    pub name: String,
    pub severity: Severity,
    pub addresses: usize,
    pub networks: usize,
    pub domains: usize,
    pub ja4: usize,
    /// Lines that are not an indicator (URLs, malformed or too broad).
    pub skipped: usize,
    /// Why the list could not be read; its indicators are then missing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ListInfo {
    pub fn indicators(&self) -> usize {
        self.addresses + self.networks + self.domains + self.ja4
    }
}

/// A match: the list (an index into [`IntelSet::lists`]) and the indicator
/// as listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub list: usize,
    pub indicator: String,
    /// `address`, `network`, `domain` or `ja4`.
    pub kind: &'static str,
}

/// All loaded indicators. When several lists hold an indicator, the first
/// list (in config order) is reported.
#[derive(Debug, Default)]
pub struct IntelSet {
    lists: Vec<ListInfo>,
    ips: HashMap<IpAddr, u16>,
    /// Per prefix length, longest first: network bits -> list.
    nets4: Vec<(u8, HashMap<u32, u16>)>,
    nets6: Vec<(u8, HashMap<u128, u16>)>,
    domains: HashMap<Box<str>, u16>,
    ja4: HashMap<Box<str>, u16>,
}

enum Indicator {
    Ip(IpAddr),
    Net(ipnet::IpNet),
    Domain(String),
    Ja4(String),
}

impl IntelSet {
    pub fn lists(&self) -> &[ListInfo] {
        &self.lists
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len(&self) -> usize {
        self.lists.iter().map(ListInfo::indicators).sum()
    }

    /// Adds a list's text as list `info`.
    pub fn add_list(&mut self, mut info: ListInfo, text: &str) {
        let id = self.lists.len() as u16;
        for line in text.lines() {
            match parse_line(line) {
                None => {}
                Some(Err(())) => info.skipped += 1,
                Some(Ok(ind)) => {
                    match ind {
                        Indicator::Ip(ip) => {
                            self.ips.entry(ip).or_insert(id);
                            info.addresses += 1;
                        }
                        Indicator::Net(net) => {
                            self.add_net(net, id);
                            info.networks += 1;
                        }
                        Indicator::Domain(d) => {
                            self.domains.entry(d.into()).or_insert(id);
                            info.domains += 1;
                        }
                        Indicator::Ja4(j) => {
                            self.ja4.entry(j.into()).or_insert(id);
                            info.ja4 += 1;
                        }
                    };
                }
            }
        }
        self.lists.push(info);
    }

    /// Adds a list that could not be read, so it is still reported.
    pub fn add_failed(&mut self, mut info: ListInfo, error: String) {
        info.error = Some(error);
        self.lists.push(info);
    }

    fn add_net(&mut self, net: ipnet::IpNet, id: u16) {
        fn insert<K: std::hash::Hash + Eq>(v: &mut Vec<(u8, HashMap<K, u16>)>, len: u8, key: K, id: u16) {
            let i = match v.iter().position(|(l, _)| *l <= len) {
                Some(i) if v[i].0 == len => i,
                Some(i) => {
                    v.insert(i, (len, HashMap::new()));
                    i
                }
                None => {
                    v.push((len, HashMap::new()));
                    v.len() - 1
                }
            };
            v[i].1.entry(key).or_insert(id);
        }
        match net.trunc() {
            ipnet::IpNet::V4(n) => insert(&mut self.nets4, n.prefix_len(), u32::from(n.network()), id),
            ipnet::IpNet::V6(n) => insert(&mut self.nets6, n.prefix_len(), u128::from(n.network()), id),
        }
    }

    fn hit(&self, id: u16, indicator: String, kind: &'static str) -> Hit {
        Hit { list: usize::from(id), indicator, kind }
    }

    /// The list holding this address, or the longest network containing it.
    pub fn ip(&self, ip: IpAddr) -> Option<Hit> {
        if let Some(&id) = self.ips.get(&ip) {
            return Some(self.hit(id, ip.to_string(), "address"));
        }
        match ip {
            IpAddr::V4(a) => {
                let bits = u32::from(a);
                self.nets4.iter().find_map(|(len, m)| {
                    let net = bits & u32::MAX.checked_shl(32 - u32::from(*len)).unwrap_or(0);
                    m.get(&net).map(|&id| (id, format!("{}/{len}", std::net::Ipv4Addr::from(net))))
                })
            }
            IpAddr::V6(a) => {
                let bits = u128::from(a);
                self.nets6.iter().find_map(|(len, m)| {
                    let net = bits & u128::MAX.checked_shl(128 - u32::from(*len)).unwrap_or(0);
                    m.get(&net).map(|&id| (id, format!("{}/{len}", std::net::Ipv6Addr::from(net))))
                })
            }
        }
        .map(|(id, ind)| self.hit(id, ind, "network"))
    }

    /// The list holding this name or a parent domain of it.
    pub fn domain(&self, name: &str) -> Option<Hit> {
        if self.domains.is_empty() {
            return None;
        }
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let mut rest = name.as_str();
        loop {
            if let Some(&id) = self.domains.get(rest) {
                return Some(self.hit(id, rest.to_string(), "domain"));
            }
            match rest.split_once('.') {
                // Stop before the top-level domain: lists never hold one.
                Some((_, parent)) if parent.contains('.') => rest = parent,
                _ => return None,
            }
        }
    }

    pub fn ja4(&self, fingerprint: &str) -> Option<Hit> {
        self.ja4.get(fingerprint).map(|&id| self.hit(id, fingerprint.to_string(), "ja4"))
    }

    /// Looks up a value typed by a person: an address, domain or JA4.
    pub fn lookup(&self, value: &str) -> Option<Hit> {
        let v = value.trim();
        if let Ok(ip) = v.parse::<IpAddr>() {
            return self.ip(ip);
        }
        self.ja4(&v.to_ascii_lowercase()).or_else(|| self.domain(v))
    }
}

/// `None` for blank and comment lines, `Some(Err)` for lines that are not
/// an indicator.
fn parse_line(line: &str) -> Option<Result<Indicator, ()>> {
    let line = line.split(['#', ';']).next().unwrap_or("");
    let mut tokens = line.split_whitespace();
    let first = tokens.next()?;
    let token = match tokens.next() {
        // hosts-file format: "0.0.0.0 bad.example"
        Some(name) if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") => name,
        _ => first,
    };
    Some(classify(token).ok_or(()))
}

fn classify(token: &str) -> Option<Indicator> {
    if let Ok(ip) = token.parse::<IpAddr>() {
        let useless = ip.is_unspecified() || ip.is_loopback() || ip.is_multicast();
        return (!useless).then_some(Indicator::Ip(ip));
    }
    if let Ok(net) = token.parse::<ipnet::IpNet>() {
        // A network wider than this is a mistake, not intelligence.
        let wide = match net {
            ipnet::IpNet::V4(n) => n.prefix_len() < 8,
            ipnet::IpNet::V6(n) => n.prefix_len() < 16,
        };
        return (!wide).then_some(Indicator::Net(net));
    }
    let t = token.to_ascii_lowercase();
    if is_ja4(&t) {
        return Some(Indicator::Ja4(t));
    }
    let d = t.trim_end_matches('.');
    let d = d.strip_prefix("*.").unwrap_or(d);
    is_domain(d).then(|| Indicator::Domain(d.to_string()))
}

/// `t13d1516h2_8daaf6152771_02713d6af862`: protocol, version, SNI flag,
/// counts and ALPN, then two hashes.
fn is_ja4(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && matches!(b[0], b't' | b'q' | b'd')
        && b[10] == b'_'
        && b[23] == b'_'
        && b[1..10].iter().all(u8::is_ascii_alphanumeric)
        && b[11..23].iter().chain(&b[24..]).all(u8::is_ascii_hexdigit)
}

fn is_domain(d: &str) -> bool {
    let labels: Vec<&str> = d.split('.').collect();
    d.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty() && l.len() <= 63 && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        })
        && !labels.last().unwrap().bytes().all(|c| c.is_ascii_digit())
}

// ------------------------------------------------------------- loading

/// Checks the list definitions (names, sources) without reading them.
pub fn validate(cfg: &IntelConfig) -> anyhow::Result<()> {
    let mut seen = std::collections::HashSet::new();
    for l in &cfg.lists {
        anyhow::ensure!(!l.name.trim().is_empty(), "intel list with an empty name");
        anyhow::ensure!(seen.insert(&l.name), "intel list {:?} is defined twice", l.name);
        match (&l.path, &l.url) {
            (Some(_), None) => {}
            (None, Some(url)) => anyhow::ensure!(
                url.starts_with("https://"),
                "intel list {:?}: url must be https:// so the list cannot be altered in transit",
                l.name
            ),
            _ => anyhow::bail!("intel list {:?} needs exactly one of path or url", l.name),
        }
    }
    Ok(())
}

/// Where a downloaded list is cached.
pub fn cache_path(cfg: &IntelConfig, list: &IntelListConfig) -> PathBuf {
    let safe: String =
        list.name.chars().map(|c| if c.is_ascii_alphanumeric() || "-_.".contains(c) { c } else { '_' }).collect();
    cfg.cache_dir.join(format!("{}.txt", safe.trim_start_matches('.')))
}

fn source_path(cfg: &IntelConfig, list: &IntelListConfig) -> PathBuf {
    list.path.clone().unwrap_or_else(|| cache_path(cfg, list))
}

fn read_list(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut s = String::new();
    std::fs::File::open(path)?.take(MAX_LIST_BYTES).read_to_string(&mut s)?;
    Ok(s)
}

/// Reads every list: local files, and the cached copy of downloads. Lists
/// that cannot be read are reported in [`IntelSet::lists`] with an error.
pub fn load(cfg: &IntelConfig) -> IntelSet {
    let mut set = IntelSet::default();
    for l in &cfg.lists {
        let info = ListInfo { name: l.name.clone(), severity: l.severity, ..Default::default() };
        let path = source_path(cfg, l);
        match read_list(&path) {
            Ok(text) => set.add_list(info, &text),
            Err(e) if l.url.is_some() && e.kind() == std::io::ErrorKind::NotFound => {
                set.add_failed(info, "not downloaded yet".into())
            }
            Err(e) => set.add_failed(info, format!("{}: {e}", path.display())),
        }
    }
    set
}

/// Identifies the files [`load`] would read, to notice changes.
fn fingerprint(cfg: &IntelConfig) -> Vec<Option<(SystemTime, u64)>> {
    cfg.lists
        .iter()
        .map(|l| std::fs::metadata(source_path(cfg, l)).ok().and_then(|m| Some((m.modified().ok()?, m.len()))))
        .collect()
}

/// The outcome of downloading one list.
#[derive(Debug)]
pub struct Download {
    pub name: String,
    /// Indicators in the new copy; `None` when it was fresh enough.
    pub result: anyhow::Result<Option<usize>>,
}

/// Downloads each `url` list whose cached copy is older than
/// `refresh_secs` (all of them with `force`). A download with no indicators
/// (an error page, say) does not replace the cached copy.
pub fn update(cfg: &IntelConfig, force: bool) -> Vec<Download> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(120)))
        .http_status_as_error(false)
        .build()
        .into();
    let max_age = Duration::from_secs(cfg.refresh_secs);
    let mut out = Vec::new();
    for l in &cfg.lists {
        let Some(url) = &l.url else { continue };
        let path = cache_path(cfg, l);
        let fresh = std::fs::metadata(&path)
            .and_then(|m| m.modified())
            .is_ok_and(|t| t.elapsed().is_ok_and(|age| age < max_age));
        if fresh && !force {
            out.push(Download { name: l.name.clone(), result: Ok(None) });
            continue;
        }
        let result = (|| -> anyhow::Result<Option<usize>> {
            let mut resp = agent.get(url).call()?;
            let status = resp.status();
            if !status.is_success() {
                // Feeds explain changes in the body (abuse.ch's 410, for one).
                let body = resp.body_mut().with_config().limit(4096).read_to_string().unwrap_or_default();
                anyhow::bail!("HTTP {}: {}", status.as_u16(), printable(body.lines().next().unwrap_or("")));
            }
            let text = resp.body_mut().with_config().limit(MAX_LIST_BYTES).read_to_string()?;
            let mut check = IntelSet::default();
            check.add_list(ListInfo::default(), &text);
            let n = check.len();
            anyhow::ensure!(n > 0, "no indicators in the download; keeping the old copy");
            std::fs::create_dir_all(&cfg.cache_dir)?;
            let tmp = path.with_extension("tmp");
            std::fs::write(&tmp, &text)?;
            std::fs::rename(&tmp, &path)?;
            Ok(Some(n))
        })();
        // Some feeds put an access key in the URL: never show it.
        let result = result.map_err(|e| anyhow::anyhow!("{}", format!("{e:#}").replace(url.as_str(), "<url>")));
        out.push(Download { name: l.name.clone(), result });
    }
    out
}

/// Server text made safe for a terminal: printable ASCII, at most 200 chars.
fn printable(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').take(200).collect()
}

/// Addresses that only mean something on the local network, which
/// bogon lists include but which never identify a remote party.
fn is_local_scope(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let [b0, b1, ..] = a.octets();
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_multicast()
                || a.is_broadcast()
                || b0 == 0
                || (b0 == 100 && (64..128).contains(&b1)) // shared address space (CGNAT, Tailscale)
        }
        IpAddr::V6(a) => {
            let s = a.segments()[0];
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (s & 0xfe00) == 0xfc00
                || (s & 0xffc0) == 0xfe80
        }
    }
}

/// Hands new indicator sets from the refresher to the engine.
#[derive(Default)]
pub struct IntelFeed {
    next: Mutex<Option<IntelSet>>,
}

impl IntelFeed {
    pub fn publish(&self, set: IntelSet) {
        *self.next.lock().unwrap() = Some(set);
    }

    fn take(&self) -> Option<IntelSet> {
        self.next.lock().unwrap().take()
    }
}

/// Keeps the lists current for a running sensor: downloads stale lists,
/// and publishes a new set whenever a list file changed. Checks once a
/// minute; the thread is detached and ends with the process.
pub fn spawn_refresher(cfg: IntelConfig, feed: Arc<IntelFeed>) {
    if cfg.lists.is_empty() {
        return;
    }
    let spawned = std::thread::Builder::new().name("intel".into()).spawn(move || {
        let mut seen = fingerprint(&cfg);
        loop {
            for d in update(&cfg, false) {
                match d.result {
                    Ok(Some(n)) => tracing::info!("intel list {}: downloaded {n} indicators", d.name),
                    Ok(None) => {}
                    Err(e) => tracing::warn!("intel list {}: download failed: {e:#}", d.name),
                }
            }
            let now = fingerprint(&cfg);
            if now != seen {
                seen = now;
                let set = load(&cfg);
                tracing::info!("intel: {} indicators loaded", set.len());
                feed.publish(set);
            }
            std::thread::sleep(Duration::from_secs(60));
        }
    });
    if let Err(e) = spawned {
        tracing::warn!("intel: could not start the refresher: {e}");
    }
}

// ------------------------------------------------------------ detection

pub struct IntelDetector {
    set: IntelSet,
    home: IpList,
    feed: Arc<IntelFeed>,
    alert_every: f64,
    /// (indicator, local host) -> time of the last alert.
    recent: HashMap<(Box<str>, IpAddr), f64>,
}

impl IntelDetector {
    pub fn new(cfg: &IntelConfig, vars: &BTreeMap<String, String>) -> anyhow::Result<Self> {
        validate(cfg)?;
        let set = load(cfg);
        for l in set.lists() {
            match &l.error {
                // A missing local file is a configuration mistake.
                Some(e) if cfg.lists.iter().any(|c| c.name == l.name && c.path.is_some()) => {
                    anyhow::bail!("intel list {}: {e}", l.name)
                }
                Some(e) => tracing::warn!("intel list {}: {e} (run `ids intel update`)", l.name),
                None => tracing::info!("intel list {}: {} indicators", l.name, l.indicators()),
            }
        }
        let home = match vars.get("HOME_NET") {
            Some(_) => IpList::parse_str("$HOME_NET", vars)?,
            None => IpList::parse_str("10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7,fe80::/10", vars)?,
        };
        Ok(IntelDetector {
            set,
            home,
            feed: Arc::new(IntelFeed::default()),
            alert_every: cfg.alert_every_secs as f64,
            recent: HashMap::new(),
        })
    }

    pub fn feed(&self) -> Arc<IntelFeed> {
        self.feed.clone()
    }

    pub fn set(&self) -> &IntelSet {
        &self.set
    }

    pub fn on_packet(&mut self, pkt: &Packet, flow: &FlowUpdate, out: &mut Vec<Alert>) {
        let now = pkt.ts_secs();
        if flow.is_new {
            for (ip, local, field) in [(pkt.dst_ip, pkt.src_ip, "dst_ip"), (pkt.src_ip, pkt.dst_ip, "src_ip")] {
                if self.home.contains(ip) || is_local_scope(ip) {
                    continue;
                }
                if let Some(hit) = self.set.ip(ip) {
                    let title = "Traffic with an address on a threat list";
                    self.raise(&hit, local, now, pkt, title, field, &ip.to_string(), out);
                    break;
                }
            }
        }
        let (name, field, title) = match &pkt.app {
            AppLayer::Dns(m) if !m.is_response => match m.first_query() {
                Some(q) => (q.name.as_str(), "dns.query", "DNS lookup of a domain on a threat list"),
                None => return,
            },
            AppLayer::Tls(h) => {
                if let Some(hit) = self.set.ja4(&h.ja4) {
                    let title = "TLS client fingerprint on a threat list";
                    self.raise(&hit, pkt.src_ip, now, pkt, title, "tls.ja4", &h.ja4, out);
                }
                match &h.sni {
                    Some(sni) => (sni.as_str(), "tls.sni", "TLS connection to a domain on a threat list"),
                    None => return,
                }
            }
            AppLayer::Http(r) => match &r.host {
                Some(host) => (host_name(host), "http.host", "HTTP request to a domain on a threat list"),
                None => return,
            },
            _ => return,
        };
        if let Some(hit) = self.set.domain(name) {
            self.raise(&hit, pkt.src_ip, now, pkt, title, field, name, out);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn raise(
        &mut self,
        hit: &Hit,
        local: IpAddr,
        now: f64,
        pkt: &Packet,
        title: &str,
        field: &str,
        value: &str,
        out: &mut Vec<Alert>,
    ) {
        let key = (hit.indicator.as_str().into(), local);
        let full = self.recent.len() >= MAX_RECENT;
        match self.recent.get_mut(&key) {
            Some(last) if now - *last < self.alert_every => return,
            Some(last) => *last = now,
            None if full => return,
            None => {
                self.recent.insert(key, now);
            }
        }
        let rule = match hit.kind {
            "ja4" => "INTEL-JA4",
            "domain" => "INTEL-DOMAIN",
            _ => "INTEL-IP",
        };
        let list = &self.set.lists[hit.list];
        out.push(
            Alert::new(AlertSource::Network, DetectionKind::Signature, list.severity, rule, title)
                .at(pkt.ts)
                .src(pkt.src_ip, Some(pkt.src_port))
                .dst(pkt.dst_ip, Some(pkt.dst_port))
                .proto(pkt.transport.name())
                .tags(["intel".to_string(), list.name.clone()])
                .description(format!("{value} matches {} {} on threat list {}", hit.kind, hit.indicator, list.name))
                .detail(
                    "intel",
                    serde_json::json!({
                        "list": list.name, "indicator": hit.indicator, "type": hit.kind,
                        "field": field, "value": value,
                    }),
                ),
        );
    }

    /// Takes a new set from the refresher, and forgets old alerts.
    /// Recent alerts remembered to avoid repeats, for monitoring.
    pub fn tracked(&self) -> usize {
        self.recent.len()
    }

    pub fn gc(&mut self, now: f64) {
        if let Some(set) = self.feed.take() {
            self.set = set;
        }
        let every = self.alert_every;
        self.recent.retain(|_, t| now - *t < every);
    }
}

/// `example.com:8080` -> `example.com` (bracketed IPv6 hosts are left alone
/// and never match a domain).
fn host_name(host: &str) -> &str {
    match host.rsplit_once(':') {
        Some((h, port)) if !h.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => host,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(lists: &[(&str, &str)]) -> IntelSet {
        let mut s = IntelSet::default();
        for (name, text) in lists {
            s.add_list(ListInfo { name: name.to_string(), severity: Severity::High, ..Default::default() }, text);
        }
        s
    }

    #[test]
    fn recognises_each_kind_and_skips_the_rest() {
        let s = set(&[(
            "mixed",
            "# Feodo Tracker style\n\
             203.0.113.7\n\
             198.51.100.0/24 ; SBL123\n\
             2001:db8:bad::/48\n\
             0.0.0.0 evil.example # hosts file\n\
             Bad-Domain.Example.\n\
             t13d1516h2_8daaf6152771_02713d6af862\n\
             \n\
             http://203.0.113.9/payload.exe\n\
             0.0.0.0/0\n\
             localhost\n\
             127.0.0.1\n\
             127.0.0.1 localhost\n",
        )]);
        let l = &s.lists()[0];
        assert_eq!((l.addresses, l.networks, l.domains, l.ja4, l.skipped), (1, 2, 2, 1, 5));
        assert_eq!(s.lookup("203.0.113.7").unwrap().kind, "address");
        let h = s.lookup("198.51.100.200").unwrap();
        assert_eq!((h.kind, h.indicator.as_str()), ("network", "198.51.100.0/24"));
        assert_eq!(s.lookup("2001:db8:bad:1::5").unwrap().indicator, "2001:db8:bad::/48");
        assert!(s.lookup("198.51.101.1").is_none());
        assert_eq!(s.lookup("T13D1516H2_8daaf6152771_02713d6af862").unwrap().kind, "ja4");
    }

    #[test]
    fn domains_match_subdomains_not_lookalikes() {
        let s = set(&[("d", "evil.example\nbad-domain.example\n")]);
        assert_eq!(s.domain("evil.example").unwrap().indicator, "evil.example");
        assert_eq!(s.domain("Cdn.Login.EVIL.example.").unwrap().indicator, "evil.example");
        assert!(s.domain("notevil.example").is_none());
        assert!(s.domain("evil.example.com").is_none());
        assert!(s.domain("example").is_none());
    }

    #[test]
    fn longest_network_and_first_list_win() {
        let s = set(&[("wide", "10.0.0.0/8\n203.0.113.0/24\n"), ("narrow", "203.0.113.128/25\n203.0.113.0/24\n")]);
        let h = s.ip("203.0.113.200".parse().unwrap()).unwrap();
        assert_eq!((s.lists()[h.list].name.as_str(), h.indicator.as_str()), ("narrow", "203.0.113.128/25"));
        let h = s.ip("203.0.113.1".parse().unwrap()).unwrap();
        assert_eq!(s.lists()[h.list].name, "wide");
    }

    #[test]
    fn config_mistakes_are_reported() {
        let list = |path: Option<&str>, url: Option<&str>| IntelListConfig {
            name: "x".into(),
            path: path.map(PathBuf::from),
            url: url.map(String::from),
            severity: Severity::High,
        };
        let cfg = |lists| IntelConfig { lists, ..Default::default() };
        assert!(validate(&cfg(vec![list(Some("a.txt"), None)])).is_ok());
        assert!(validate(&cfg(vec![list(None, Some("https://example.com/l.txt"))])).is_ok());
        for bad in [
            vec![list(None, Some("http://example.com/l.txt"))],
            vec![list(Some("a"), Some("https://example.com/l.txt"))],
            vec![list(None, None)],
            vec![list(Some("a"), None), list(Some("b"), None)],
        ] {
            assert!(validate(&cfg(bad)).is_err());
        }
        let c = IntelConfig { cache_dir: "c".into(), ..Default::default() };
        let mut odd = list(None, Some("https://x"));
        odd.name = "../../etc/passwd".into();
        assert_eq!(cache_path(&c, &odd), PathBuf::from("c/_.._etc_passwd.txt"));
    }

    #[test]
    fn detector_matches_tls_http_and_suppresses_repeats() {
        use crate::behavior::testutil::tcp;
        let hello = ids_net::tls::build_client_hello(Some("login.evil.example"), &[b"h2"], 0);
        let ids_net::tls::Parsed::Hello(h) = ids_net::tls::parse_client_hello(&hello) else { panic!() };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("l.txt");
        std::fs::write(
            &path,
            format!(
                "evil.example
{}
",
                h.ja4
            ),
        )
        .unwrap();
        let cfg = IntelConfig {
            lists: vec![IntelListConfig { name: "t".into(), path: Some(path), url: None, severity: Severity::Medium }],
            ..Default::default()
        };
        let mut det = IntelDetector::new(&cfg, &BTreeMap::new()).unwrap();
        let old = FlowUpdate { is_new: false, to_server: true, stream_start: None };
        let tls_at = |t: f64| {
            let mut p = tcp("192.168.1.5", 50000, "203.0.113.9", 443, 0x18, t);
            p.app = AppLayer::Tls(h.clone());
            p
        };
        let mut out = Vec::new();
        det.on_packet(&tls_at(0.0), &old, &mut out);
        let got: Vec<_> =
            out.iter().map(|a| (a.rule_id.as_str(), a.details["intel"]["field"].as_str().unwrap())).collect();
        assert_eq!(got, [("INTEL-JA4", "tls.ja4"), ("INTEL-DOMAIN", "tls.sni")]);
        assert_eq!(out[1].severity, Severity::Medium);
        assert_eq!(out[1].tags, ["intel", "t"]);
        // Suppressed for an hour per host and indicator.
        det.on_packet(&tls_at(600.0), &old, &mut out);
        assert_eq!(out.len(), 2);
        det.gc(3700.0);
        det.on_packet(&tls_at(3700.0), &old, &mut out);
        assert_eq!(out.len(), 4);

        let mut http = tcp("192.168.1.6", 50001, "203.0.113.9", 8080, 0x18, 3800.0);
        http.app = AppLayer::Http(ids_net::http::HttpRequest {
            method: "GET".into(),
            uri: "/".into(),
            version: "HTTP/1.1".into(),
            host: Some("EVIL.example:8080".into()),
            user_agent: None,
            headers: vec![],
        });
        det.on_packet(&http, &old, &mut out);
        assert_eq!(out.last().unwrap().details["intel"]["field"], "http.host");

        // A refreshed set replaces the old one at the next gc.
        let mut next = IntelSet::default();
        next.add_list(ListInfo { name: "n".into(), ..Default::default() }, "203.0.113.9\n");
        det.feed().publish(next);
        det.gc(3900.0);
        let new = FlowUpdate { is_new: true, to_server: true, stream_start: None };
        let before = out.len();
        det.on_packet(&tcp("192.168.1.7", 50002, "203.0.113.9", 22, 0x02, 3900.0), &new, &mut out);
        assert_eq!(out.len(), before + 1);
        assert_eq!(out.last().unwrap().rule_id, "INTEL-IP");
        assert_eq!(out.last().unwrap().tags, ["intel", "n"]);
    }

    #[test]
    fn local_scope_addresses_never_match() {
        for ip in [
            "0.0.0.0",
            "10.1.2.3",
            "169.254.1.1",
            "100.100.1.1",
            "224.0.0.251",
            "255.255.255.255",
            "fe80::1",
            "fd00::1",
        ] {
            assert!(is_local_scope(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "100.128.0.1", "203.0.113.9", "2001:db8::1"] {
            assert!(!is_local_scope(ip.parse().unwrap()), "{ip}");
        }
        assert_eq!(printable("410 Gone\x1b[31m: \u{7}key"), "410 Gone[31m: key");
    }

    #[test]
    fn hosts_ports_are_dropped() {
        assert_eq!(host_name("evil.example:8080"), "evil.example");
        assert_eq!(host_name("evil.example"), "evil.example");
        assert_eq!(host_name("[2001:db8::1]:80"), "[2001:db8::1]:80");
    }
}
