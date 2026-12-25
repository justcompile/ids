//! Signature rules.
//!
//! Rules are YAML documents: either a list of rules or a mapping with a
//! `rules:` key. Each rule has exactly one of a `network:` or `host:` match
//! section. See `rules/*.yaml` in the repository for documented examples.
//!
//! ```yaml
//! - id: NET-1010
//!   title: SQL injection attempt in HTTP request
//!   severity: high
//!   tags: [web, sqli, T1190]
//!   network:
//!     proto: tcp
//!     dst_ip: $HOME_NET
//!     http:
//!       uri: '(?i)union(\s|%20|\+)+select'
//!   threshold: { count: 1, seconds: 60, track: by_src, type: limit }
//! ```
//!
//! A `tls:` section matches the ClientHello of TLS connections on any TCP
//! port and of QUIC connections on any UDP port: `sni`, `ja4` and `alpn`,
//! each a regex. QUIC fingerprints start with `q`, TLS-over-TCP ones with `t`.

pub mod addr;
mod content;
mod threshold;

pub use addr::{IpList, PortList};
pub use threshold::{ThresholdTracker, Track};

use anyhow::{bail, Context};
use content::Content;
use ids_core::util::printable_excerpt;
use ids_core::{Alert, AlertSource, DetectionKind, HostEvent, HostEventKind, Severity};
use ids_net::stream::Join;
use ids_net::{AppLayer, Packet, TcpFlags, Transport};
use regex::Regex;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

// --------------------------------------------------------------- definitions

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDef {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub severity: Severity,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub network: Option<NetMatchDef>,
    #[serde(default)]
    pub host: Option<HostMatchDef>,
    #[serde(default)]
    pub threshold: Option<threshold::ThresholdDef>,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct NetMatchDef {
    /// tcp | udp | icmp | ip/any
    #[serde(default)]
    pub proto: Option<String>,
    #[serde(default)]
    pub src_ip: Option<yaml_serde::Value>,
    #[serde(default)]
    pub dst_ip: Option<yaml_serde::Value>,
    #[serde(default)]
    pub src_port: Option<yaml_serde::Value>,
    #[serde(default)]
    pub dst_port: Option<yaml_serde::Value>,
    /// Matches if either side's port matches.
    #[serde(default)]
    pub port: Option<yaml_serde::Value>,
    /// TCP flags: letters FSRPAUEC, `0` for none; suffix `+` = at least
    /// these, `*` = any of these; otherwise exact (ECE/CWR ignored unless listed).
    #[serde(default)]
    pub flags: Option<String>,
    /// Byte strings that must all appear in the payload. `|0d 0a|` = hex bytes.
    #[serde(default)]
    pub content: Option<yaml_serde::Value>,
    #[serde(default)]
    pub nocase: bool,
    /// Regex over the raw payload bytes.
    #[serde(default)]
    pub regex: Option<String>,
    #[serde(default)]
    pub min_payload: Option<usize>,
    #[serde(default)]
    pub max_payload: Option<usize>,
    #[serde(default)]
    pub http: Option<HttpMatchDef>,
    #[serde(default)]
    pub dns: Option<DnsMatchDef>,
    #[serde(default)]
    pub tls: Option<TlsMatchDef>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct HttpMatchDef {
    /// Method(s), case-insensitive exact match.
    #[serde(default)]
    pub method: Option<yaml_serde::Value>,
    /// Regexes over the respective fields.
    #[serde(default)]
    pub uri: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
    /// Regex matched against every header line ("Name: value").
    #[serde(default)]
    pub header: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DnsMatchDef {
    /// Regex over the (lower-cased) query name.
    #[serde(default)]
    pub query: Option<String>,
    /// Query type name(s) or number(s), e.g. TXT, ANY, AXFR.
    #[serde(default)]
    pub qtype: Option<yaml_serde::Value>,
}

/// Matches a TLS ClientHello. All fields are regexes.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct TlsMatchDef {
    /// Requested server name (lower-cased); a hello without SNI never matches.
    #[serde(default)]
    pub sni: Option<String>,
    /// JA4 fingerprint, e.g. `'^t13d1516h2_8daaf6152771_'` or `'^t..i'` (no SNI).
    #[serde(default)]
    pub ja4: Option<String>,
    /// Any offered ALPN value, e.g. `'^h2$'`.
    #[serde(default)]
    pub alpn: Option<String>,
    /// Whether the ClientHello offers Encrypted Client Hello (see
    /// `ClientHello::ech`: Chrome sends a decoy one on most connections).
    #[serde(default)]
    pub ech: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostMatchDef {
    pub event: HostEventKind,
    /// Field name → regex; all must match.
    #[serde(rename = "match", default)]
    pub matches: BTreeMap<String, String>,
    /// Field name → regex; any match suppresses the rule.
    #[serde(default)]
    pub exclude: BTreeMap<String, String>,
}

/// Flattens a YAML scalar / list (strings or integers) into strings.
fn value_list(v: &yaml_serde::Value, what: &str) -> anyhow::Result<Vec<String>> {
    use yaml_serde::Value;
    Ok(match v {
        Value::Null => vec![],
        Value::String(s) => vec![s.clone()],
        Value::Number(n) => vec![n.to_string()],
        Value::Bool(b) => vec![b.to_string()],
        Value::Sequence(seq) => {
            let mut out = Vec::new();
            for item in seq {
                out.extend(value_list(item, what)?);
            }
            out
        }
        _ => bail!("{what}: expected a string, number or list"),
    })
}

// ---------------------------------------------------------------- compiled

#[derive(Debug, Clone)]
pub struct RuleMeta {
    pub id: String,
    pub title: String,
    pub description: Option<String>,
    pub severity: Severity,
    pub tags: Vec<String>,
    pub threshold: Option<threshold::Threshold>,
}

#[derive(Debug, Clone, Copy)]
enum FlagMode {
    Exact,
    All,
    Any,
}

#[derive(Debug, Clone)]
struct FlagMatch {
    bits: u8,
    mode: FlagMode,
}

impl FlagMatch {
    fn parse(s: &str) -> anyhow::Result<FlagMatch> {
        let s = s.trim();
        let (body, mode) = if let Some(b) = s.strip_suffix('+') {
            (b, FlagMode::All)
        } else if let Some(b) = s.strip_suffix('*') {
            (b, FlagMode::Any)
        } else {
            (s, FlagMode::Exact)
        };
        let mut bits = 0u8;
        for c in body.chars() {
            if c == '0' {
                continue;
            }
            bits |= TcpFlags::from_letter(c).with_context(|| format!("unknown TCP flag '{c}'"))?;
        }
        Ok(FlagMatch { bits, mode })
    }

    fn matches(&self, f: TcpFlags) -> bool {
        match self.mode {
            FlagMode::Exact => {
                let mask = 0x3F | (self.bits & 0xC0);
                f.0 & mask == self.bits
            }
            FlagMode::All => f.0 & self.bits == self.bits,
            FlagMode::Any => f.0 & self.bits != 0,
        }
    }
}

#[derive(Debug, Clone)]
struct HttpMatch {
    methods: Vec<String>,
    uri: Option<Regex>,
    host: Option<Regex>,
    user_agent: Option<Regex>,
    header: Option<Regex>,
}

#[derive(Debug, Clone)]
struct DnsMatch {
    query: Option<Regex>,
    qtypes: Vec<u16>,
}

#[derive(Debug, Clone)]
struct TlsMatch {
    sni: Option<Regex>,
    ja4: Option<Regex>,
    alpn: Option<Regex>,
    ech: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct NetRule {
    pub meta: RuleMeta,
    proto: Option<Transport>,
    src_ip: IpList,
    dst_ip: IpList,
    src_port: PortList,
    dst_port: PortList,
    either_port: PortList,
    flags: Option<FlagMatch>,
    contents: Vec<Content>,
    nocase: bool,
    regex: Option<regex::bytes::Regex>,
    min_payload: Option<usize>,
    max_payload: Option<usize>,
    http: Option<HttpMatch>,
    dns: Option<DnsMatch>,
    tls: Option<TlsMatch>,
}

#[derive(Debug, Clone)]
pub struct HostRule {
    pub meta: RuleMeta,
    event: HostEventKind,
    matches: Vec<(String, Regex)>,
    exclude: Vec<(String, Regex)>,
}

/// A compiled, immutable set of rules.
#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    pub net: Vec<NetRule>,
    pub host: Vec<HostRule>,
    /// Rules present but `enabled: false`.
    pub disabled: usize,
    pub sources: Vec<PathBuf>,
}

fn compile_regex(pattern: &str, what: &str) -> anyhow::Result<Regex> {
    Regex::new(pattern).with_context(|| format!("{what}: invalid regex"))
}

impl RuleSet {
    /// The threshold of every loaded rule that has one, by rule id.
    pub(crate) fn thresholds(&self) -> HashMap<&str, &threshold::Threshold> {
        let metas = self.net.iter().map(|r| &r.meta).chain(self.host.iter().map(|r| &r.meta));
        metas.filter_map(|m| Some((m.id.as_str(), m.threshold.as_ref()?))).collect()
    }

    pub fn len(&self) -> usize {
        self.net.len() + self.host.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Parses rules from YAML text. `origin` is used in error messages.
    pub fn add_yaml(&mut self, text: &str, origin: &str, vars: &BTreeMap<String, String>) -> anyhow::Result<()> {
        let doc: yaml_serde::Value = yaml_serde::from_str(text).with_context(|| format!("{origin}: invalid YAML"))?;
        let items = match doc {
            yaml_serde::Value::Null => return Ok(()),
            yaml_serde::Value::Sequence(s) => s,
            yaml_serde::Value::Mapping(mut m) => match m.remove("rules") {
                Some(yaml_serde::Value::Sequence(s)) => s,
                Some(yaml_serde::Value::Null) | None => return Ok(()),
                _ => bail!("{origin}: 'rules' must be a list"),
            },
            _ => bail!("{origin}: expected a list of rules"),
        };
        let mut seen: HashSet<String> =
            self.net.iter().map(|r| r.meta.id.clone()).chain(self.host.iter().map(|r| r.meta.id.clone())).collect();
        for (i, item) in items.into_iter().enumerate() {
            let hint =
                item.get("id").and_then(|v| v.as_str()).map(str::to_string).unwrap_or_else(|| format!("#{}", i + 1));
            let def: RuleDef = yaml_serde::from_value(item).with_context(|| format!("{origin}: rule {hint}"))?;
            if !seen.insert(def.id.clone()) {
                bail!("{origin}: duplicate rule id {}", def.id);
            }
            if !def.enabled {
                self.disabled += 1;
                continue;
            }
            self.compile(def, vars).with_context(|| format!("{origin}: rule {hint}"))?;
        }
        Ok(())
    }

    fn compile(&mut self, def: RuleDef, vars: &BTreeMap<String, String>) -> anyhow::Result<()> {
        let threshold = def.threshold.map(|t| t.compile()).transpose()?;
        let meta = RuleMeta {
            id: def.id,
            title: def.title,
            description: def.description,
            severity: def.severity,
            tags: def.tags,
            threshold,
        };
        match (def.network, def.host) {
            (Some(n), None) => self.net.push(compile_net(meta, n, vars)?),
            (None, Some(h)) => self.host.push(compile_host(meta, h)?),
            (Some(_), Some(_)) => bail!("a rule cannot have both 'network' and 'host' sections"),
            (None, None) => bail!("a rule needs a 'network' or 'host' section"),
        }
        Ok(())
    }
}

fn compile_net(meta: RuleMeta, n: NetMatchDef, vars: &BTreeMap<String, String>) -> anyhow::Result<NetRule> {
    let proto = match n.proto.as_deref().map(str::to_ascii_lowercase).as_deref() {
        None | Some("any") | Some("ip") => None,
        Some("tcp") => Some(Transport::Tcp),
        Some("udp") => Some(Transport::Udp),
        Some("icmp") => Some(Transport::Icmp),
        Some(other) => bail!("unknown proto '{other}' (tcp, udp, icmp, ip)"),
    };
    let ips = |v: &Option<yaml_serde::Value>, what: &str| -> anyhow::Result<IpList> {
        match v {
            Some(v) => IpList::parse(&value_list(v, what)?, vars).with_context(|| what.to_string()),
            None => Ok(IpList::any()),
        }
    };
    let ports = |v: &Option<yaml_serde::Value>, what: &str| -> anyhow::Result<PortList> {
        match v {
            Some(v) => PortList::parse(&value_list(v, what)?).with_context(|| what.to_string()),
            None => Ok(PortList::default()),
        }
    };
    let flags = n.flags.as_deref().map(FlagMatch::parse).transpose()?;
    if flags.is_some() && proto != Some(Transport::Tcp) {
        bail!("'flags' requires proto: tcp");
    }
    let contents = match &n.content {
        Some(v) => {
            value_list(v, "content")?.iter().map(|c| Content::parse(c, n.nocase)).collect::<anyhow::Result<Vec<_>>>()?
        }
        None => vec![],
    };
    let regex = n.regex.as_deref().map(|r| regex::bytes::Regex::new(r).context("regex: invalid")).transpose()?;
    let http = n
        .http
        .map(|h| -> anyhow::Result<HttpMatch> {
            Ok(HttpMatch {
                methods: match &h.method {
                    Some(v) => value_list(v, "http.method")?.into_iter().map(|m| m.to_ascii_uppercase()).collect(),
                    None => vec![],
                },
                uri: h.uri.as_deref().map(|r| compile_regex(r, "http.uri")).transpose()?,
                host: h.host.as_deref().map(|r| compile_regex(r, "http.host")).transpose()?,
                user_agent: h.user_agent.as_deref().map(|r| compile_regex(r, "http.user_agent")).transpose()?,
                header: h.header.as_deref().map(|r| compile_regex(r, "http.header")).transpose()?,
            })
        })
        .transpose()?;
    let dns = n
        .dns
        .map(|d| -> anyhow::Result<DnsMatch> {
            let qtypes = match &d.qtype {
                Some(v) => value_list(v, "dns.qtype")?
                    .iter()
                    .map(|t| ids_net::dns::qtype_from_name(t).with_context(|| format!("dns.qtype: unknown type '{t}'")))
                    .collect::<anyhow::Result<Vec<_>>>()?,
                None => vec![],
            };
            Ok(DnsMatch { query: d.query.as_deref().map(|r| compile_regex(r, "dns.query")).transpose()?, qtypes })
        })
        .transpose()?;
    let tls = n
        .tls
        .map(|t| -> anyhow::Result<TlsMatch> {
            Ok(TlsMatch {
                sni: t.sni.as_deref().map(|r| compile_regex(r, "tls.sni")).transpose()?,
                ja4: t.ja4.as_deref().map(|r| compile_regex(r, "tls.ja4")).transpose()?,
                alpn: t.alpn.as_deref().map(|r| compile_regex(r, "tls.alpn")).transpose()?,
                ech: t.ech,
            })
        })
        .transpose()?;
    if http.is_some() && proto.is_some_and(|p| p != Transport::Tcp) {
        bail!("'http' requires proto: tcp");
    }
    if tls.is_some() && proto.is_some_and(|p| p != Transport::Tcp && p != Transport::Udp) {
        bail!("'tls' requires proto: tcp (TLS) or udp (QUIC)");
    }
    Ok(NetRule {
        meta,
        proto,
        src_ip: ips(&n.src_ip, "src_ip")?,
        dst_ip: ips(&n.dst_ip, "dst_ip")?,
        src_port: ports(&n.src_port, "src_port")?,
        dst_port: ports(&n.dst_port, "dst_port")?,
        either_port: ports(&n.port, "port")?,
        flags,
        contents,
        nocase: n.nocase,
        regex,
        min_payload: n.min_payload,
        max_payload: n.max_payload,
        http,
        dns,
        tls,
    })
}

fn compile_host(meta: RuleMeta, h: HostMatchDef) -> anyhow::Result<HostRule> {
    let valid = HostEvent::field_names(h.event);
    let compile_map = |m: &BTreeMap<String, String>, what: &str| -> anyhow::Result<Vec<(String, Regex)>> {
        m.iter()
            .map(|(field, re)| {
                if !valid.contains(&field.as_str()) {
                    bail!("{what}: '{field}' is not a field of {:?} events (valid: {})", h.event, valid.join(", "));
                }
                Ok((field.clone(), compile_regex(re, &format!("{what}.{field}"))?))
            })
            .collect()
    };
    let matches = compile_map(&h.matches, "match")?;
    let exclude = compile_map(&h.exclude, "exclude")?;
    if matches.is_empty() {
        bail!("host rule needs at least one 'match' field");
    }
    Ok(HostRule { meta, event: h.event, matches, exclude })
}

// ---------------------------------------------------------------- matching

/// Per-packet lazily computed data shared by all rules.
pub struct PacketCtx<'a> {
    pub pkt: &'a Packet,
    lower: Option<Vec<u8>>,
}

impl<'a> PacketCtx<'a> {
    pub fn new(pkt: &'a Packet) -> Self {
        PacketCtx { pkt, lower: None }
    }

    fn lower_payload(&mut self) -> &[u8] {
        let pkt = self.pkt;
        self.lower.get_or_insert_with(|| pkt.payload.to_ascii_lowercase())
    }
}

/// The bytes around a join, shared by all rules.
pub struct JoinCtx<'a> {
    join: &'a Join,
    lower: Option<Vec<u8>>,
}

impl<'a> JoinCtx<'a> {
    pub fn new(join: &'a Join) -> Self {
        JoinCtx { join, lower: None }
    }

    fn bytes(&mut self, nocase: bool) -> &[u8] {
        if !nocase {
            return &self.join.data;
        }
        self.lower.get_or_insert_with(|| self.join.data.to_ascii_lowercase())
    }
}

impl NetRule {
    /// Everything but the payload and what is parsed from it.
    #[inline(always)] // once per rule and packet
    fn header_matches(&self, p: &Packet) -> bool {
        if let Some(proto) = self.proto {
            if p.transport != proto {
                return false;
            }
        }
        let has_ports = matches!(p.transport, Transport::Tcp | Transport::Udp);
        if !self.src_port.is_any() && !(has_ports && self.src_port.contains(p.src_port)) {
            return false;
        }
        if !self.dst_port.is_any() && !(has_ports && self.dst_port.contains(p.dst_port)) {
            return false;
        }
        if !self.either_port.is_any()
            && !(has_ports && (self.either_port.contains(p.src_port) || self.either_port.contains(p.dst_port)))
        {
            return false;
        }
        if !self.src_ip.contains(p.src_ip) || !self.dst_ip.contains(p.dst_ip) {
            return false;
        }
        if let Some(f) = &self.flags {
            if !f.matches(p.tcp_flags) {
                return false;
            }
        }
        true
    }

    #[inline(always)]
    fn size_matches(&self, len: usize) -> bool {
        self.min_payload.is_none_or(|m| len >= m) && self.max_payload.is_none_or(|m| len <= m)
    }

    /// Whether the rule searches the payload itself, so that a match can be
    /// split over TCP segments.
    pub fn searches_stream(&self) -> bool {
        self.searches_payload()
            && self.proto.is_none_or(|p| p == Transport::Tcp)
            && self.http.is_none()
            && self.dns.is_none()
            && self.tls.is_none()
    }

    /// Whether the rule needs HTTP, so that it applies to requests collected
    /// from several segments.
    pub fn inspects_requests(&self) -> bool {
        self.http.is_some()
    }

    /// Whether the rule also searches the raw payload.
    pub fn searches_payload(&self) -> bool {
        !self.contents.is_empty() || self.regex.is_some()
    }

    /// Whether a segment completes a match that began in earlier ones. `p` is
    /// the packet that brought the segment, or that filled the gap before it.
    ///
    /// Each match is reported once. The segment was checked on its own when it
    /// arrived, and the stream before it at the previous join.
    pub fn matches_join(&self, p: &Packet, cx: &mut JoinCtx<'_>) -> bool {
        if !self.searches_stream() || !self.header_matches(p) {
            return false;
        }
        let j = cx.join;
        let all = 0..j.data.len();
        self.searches(cx, all.clone(), j.from, j.before + j.added)
            && !self.searches(cx, j.at..all.end, 0, j.added)
            && (!self.searches(cx, 0..j.at, j.from, j.before) || self.new_match_across(cx))
    }

    /// Matches part of a join, as a payload of `len` bytes, from offset `from`.
    fn searches(&self, cx: &mut JoinCtx<'_>, part: std::ops::Range<usize>, from: usize, len: usize) -> bool {
        self.size_matches(len)
            && self.contents.iter().all(|c| c.find(&cx.bytes(self.nocase)[part.clone()][from..]))
            && self.regex.as_ref().is_none_or(|r| r.is_match_at(&cx.join.data[part], from))
    }

    /// For a stream that matched before: is there another match, across the
    /// join? A match that only grew longer (`.*`) is not another one.
    fn new_match_across(&self, cx: &mut JoinCtx<'_>) -> bool {
        let Join { from, at, .. } = *cx.join;
        let hay = cx.bytes(self.nocase);
        if self.contents.iter().any(|c| c.find_across(&hay[from..], at - from)) {
            return true;
        }
        let Some(r) = &self.regex else { return false };
        let data = &cx.join.data;
        let mut pos = from;
        while let Some(m) = r.find_at(data, pos).filter(|m| m.start() < at) {
            if m.end() > at && r.find_at(&data[..at], m.start()).is_none_or(|old| old.start() != m.start()) {
                return true;
            }
            pos = m.end().max(m.start() + 1);
        }
        false
    }

    pub fn matches(&self, cx: &mut PacketCtx<'_>) -> bool {
        let p = cx.pkt;
        if !self.header_matches(p) || !self.size_matches(p.payload_len()) {
            return false;
        }
        if let Some(h) = &self.http {
            let Some(req) = p.http() else { return false };
            if !h.methods.is_empty() && !h.methods.iter().any(|m| m.eq_ignore_ascii_case(&req.method)) {
                return false;
            }
            if h.uri.as_ref().is_some_and(|r| !r.is_match(&req.uri)) {
                return false;
            }
            if let Some(r) = &h.host {
                if !req.host.as_deref().is_some_and(|v| r.is_match(v)) {
                    return false;
                }
            }
            if let Some(r) = &h.user_agent {
                if !req.user_agent.as_deref().is_some_and(|v| r.is_match(v)) {
                    return false;
                }
            }
            if let Some(r) = &h.header {
                if !req.headers.iter().any(|(k, v)| r.is_match(&format!("{k}: {v}"))) {
                    return false;
                }
            }
        }
        if let Some(d) = &self.dns {
            let Some(msg) = p.dns() else { return false };
            if msg.is_response {
                return false;
            }
            let ok = msg.questions.iter().any(|q| {
                (d.qtypes.is_empty() || d.qtypes.contains(&q.qtype))
                    && d.query.as_ref().is_none_or(|r| r.is_match(&q.name))
            });
            if !ok {
                return false;
            }
        }
        if let Some(t) = &self.tls {
            let Some(h) = p.tls() else { return false };
            if let Some(r) = &t.sni {
                if !h.sni.as_deref().is_some_and(|s| r.is_match(s)) {
                    return false;
                }
            }
            if t.ja4.as_ref().is_some_and(|r| !r.is_match(&h.ja4)) {
                return false;
            }
            if t.alpn.as_ref().is_some_and(|r| !h.alpn.iter().any(|a| r.is_match(a))) {
                return false;
            }
            if t.ech.is_some_and(|e| e != h.ech) {
                return false;
            }
        }
        if !self.contents.is_empty() {
            if p.payload.is_empty() {
                return false;
            }
            let hay: &[u8] = if self.nocase { cx.lower_payload() } else { &cx.pkt.payload };
            if !self.contents.iter().all(|c| c.find(hay)) {
                return false;
            }
        }
        if let Some(r) = &self.regex {
            if !r.is_match(&cx.pkt.payload) {
                return false;
            }
        }
        true
    }

    /// The alert for [`matches_join`](Self::matches_join), quoting the bytes
    /// around the join.
    pub fn join_alert(&self, p: &Packet, join: &Join) -> Alert {
        const BEFORE: usize = 100;
        let start = join.from.max(join.at.saturating_sub(BEFORE));
        let around = Packet { payload: join.data[start..].to_vec(), app: AppLayer::None, ..p.clone() };
        self.alert(&around).detail("payload_len", p.payload_len()).detail("reassembled", true)
    }

    pub fn alert(&self, p: &Packet) -> Alert {
        let (sp, dp) = p.ports();
        let mut a = Alert::new(
            AlertSource::Network,
            DetectionKind::Signature,
            self.meta.severity,
            &self.meta.id,
            &self.meta.title,
        )
        .at(p.ts)
        .src(p.src_ip, sp)
        .dst(p.dst_ip, dp)
        .proto(p.transport.name())
        .tags(self.meta.tags.iter().cloned());
        if let Some(d) = &self.meta.description {
            a = a.description(d.clone());
        }
        if p.is_tcp() {
            a = a.detail("tcp_flags", p.tcp_flags.letters());
        }
        if let Some(h) = p.http() {
            a = a.detail(
                "http",
                serde_json::json!({ "method": h.method, "uri": h.uri, "host": h.host, "user_agent": h.user_agent }),
            );
        }
        if let Some(q) = p.dns().and_then(|d| d.first_query()) {
            a = a.detail("dns", serde_json::json!({ "query": q.name, "qtype": ids_net::dns::qtype_name(q.qtype) }));
        }
        if let Some(t) = p.tls() {
            a = a.detail(
                "tls",
                serde_json::json!({ "sni": t.sni, "ja4": t.ja4, "alpn": t.alpn, "version": t.version_name(), "ech": t.ech }),
            );
        }
        if !p.payload.is_empty() {
            a = a.detail("payload_len", p.payload_len()).detail("payload_excerpt", printable_excerpt(&p.payload, 200));
        }
        a
    }
}

impl HostRule {
    pub fn matches(&self, ev: &HostEvent) -> bool {
        if ev.kind() != self.event {
            return false;
        }
        let all = self.matches.iter().all(|(f, r)| ev.field(f).is_some_and(|v| r.is_match(&v)));
        all && !self.exclude.iter().any(|(f, r)| ev.field(f).is_some_and(|v| r.is_match(&v)))
    }

    pub fn alert(&self, ev: &HostEvent) -> Alert {
        let mut a = Alert::new(
            AlertSource::Host,
            DetectionKind::Signature,
            self.meta.severity,
            &self.meta.id,
            &self.meta.title,
        )
        .at(ev.ts())
        .tags(self.meta.tags.iter().cloned())
        .detail("event", ev);
        if let Some(d) = &self.meta.description {
            a = a.description(d.clone());
        }
        if let HostEvent::Auth { src_ip: Some(ip), .. } = ev {
            a = a.src(*ip, None);
        }
        a
    }
}

// ----------------------------------------------------------------- loading

/// Loads rules from files and directories (`*.yaml`/`*.yml`, recursively,
/// in sorted order).
pub fn load_rules(paths: &[PathBuf], vars: &BTreeMap<String, String>) -> anyhow::Result<RuleSet> {
    let mut set = RuleSet::default();
    for path in paths {
        let files = rule_files(path)?;
        if files.is_empty() {
            tracing::warn!("no rule files found in {}", path.display());
        }
        for f in files {
            let text = std::fs::read_to_string(&f).with_context(|| format!("reading {}", f.display()))?;
            set.add_yaml(&text, &f.display().to_string(), vars)?;
            set.sources.push(f);
        }
    }
    Ok(set)
}

fn rule_files(path: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let meta = std::fs::metadata(path).with_context(|| format!("rules path {}", path.display()))?;
    if meta.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    let mut out = Vec::new();
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))? {
            let p = entry?.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|e| e == "yaml" || e == "yml") {
                out.push(p);
            }
        }
    }
    out.sort();
    Ok(out)
}

#[cfg(test)]
mod tests;
