//! IP and port list matching with Snort-style variables and negation.
//!
//! IP specs: `any`, `10.0.0.5`, `10.0.0.0/8`, `!192.168.1.0/24`, `$HOME_NET`,
//! `!$HOME_NET`, comma-separated or as a YAML list.
//! Port specs: `any`, `80`, `80,443`, `1000:2000` / `1000-2000`, `!22`.

use anyhow::{bail, Context};
use ipnet::IpNet;
use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Debug, Clone, Default)]
pub struct IpList {
    pos: Vec<IpNet>,
    neg: Vec<IpNet>,
}

impl IpList {
    pub fn any() -> Self {
        IpList::default()
    }

    pub fn is_any(&self) -> bool {
        self.pos.is_empty() && self.neg.is_empty()
    }

    pub fn parse(items: &[String], vars: &BTreeMap<String, String>) -> anyhow::Result<IpList> {
        let mut list = IpList::default();
        for item in items {
            for tok in item.split(',') {
                expand(tok.trim(), false, vars, &mut list, 0)?;
            }
        }
        Ok(list)
    }

    pub fn parse_str(spec: &str, vars: &BTreeMap<String, String>) -> anyhow::Result<IpList> {
        IpList::parse(&[spec.to_string()], vars)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        (self.pos.is_empty() || self.pos.iter().any(|n| n.contains(&ip))) && !self.neg.iter().any(|n| n.contains(&ip))
    }
}

/// IPv4-mapped IPv6 addresses are matched as IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

fn expand(
    tok: &str,
    negated: bool,
    vars: &BTreeMap<String, String>,
    out: &mut IpList,
    depth: u8,
) -> anyhow::Result<()> {
    if depth > 8 {
        bail!("variable expansion too deep (cycle?)");
    }
    let tok = tok.trim().trim_start_matches('[').trim_end_matches(']').trim();
    if tok.is_empty() || tok.eq_ignore_ascii_case("any") {
        if negated {
            bail!("'!any' matches nothing");
        }
        return Ok(());
    }
    if let Some(rest) = tok.strip_prefix('!') {
        return expand(rest, !negated, vars, out, depth);
    }
    if let Some(name) = tok.strip_prefix('$') {
        let value = vars.get(name).with_context(|| format!("undefined variable ${name}"))?;
        for part in value.split(',') {
            expand(part, negated, vars, out, depth + 1)?;
        }
        return Ok(());
    }
    let net: IpNet = match tok.parse::<IpNet>() {
        Ok(n) => n,
        Err(_) => IpNet::from(tok.parse::<IpAddr>().with_context(|| format!("invalid IP or CIDR '{tok}'"))?),
    };
    if negated {
        out.neg.push(net)
    } else {
        out.pos.push(net)
    }
    Ok(())
}

#[derive(Debug, Clone, Default)]
pub struct PortList {
    pos: Vec<(u16, u16)>,
    neg: Vec<(u16, u16)>,
}

impl PortList {
    pub fn is_any(&self) -> bool {
        self.pos.is_empty() && self.neg.is_empty()
    }

    pub fn parse(items: &[String]) -> anyhow::Result<PortList> {
        let mut list = PortList::default();
        for item in items {
            for tok in item.split(',') {
                let tok = tok.trim().trim_start_matches('[').trim_end_matches(']').trim();
                if tok.is_empty() || tok.eq_ignore_ascii_case("any") {
                    continue;
                }
                let (neg, tok) = match tok.strip_prefix('!') {
                    Some(r) => (true, r.trim()),
                    None => (false, tok),
                };
                let range = match tok.split_once([':', '-']) {
                    Some((a, b)) => {
                        let lo = if a.is_empty() {
                            0
                        } else {
                            a.trim().parse().with_context(|| format!("bad port '{a}'"))?
                        };
                        let hi = if b.is_empty() {
                            65535
                        } else {
                            b.trim().parse().with_context(|| format!("bad port '{b}'"))?
                        };
                        if lo > hi {
                            bail!("empty port range '{tok}'");
                        }
                        (lo, hi)
                    }
                    None => {
                        let p = tok.parse().with_context(|| format!("bad port '{tok}'"))?;
                        (p, p)
                    }
                };
                if neg {
                    list.neg.push(range)
                } else {
                    list.pos.push(range)
                }
            }
        }
        Ok(list)
    }

    pub fn contains(&self, port: u16) -> bool {
        let inr = |r: &(u16, u16)| port >= r.0 && port <= r.1;
        (self.pos.is_empty() || self.pos.iter().any(inr)) && !self.neg.iter().any(inr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars() -> BTreeMap<String, String> {
        let mut v = BTreeMap::new();
        v.insert("HOME_NET".into(), "10.0.0.0/8,192.168.0.0/16".into());
        v.insert("EXTERNAL_NET".into(), "!$HOME_NET".into());
        v.insert("LOOP".into(), "$LOOP".into());
        v
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn ip_lists() {
        let v = vars();
        let home = IpList::parse_str("$HOME_NET", &v).unwrap();
        assert!(home.contains(ip("10.1.2.3")));
        assert!(!home.contains(ip("8.8.8.8")));
        let ext = IpList::parse_str("$EXTERNAL_NET", &v).unwrap();
        assert!(ext.contains(ip("8.8.8.8")));
        assert!(!ext.contains(ip("192.168.1.1")));
        let mixed = IpList::parse(&["10.0.0.0/8".into(), "!10.0.0.5".into()], &v).unwrap();
        assert!(mixed.contains(ip("10.0.0.6")));
        assert!(!mixed.contains(ip("10.0.0.5")));
        assert!(IpList::parse_str("any", &v).unwrap().contains(ip("::1")));
        // IPv4-mapped IPv6 matches IPv4 networks.
        assert!(home.contains(ip("::ffff:10.0.0.1")));
    }

    #[test]
    fn ip_errors() {
        let v = vars();
        assert!(IpList::parse_str("$NOPE", &v).is_err());
        assert!(IpList::parse_str("$LOOP", &v).is_err());
        assert!(IpList::parse_str("10.0.0.999", &v).is_err());
        assert!(IpList::parse_str("!any", &v).is_err());
    }

    #[test]
    fn port_lists() {
        let p = PortList::parse(&["80,443".into(), "8000:8100".into()]).unwrap();
        assert!(p.contains(80) && p.contains(8050) && !p.contains(22));
        let n = PortList::parse(&["!22".into()]).unwrap();
        assert!(n.contains(80) && !n.contains(22));
        let open = PortList::parse(&["1024-".into()]).unwrap();
        assert!(open.contains(65535) && !open.contains(80));
        assert!(PortList::parse(&["90:80".into()]).is_err());
        assert!(PortList::parse(&["http".into()]).is_err());
        assert!(PortList::parse(&["any".into()]).unwrap().is_any());
    }
}
