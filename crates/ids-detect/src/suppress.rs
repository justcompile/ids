//! Suppressions: alerts the operator has decided not to see, by rule and
//! address, without disabling the rule for everyone else.
//!
//! ```toml
//! [[detect.suppress]]
//! rules = ["BHV-BEACON", "NET-107*"]
//! src = ["192.168.1.20"]
//! reason = "NAS checks for updates every 5 minutes"
//! ```

use crate::rules::IpList;
use anyhow::{bail, Context};
use ids_core::config::SuppressConfig;
use ids_core::Alert;
use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Debug, Clone)]
enum RulePattern {
    Exact(String),
    Prefix(String),
}

impl RulePattern {
    fn parse(s: &str) -> anyhow::Result<RulePattern> {
        let s = s.trim();
        let (body, prefix) = match s.strip_suffix('*') {
            Some(body) => (body, true),
            None => (s, false),
        };
        if s.is_empty() || body.contains('*') {
            bail!("invalid rule pattern '{s}' (use a rule id, or a prefix ending in '*')");
        }
        Ok(if prefix { RulePattern::Prefix(body.into()) } else { RulePattern::Exact(body.into()) })
    }

    fn matches(&self, id: &str) -> bool {
        match self {
            RulePattern::Exact(p) => id == p,
            RulePattern::Prefix(p) => id.starts_with(p.as_str()),
        }
    }

    fn is_any(&self) -> bool {
        matches!(self, RulePattern::Prefix(p) if p.is_empty())
    }
}

#[derive(Debug, Clone)]
struct Entry {
    /// Empty = every rule.
    rules: Vec<RulePattern>,
    src: IpList,
    dst: IpList,
    either: IpList,
}

/// Whether `ip` satisfies `list`; an alert without the address only
/// satisfies a list that accepts anything.
fn accepts(list: &IpList, ip: Option<IpAddr>) -> bool {
    list.is_any() || ip.is_some_and(|ip| list.contains(ip))
}

impl Entry {
    fn compile(cfg: &SuppressConfig, vars: &BTreeMap<String, String>) -> anyhow::Result<Entry> {
        let list = |name: &str, items: &[String]| IpList::parse(items, vars).with_context(|| format!("'{name}'"));
        let e = Entry {
            rules: cfg.rules.iter().map(|r| RulePattern::parse(r)).collect::<Result<_, _>>()?,
            src: list("src", &cfg.src)?,
            dst: list("dst", &cfg.dst)?,
            either: list("ip", &cfg.ip)?,
        };
        let every_rule = e.rules.is_empty() || e.rules.iter().any(RulePattern::is_any);
        if every_rule && e.src.is_any() && e.dst.is_any() && e.either.is_any() {
            bail!("this would suppress every alert; name some 'rules' or addresses ('src', 'dst' or 'ip')");
        }
        Ok(e)
    }

    fn matches(&self, rule: &str, src: Option<IpAddr>, dst: Option<IpAddr>) -> bool {
        (self.rules.is_empty() || self.rules.iter().any(|r| r.matches(rule)))
            && accepts(&self.src, src)
            && accepts(&self.dst, dst)
            && (accepts(&self.either, src) || accepts(&self.either, dst))
    }
}

/// The compiled `[[detect.suppress]]` entries.
#[derive(Debug, Clone, Default)]
pub struct Suppressions(Vec<Entry>);

impl Suppressions {
    pub fn compile(cfg: &[SuppressConfig], vars: &BTreeMap<String, String>) -> anyhow::Result<Suppressions> {
        cfg.iter()
            .enumerate()
            .map(|(i, c)| Entry::compile(c, vars).with_context(|| format!("detect.suppress entry {}", i + 1)))
            .collect::<Result<_, _>>()
            .map(Suppressions)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn matches(&self, rule: &str, src: Option<IpAddr>, dst: Option<IpAddr>) -> bool {
        self.0.iter().any(|e| e.matches(rule, src, dst))
    }

    pub fn matches_alert(&self, a: &Alert) -> bool {
        self.matches(&a.rule_id, a.src_ip, a.dst_ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ids_core::config::DetectConfig;

    fn compile(toml: &str) -> anyhow::Result<Suppressions> {
        let cfg: ids_core::Config = toml::from_str(toml)?;
        Suppressions::compile(&cfg.detect.suppress, &DetectConfig::default().vars)
    }

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn all_conditions_of_an_entry_must_hold() {
        let s = compile(
            r#"
            [[detect.suppress]]
            rules = ["BHV-BEACON", "NET-107*"]
            src = ["192.168.1.0/24", "!192.168.1.9"]
            "#,
        )
        .unwrap();
        assert!(s.matches("BHV-BEACON", ip("192.168.1.5"), ip("8.8.8.8")));
        assert!(s.matches("NET-1073", ip("192.168.1.5"), None));
        assert!(!s.matches("NET-1010", ip("192.168.1.5"), None), "other rule");
        assert!(!s.matches("BHV-BEACON", ip("192.168.1.9"), None), "excluded address");
        assert!(!s.matches("BHV-BEACON", ip("8.8.8.8"), ip("192.168.1.5")), "wrong side");
        assert!(!s.matches("BHV-BEACON", None, None), "no address to check");
    }

    #[test]
    fn ip_matches_either_side_and_variables_expand() {
        let s = compile("[[detect.suppress]]\nip = [\"203.0.113.7\"]\ndst = [\"$HOME_NET\"]").unwrap();
        assert!(s.matches("ANY-1", ip("203.0.113.7"), ip("10.0.0.1")));
        assert!(!s.matches("ANY-1", ip("203.0.113.7"), ip("8.8.8.8")));
        let s = compile("[[detect.suppress]]\nip = [\"203.0.113.7\"]").unwrap();
        assert!(s.matches("ANY-1", ip("10.0.0.1"), ip("203.0.113.7")));
        assert!(!s.matches("ANY-1", ip("10.0.0.1"), ip("10.0.0.2")));
    }

    #[test]
    fn a_rule_alone_is_enough() {
        let s = compile("[[detect.suppress]]\nrules = [\"HOST-2032\"]").unwrap();
        assert!(s.matches("HOST-2032", None, None));
        assert!(!s.matches("HOST-20320", None, None));
    }

    #[test]
    fn mistakes_are_errors() {
        for (toml, want) in [
            ("[[detect.suppress]]\nreason = \"oops\"", "every alert"),
            ("[[detect.suppress]]\nrules = [\"*\"]", "every alert"),
            ("[[detect.suppress]]\nsrc = [\"any\"]", "every alert"),
            ("[[detect.suppress]]\nrules = [\"NET-*-1\"]", "invalid rule pattern"),
            ("[[detect.suppress]]\nsrc = [\"10.0.0.999\"]", "invalid IP"),
            ("[[detect.suppress]]\ndst = [\"$NOPE\"]", "undefined variable"),
            ("[[detect.suppress]]\nrule = [\"NET-1\"]", "unknown field"),
        ] {
            let e = format!("{:#}", compile(toml).unwrap_err());
            assert!(e.contains(want), "{toml}: {e}");
        }
    }
}
