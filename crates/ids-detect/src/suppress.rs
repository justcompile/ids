//! Suppressions: alerts the operator has decided not to see, by rule,
//! address and name in Kubernetes, without disabling the rule for everyone
//! else.
//!
//! ```toml
//! [[detect.suppress]]
//! rules = ["BHV-BEACON", "NET-107*"]
//! src = ["192.168.1.20"]
//! reason = "NAS checks for updates every 5 minutes"
//!
//! [[detect.suppress]]
//! rules = ["NET-2*"]
//! k8s = { namespace = ["kube-system"] }
//! reason = "the cluster's own DNS and metrics traffic"
//! ```
//!
//! Names in Kubernetes are added to an alert after it is raised, so an
//! entry with them is checked then ([`Suppressions::matches_named`]); the
//! others are checked as alerts are raised, before thresholds count them.

use crate::rules::IpList;
use anyhow::{bail, Context};
use ids_core::config::{K8sMatch, SuppressConfig};
use ids_core::{Alert, K8sEndpoint, K8sPod};
use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Debug, Clone)]
enum RulePattern {
    Exact(String),
    Prefix(String),
}

impl RulePattern {
    fn parse(s: &str) -> anyhow::Result<RulePattern> {
        RulePattern::parse_as(s, "rule pattern", "a rule id")
    }

    fn parse_as(s: &str, what: &str, whole: &str) -> anyhow::Result<RulePattern> {
        let s = s.trim();
        let (body, prefix) = match s.strip_suffix('*') {
            Some(body) => (body, true),
            None => (s, false),
        };
        if s.is_empty() || body.contains('*') {
            bail!("invalid {what} '{s}' (use {whole}, or a prefix ending in '*')");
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

/// Names for one field; none = any.
#[derive(Debug, Clone, Default)]
struct Names(Vec<RulePattern>);

impl Names {
    fn parse(field: &str, items: &[String]) -> anyhow::Result<Names> {
        items.iter().map(|s| RulePattern::parse_as(s, field, "a name")).collect::<Result<_, _>>().map(Names)
    }

    fn is_any(&self) -> bool {
        self.0.is_empty()
    }

    fn holds(&self, value: Option<&str>) -> bool {
        self.is_any() || value.is_some_and(|v| self.0.iter().any(|p| p.matches(v)))
    }
}

/// The names of a pod or Service, as an alert gives them.
#[derive(Clone, Copy)]
struct Named<'a> {
    namespace: &'a str,
    pod: Option<&'a str>,
    workload: Option<&'a str>,
    service: Option<&'a str>,
    container: Option<&'a str>,
}

impl<'a> Named<'a> {
    fn endpoint(e: &'a K8sEndpoint) -> Named<'a> {
        Named {
            namespace: &e.namespace,
            pod: e.pod.as_deref(),
            workload: e.workload.as_deref(),
            service: e.service.as_deref(),
            container: None,
        }
    }

    fn pod(p: &'a K8sPod) -> Named<'a> {
        Named {
            namespace: &p.namespace,
            pod: Some(&p.pod),
            workload: p.workload.as_deref(),
            service: None,
            container: p.container.as_deref(),
        }
    }
}

/// Conditions on names in Kubernetes; all those given must hold.
#[derive(Debug, Clone, Default)]
struct K8sNames {
    namespace: Names,
    pod: Names,
    workload: Names,
    service: Names,
    container: Names,
}

impl K8sNames {
    fn compile(m: &K8sMatch) -> anyhow::Result<K8sNames> {
        Ok(K8sNames {
            namespace: Names::parse("namespace", &m.namespace)?,
            pod: Names::parse("pod", &m.pod)?,
            workload: Names::parse("workload", &m.workload)?,
            service: Names::parse("service", &m.service)?,
            container: Names::parse("container", &m.container)?,
        })
    }

    fn is_any(&self) -> bool {
        [&self.namespace, &self.pod, &self.workload, &self.service, &self.container].iter().all(|n| n.is_any())
    }

    /// Whether `named` holds them; nothing named holds none, unless there
    /// are none.
    fn holds(&self, named: Option<Named>) -> bool {
        if self.is_any() {
            return true;
        }
        named.is_some_and(|n| {
            self.namespace.holds(Some(n.namespace))
                && self.pod.holds(n.pod)
                && self.workload.holds(n.workload)
                && self.service.holds(n.service)
                && self.container.holds(n.container)
        })
    }
}

#[derive(Debug, Clone)]
struct Entry {
    /// Empty = every rule.
    rules: Vec<RulePattern>,
    src: IpList,
    dst: IpList,
    either: IpList,
    src_k8s: K8sNames,
    dst_k8s: K8sNames,
    process_k8s: K8sNames,
    any_k8s: K8sNames,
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
            src_k8s: K8sNames::compile(&cfg.src_k8s).context("'src_k8s'")?,
            dst_k8s: K8sNames::compile(&cfg.dst_k8s).context("'dst_k8s'")?,
            process_k8s: K8sNames::compile(&cfg.process_k8s).context("'process_k8s'")?,
            any_k8s: K8sNames::compile(&cfg.k8s).context("'k8s'")?,
        };
        let every_rule = e.rules.is_empty() || e.rules.iter().any(RulePattern::is_any);
        if every_rule && e.src.is_any() && e.dst.is_any() && e.either.is_any() && !e.named() {
            bail!(
                "this would suppress every alert; name some 'rules', addresses ('src', 'dst' or 'ip') \
                 or names in Kubernetes ('src_k8s', 'dst_k8s', 'process_k8s' or 'k8s')"
            );
        }
        Ok(e)
    }

    /// Whether it has conditions on names in Kubernetes.
    fn named(&self) -> bool {
        ![&self.src_k8s, &self.dst_k8s, &self.process_k8s, &self.any_k8s].iter().all(|k| k.is_any())
    }

    /// By rule and addresses alone, as an alert is raised: an entry with
    /// names in Kubernetes does not match yet.
    fn matches(&self, rule: &str, src: Option<IpAddr>, dst: Option<IpAddr>) -> bool {
        !self.named() && self.matches_addresses(rule, src, dst)
    }

    fn matches_addresses(&self, rule: &str, src: Option<IpAddr>, dst: Option<IpAddr>) -> bool {
        (self.rules.is_empty() || self.rules.iter().any(|r| r.matches(rule)))
            && accepts(&self.src, src)
            && accepts(&self.dst, dst)
            && (accepts(&self.either, src) || accepts(&self.either, dst))
    }

    fn matches_alert(&self, a: &Alert) -> bool {
        let src = a.src_k8s.as_ref().map(Named::endpoint);
        let dst = a.dst_k8s.as_ref().map(Named::endpoint);
        let process = a.process.as_ref().and_then(|p| p.k8s.as_ref()).map(Named::pod);
        self.matches_addresses(&a.rule_id, a.src_ip, a.dst_ip)
            && self.src_k8s.holds(src)
            && self.dst_k8s.holds(dst)
            && self.process_k8s.holds(process)
            && (self.any_k8s.is_any()
                || self.any_k8s.holds(src)
                || self.any_k8s.holds(dst)
                || self.any_k8s.holds(process))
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

    /// As an alert is raised: entries with names in Kubernetes do not match
    /// yet, as the alert has none.
    pub fn matches_alert(&self, a: &Alert) -> bool {
        self.0.iter().any(|e| !e.named() && e.matches_alert(a))
    }

    /// Once names in Kubernetes have been added: the entries with them.
    pub fn matches_named(&self, a: &Alert) -> bool {
        self.0.iter().any(|e| e.named() && e.matches_alert(a))
    }

    /// Whether any entry has names in Kubernetes.
    pub fn has_named(&self) -> bool {
        self.0.iter().any(Entry::named)
    }

    /// Every entry, for an alert already named: as the collector checks
    /// alerts sent to it.
    pub fn matches_any(&self, a: &Alert) -> bool {
        self.0.iter().any(|e| e.matches_alert(a))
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

    fn named_alert() -> Alert {
        use ids_core::{AlertProcess, AlertSource, DetectionKind, Severity};
        let mut a = Alert::new(AlertSource::Network, DetectionKind::Signature, Severity::Low, "NET-2001", "t")
            .src("10.244.1.7".parse().unwrap(), None);
        a.dst_ip = ip("10.96.0.10");
        a.src_k8s = Some(K8sEndpoint {
            namespace: "kube-system".into(),
            pod: Some("coredns-5d78c-x2f4q".into()),
            workload: Some("Deployment/coredns".into()),
            ..Default::default()
        });
        a.dst_k8s = Some(K8sEndpoint {
            namespace: "kube-system".into(),
            service: Some("kube-dns".into()),
            ..Default::default()
        });
        a.process = Some(AlertProcess {
            k8s: Some(K8sPod {
                namespace: "shop".into(),
                pod: "web-1".into(),
                container: Some("app".into()),
                ..Default::default()
            }),
            ..Default::default()
        });
        a
    }

    #[test]
    fn matches_names_in_kubernetes_once_named() {
        let s = compile(
            r#"
            [[detect.suppress]]
            rules = ["NET-2*"]
            src_k8s = { namespace = ["kube-system"], workload = ["Deployment/core*"] }
            "#,
        )
        .unwrap();
        let a = named_alert();
        // Not as the alert is raised: it has no names yet.
        assert!(!s.matches("NET-2001", a.src_ip, a.dst_ip));
        assert!(!s.matches_alert(&a));
        assert!(s.matches_named(&a) && s.matches_any(&a) && s.has_named());
        let mut other = a.clone();
        other.src_k8s.as_mut().unwrap().workload = Some("DaemonSet/kube-proxy".into());
        assert!(!s.matches_named(&other), "another workload");
        let mut unnamed = a.clone();
        unnamed.src_k8s = None;
        assert!(!s.matches_named(&unnamed), "no names");

        let cases = [
            (r#"dst_k8s = { service = ["kube-dns"] }"#, true),
            (r#"dst_k8s = { pod = ["*"] }"#, false),
            (r#"process_k8s = { namespace = ["shop"], container = ["app"] }"#, true),
            (r#"process_k8s = { container = ["sidecar"] }"#, false),
            (r#"k8s = { namespace = ["shop"] }"#, true),
            (r#"k8s = { service = ["kube-*"] }"#, true),
            (r#"k8s = { namespace = ["payments"] }"#, false),
        ];
        for (cond, want) in cases {
            let s = compile(&format!("[[detect.suppress]]\n{cond}")).unwrap();
            assert_eq!(s.matches_named(&a), want, "{cond}");
        }
        // Entries without names are checked as alerts are raised, not again.
        let plain = compile("[[detect.suppress]]\nrules = [\"NET-2001\"]").unwrap();
        assert!(plain.matches_alert(&a) && !plain.matches_named(&a) && !plain.has_named());
    }

    #[test]
    fn rejects_bad_names() {
        assert!(compile("[[detect.suppress]]\nk8s = { namespace = [\"kube-system\"] }").is_ok(), "names alone suffice");
        for (toml, want) in [
            ("[[detect.suppress]]\nk8s = { namespace = [\"a*b\"] }", "invalid namespace 'a*b'"),
            ("[[detect.suppress]]\nsrc_k8s = { pod = [\"\"] }", "'src_k8s'"),
            ("[[detect.suppress]]\nk8s = { label = [\"x\"] }", "unknown field"),
        ] {
            let e = format!("{:#}", compile(toml).unwrap_err());
            assert!(e.contains(want), "{toml}: {e}");
        }
    }
}
