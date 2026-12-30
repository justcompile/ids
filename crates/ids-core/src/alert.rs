use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// Alert severity, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    #[default]
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const ALL: [Severity; 5] =
        [Severity::Info, Severity::Low, Severity::Medium, Severity::High, Severity::Critical];

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" | "informational" => Ok(Severity::Info),
            "low" => Ok(Severity::Low),
            "medium" | "med" => Ok(Severity::Medium),
            "high" => Ok(Severity::High),
            "critical" | "crit" => Ok(Severity::Critical),
            other => Err(format!("unknown severity '{other}'")),
        }
    }
}

/// Which kind of sensor observed the activity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSource {
    Network,
    Host,
}

impl AlertSource {
    pub fn as_str(self) -> &'static str {
        match self {
            AlertSource::Network => "network",
            AlertSource::Host => "host",
        }
    }
}

/// Which detection method raised the alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionKind {
    /// A user-defined signature rule matched.
    Signature,
    /// A stateful behavioural heuristic fired (scan, flood, brute force...).
    Behavior,
    /// A statistical deviation from the learned baseline.
    Anomaly,
}

impl DetectionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            DetectionKind::Signature => "signature",
            DetectionKind::Behavior => "behavior",
            DetectionKind::Anomaly => "anomaly",
        }
    }
}

/// A single alert. Serialises to one JSON object per line (EVE-style),
/// which is what the JSON-lines sink writes and the HTTP ingest API accepts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Alert {
    pub id: String,
    #[serde(with = "crate::util::rfc3339")]
    pub timestamp: Timestamp,
    #[serde(default = "default_event_type")]
    pub event_type: String,
    /// Name of the sensor/agent that produced the alert (filled by the dispatcher).
    #[serde(default)]
    pub sensor: String,
    pub source: AlertSource,
    pub kind: DetectionKind,
    pub severity: Severity,
    pub rule_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<u16>,
    /// The pod or Service each address belonged to at the time, in Kubernetes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_k8s: Option<K8sEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_k8s: Option<K8sEndpoint>,
    /// The name the source looked up in DNS to reach `dst_ip`, when seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// For a network alert, the process on this host that made the
    /// connection, when the sensor could tell; for a host alert about a
    /// process, that process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<AlertProcess>,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub details: serde_json::Value,
}

/// A pod, as the Kubernetes API names it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct K8sPod {
    pub namespace: String,
    pub pod: String,
    /// The container's name in the pod, once the API reports its id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    /// What runs the pod: `Deployment/checkout`, `DaemonSet/ids-agent`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
}

/// What an address belonged to in Kubernetes at the alert's time: a pod, or
/// a Service's cluster IP.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct K8sEndpoint {
    pub namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// The pod's: `Deployment/checkout`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<String>,
    /// The pod's node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
}

impl std::fmt::Display for K8sEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (&self.pod, &self.service) {
            (Some(p), _) => write!(f, "pod {}/{p}", self.namespace),
            (None, Some(s)) => write!(f, "service {}/{s}", self.namespace),
            (None, None) => write!(f, "namespace {}", self.namespace),
        }
    }
}

/// The process behind an alert.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct AlertProcess {
    pub pid: u32,
    /// The name it gives itself (`comm`), which it can change.
    pub name: String,
    /// Its executable's file name, which it cannot change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Its systemd unit, such as `nginx.service`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Its container's id, shortened to 12 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    /// Its Kubernetes pod's UID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_uid: Option<String>,
    /// Its pod's names, from the Kubernetes API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k8s: Option<K8sPod>,
    /// Its control group, from which the unit, container and pod are read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    /// The connection's address was translated (a container on a bridge
    /// network): the process was matched by the remote address and the
    /// time, so it is likely rather than certain.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub translated: bool,
    /// The connection's local address, where the process was matched by
    /// one: for naming that end of the alert. Not sent anywhere.
    #[serde(skip)]
    pub local_ip: Option<IpAddr>,
}

fn default_event_type() -> String {
    "alert".to_string()
}

impl Alert {
    pub fn new(
        source: AlertSource,
        kind: DetectionKind,
        severity: Severity,
        rule_id: impl Into<String>,
        title: impl Into<String>,
    ) -> Self {
        Alert {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: Timestamp::now(),
            event_type: default_event_type(),
            sensor: String::new(),
            source,
            kind,
            severity,
            rule_id: rule_id.into(),
            title: title.into(),
            description: None,
            src_ip: None,
            src_port: None,
            dst_ip: None,
            dst_port: None,
            dst_name: None,
            src_k8s: None,
            dst_k8s: None,
            proto: None,
            tags: Vec::new(),
            process: None,
            details: serde_json::Value::Null,
        }
    }

    pub fn at(mut self, ts: Timestamp) -> Self {
        self.timestamp = ts;
        self
    }

    pub fn description(mut self, d: impl Into<String>) -> Self {
        self.description = Some(d.into());
        self
    }

    pub fn src(mut self, ip: IpAddr, port: Option<u16>) -> Self {
        self.src_ip = Some(ip);
        self.src_port = port.filter(|p| *p != 0);
        self
    }

    pub fn dst(mut self, ip: IpAddr, port: Option<u16>) -> Self {
        self.dst_ip = Some(ip);
        self.dst_port = port.filter(|p| *p != 0);
        self
    }

    pub fn proto(mut self, p: impl Into<String>) -> Self {
        self.proto = Some(p.into());
        self
    }

    pub fn tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.tags.extend(tags.into_iter().map(Into::into));
        self
    }

    /// Adds a key to the `details` object (creating it if needed).
    pub fn detail(mut self, key: &str, value: impl Serialize) -> Self {
        if !self.details.is_object() {
            self.details = serde_json::Value::Object(Default::default());
        }
        if let (Some(obj), Ok(v)) = (self.details.as_object_mut(), serde_json::to_value(value)) {
            obj.insert(key.to_string(), v);
        }
        self
    }

    /// One-line human readable rendering used by the console sink.
    pub fn summary(&self) -> String {
        let mut s = format!(
            "[{}] {} {} ({})",
            self.severity.as_str().to_uppercase(),
            self.rule_id,
            self.title,
            self.kind.as_str()
        );
        let named = |ip, port, k8s: &Option<K8sEndpoint>| match k8s {
            Some(k) => format!("{} ({k})", fmt_endpoint(ip, port)),
            None => fmt_endpoint(ip, port),
        };
        let (src, dst) = (
            self.src_ip.map(|ip| named(ip, self.src_port, &self.src_k8s)),
            self.dst_ip.map(|ip| named(ip, self.dst_port, &self.dst_k8s)),
        );
        match (src, dst) {
            (Some(src), Some(dst)) => {
                s.push_str(&format!(" {src} -> {dst}"));
                if let Some(name) = &self.dst_name {
                    s.push_str(&format!(" ({name})"));
                }
            }
            (Some(src), None) => s.push_str(&format!(" from {src}")),
            (None, Some(dst)) => s.push_str(&format!(" to {dst}")),
            (None, None) => {}
        }
        if let Some(p) = &self.proto {
            s.push_str(&format!(" [{p}]"));
        }
        if let Some(p) = &self.process {
            s.push_str(&format!(" by {}[{}]", p.name, p.pid));
            if let Some(exe) = p.exe.as_deref().filter(|e| !p.name.starts_with(e) && !e.starts_with(&p.name)) {
                s.push_str(&format!(" (exe {exe})"));
            }
            if let Some(user) = &p.user {
                s.push_str(&format!(" as {user}"));
            }
            if let Some(k) = &p.k8s {
                s.push_str(&format!(" in pod {}/{}", k.namespace, k.pod));
                if let Some(c) = k.container.as_deref().or(p.container.as_deref()) {
                    s.push_str(&format!(" (container {c})"));
                }
            } else if let Some(c) = &p.container {
                s.push_str(&format!(" in container {c}"));
                if let Some(pod) = &p.pod_uid {
                    s.push_str(&format!(" of pod {pod}"));
                }
            } else if let Some(u) = &p.unit {
                s.push_str(&format!(" in {u}"));
            }
            if p.translated {
                s.push_str(" (through NAT)");
            }
        }
        s
    }
}

fn fmt_endpoint(ip: IpAddr, port: Option<u16>) -> String {
    match (ip, port) {
        (IpAddr::V6(v6), Some(p)) => format!("[{v6}]:{p}"),
        (ip, Some(p)) => format!("{ip}:{p}"),
        (ip, None) => ip.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_order_and_parse() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Info < Severity::Low);
        assert_eq!("HIGH".parse::<Severity>().unwrap(), Severity::High);
        assert!("bogus".parse::<Severity>().is_err());
    }

    #[test]
    fn alert_json_roundtrip() {
        let a = Alert::new(AlertSource::Network, DetectionKind::Signature, Severity::High, "NET-1", "test")
            .src("10.0.0.1".parse().unwrap(), Some(1234))
            .dst("10.0.0.2".parse().unwrap(), Some(80))
            .proto("tcp")
            .detail("uri", "/x");
        let json = serde_json::to_string(&a).unwrap();
        assert!(json.contains("\"severity\":\"high\""));
        let back: Alert = serde_json::from_str(&json).unwrap();
        assert_eq!(a, back);
        // As written by other tools, with an offset.
        let offset = json.replace(&crate::util::rfc3339::format(a.timestamp), "2026-12-18T00:26:21.5+01:00");
        let back: Alert = serde_json::from_str(&offset).unwrap();
        assert_eq!(crate::util::rfc3339::format(back.timestamp), "2026-12-17T23:26:21.500Z");
        assert!(a.summary().contains("10.0.0.1:1234 -> 10.0.0.2:80"));
        let mut a = a.clone();
        a.process = Some(AlertProcess {
            pid: 42,
            name: "sshd".into(),
            exe: Some("nc".into()),
            user: Some("www-data".into()),
            unit: Some("nginx.service".into()),
            ..Default::default()
        });
        assert!(a.summary().ends_with(" by sshd[42] (exe nc) as www-data in nginx.service"), "{}", a.summary());
        a.process.as_mut().unwrap().exe = Some("sshd".into());
        a.process.as_mut().unwrap().container = Some("3f2a1b2c3d4e".into());
        assert!(a.summary().ends_with(" by sshd[42] as www-data in container 3f2a1b2c3d4e"), "{}", a.summary());
        a.process.as_mut().unwrap().pod_uid = Some("6c0c5234-e10b-4a10-ba91-99917f8b1dc9".into());
        assert!(a.summary().ends_with(" in container 3f2a1b2c3d4e of pod 6c0c5234-e10b-4a10-ba91-99917f8b1dc9"));
        a.process.as_mut().unwrap().k8s =
            Some(K8sPod { namespace: "shop".into(), pod: "checkout-7d9c-x2f4q".into(), ..Default::default() });
        assert!(a.summary().ends_with(" in pod shop/checkout-7d9c-x2f4q (container 3f2a1b2c3d4e)"), "{}", a.summary());
        a.process.as_mut().unwrap().k8s.as_mut().unwrap().container = Some("app".into());
        assert!(a.summary().ends_with(" in pod shop/checkout-7d9c-x2f4q (container app)"));
        // The pod or Service behind each address.
        a.src_k8s = Some(K8sEndpoint {
            namespace: "shop".into(),
            pod: Some("checkout-7d9c-x2f4q".into()),
            ..Default::default()
        });
        a.dst_k8s = Some(K8sEndpoint { namespace: "pay".into(), service: Some("api".into()), ..Default::default() });
        assert!(
            a.summary().contains("10.0.0.1:1234 (pod shop/checkout-7d9c-x2f4q) -> 10.0.0.2:80 (service pay/api)"),
            "{}",
            a.summary()
        );
        let json = serde_json::to_value(&a).unwrap();
        assert_eq!(json["dst_k8s"], serde_json::json!({ "namespace": "pay", "service": "api" }));
    }
}
