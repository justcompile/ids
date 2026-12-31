//! Configuration model. Every field has a default, so an empty file (or no
//! file at all) is a valid configuration. See `config/ids.example.toml`.

use crate::alert::Severity;
use crate::util::{is_pattern, name_matches};
use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub general: GeneralConfig,
    pub server: ServerConfig,
    pub forward: ForwardConfig,
    pub sensor: SensorConfig,
    pub detect: DetectConfig,
    pub agent: AgentConfig,
    pub kubernetes: KubernetesConfig,
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Config> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading config {}", path.display()))?;
        let cfg: Config = toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))?;
        Ok(cfg)
    }

    /// The effective sensor name (configured, or the host name).
    pub fn sensor_name(&self) -> String {
        match self.general.sensor_name.as_deref() {
            Some(n) if !n.is_empty() => n.to_string(),
            _ => crate::util::hostname(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeneralConfig {
    /// Name reported with every alert. Defaults to the host name.
    pub sensor_name: Option<String>,
    /// Rule files or directories (all `*.yaml` / `*.yml` inside are loaded).
    pub rules: Vec<PathBuf>,
    /// JSON-lines alert log. Empty disables it.
    pub alert_log: Option<PathBuf>,
    /// Alerts below this severity are dropped.
    pub min_severity: Severity,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        GeneralConfig {
            sensor_name: None,
            rules: vec![PathBuf::from("rules")],
            alert_log: Some(PathBuf::from("alerts.jsonl")),
            min_severity: Severity::Info,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: String,
    /// Shared secret required on `POST /api/ingest` (Bearer token). Empty = no auth.
    pub token: Option<String>,
    /// Number of alerts kept in memory for the dashboard.
    pub max_alerts: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig { listen: "127.0.0.1:8080".into(), token: None, max_alerts: 10_000 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ForwardConfig {
    /// Base URL of an `ids serve` instance, e.g. `http://10.0.0.5:8080`.
    pub url: Option<String>,
    pub token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SensorConfig {
    /// Interfaces to capture on: one name or a list, where `*` and `?`
    /// match any interface whose name fits, such as `br-*`, including ones
    /// created later. Empty: the first usable interface.
    #[serde(deserialize_with = "one_or_many")]
    pub interface: Vec<String>,
    /// Optional BPF capture filter, e.g. `not port 22`.
    pub bpf: Option<String>,
    /// A capture filter for some interfaces instead of `bpf`, by name or
    /// pattern.
    pub filters: BTreeMap<String, String>,
    pub promiscuous: bool,
    pub snaplen: i32,
    /// Name the process on this host behind each TCP connection in network
    /// alerts, from the kernel through eBPF (Linux 5.8 and later).
    pub processes: Toggle,
}

impl Default for SensorConfig {
    fn default() -> Self {
        SensorConfig {
            interface: Vec::new(),
            bpf: None,
            filters: BTreeMap::new(),
            promiscuous: true,
            snaplen: 65535,
            processes: Toggle::Auto,
        }
    }
}

impl SensorConfig {
    /// The capture filter for interface `name`: its own, else the first
    /// pattern in `filters` that fits it, else `bpf`.
    pub fn filter_for(&self, name: &str) -> Option<&str> {
        let own = self
            .filters
            .get(name)
            .or_else(|| self.filters.iter().find(|(p, _)| is_pattern(p) && name_matches(p, name)).map(|(_, f)| f));
        own.or(self.bpf.as_ref()).map(String::as_str).filter(|f| !f.trim().is_empty())
    }
}

fn one_or_many<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::One(s) => vec![s],
        OneOrMany::Many(v) => v,
    })
}

// ---------------------------------------------------------------- detection

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DetectConfig {
    /// Rule variables, referenced as `$NAME` in rule IP fields.
    pub vars: BTreeMap<String, String>,
    pub portscan: PortScanConfig,
    pub synflood: SynFloodConfig,
    pub tcp_overlap: TcpOverlapConfig,
    pub bruteforce: BruteForceConfig,
    pub dns_tunnel: DnsTunnelConfig,
    pub beacon: BeaconConfig,
    pub host_auth: HostAuthConfig,
    pub file_integrity: FileIntegrityDetectConfig,
    pub anomaly: AnomalyConfig,
    pub intel: IntelConfig,
    /// Alerts not to raise, by rule and address.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub suppress: Vec<SuppressConfig>,
    /// Seconds of inactivity after which a flow is expired.
    pub flow_timeout_secs: u64,
    /// Upper bound on tracked flows (oldest are evicted beyond this).
    pub max_flows: usize,
}

impl Default for DetectConfig {
    fn default() -> Self {
        let mut vars = BTreeMap::new();
        vars.insert("HOME_NET".into(), "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7,fe80::/10".into());
        vars.insert("EXTERNAL_NET".into(), "!$HOME_NET".into());
        DetectConfig {
            vars,
            portscan: Default::default(),
            synflood: Default::default(),
            tcp_overlap: Default::default(),
            bruteforce: Default::default(),
            dns_tunnel: Default::default(),
            beacon: Default::default(),
            host_auth: Default::default(),
            file_integrity: Default::default(),
            anomaly: Default::default(),
            intel: Default::default(),
            suppress: Vec::new(),
            flow_timeout_secs: 120,
            max_flows: 200_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PortScanConfig {
    pub enabled: bool,
    pub window_secs: u64,
    /// Distinct ports probed on one host within the window (vertical scan).
    pub distinct_ports: usize,
    /// Distinct hosts probed on one port within the window (horizontal sweep).
    pub distinct_hosts: usize,
    pub cooldown_secs: u64,
}

impl Default for PortScanConfig {
    fn default() -> Self {
        PortScanConfig { enabled: true, window_secs: 60, distinct_ports: 25, distinct_hosts: 25, cooldown_secs: 300 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SynFloodConfig {
    pub enabled: bool,
    pub window_secs: u64,
    /// Average SYNs per second to a single destination that trigger an alert.
    pub syn_per_sec: f64,
    pub cooldown_secs: u64,
}

impl Default for SynFloodConfig {
    fn default() -> Self {
        SynFloodConfig { enabled: true, window_secs: 5, syn_per_sec: 200.0, cooldown_secs: 120 }
    }
}

/// Bytes of a TCP stream resent with different content.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TcpOverlapConfig {
    pub enabled: bool,
    /// Per pair of hosts.
    pub cooldown_secs: u64,
}

impl Default for TcpOverlapConfig {
    fn default() -> Self {
        TcpOverlapConfig { enabled: true, cooldown_secs: 300 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BruteForceConfig {
    pub enabled: bool,
    /// Ports of authenticated services to watch.
    pub ports: Vec<u16>,
    /// New connection attempts from one source to one service within the window.
    pub attempts: usize,
    pub window_secs: u64,
    pub cooldown_secs: u64,
}

impl Default for BruteForceConfig {
    fn default() -> Self {
        BruteForceConfig {
            enabled: true,
            ports: vec![21, 22, 23, 25, 110, 143, 389, 445, 1433, 3306, 3389, 5432, 5900, 6379],
            attempts: 15,
            window_secs: 60,
            cooldown_secs: 300,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsTunnelConfig {
    pub enabled: bool,
    pub max_label_len: usize,
    pub max_qname_len: usize,
    /// Shannon entropy (bits/char) of the subdomain part considered suspicious.
    pub entropy_threshold: f64,
    /// Subdomain length below which entropy is not evaluated.
    pub entropy_min_len: usize,
    /// Distinct subdomains of one domain queried by one host within the window.
    pub unique_subdomains: usize,
    pub window_secs: u64,
    pub cooldown_secs: u64,
    /// Domain suffixes never considered (reverse lookups, mDNS, known CDNs...).
    pub ignore_suffixes: Vec<String>,
}

impl Default for DnsTunnelConfig {
    fn default() -> Self {
        DnsTunnelConfig {
            enabled: true,
            max_label_len: 52,
            max_qname_len: 150,
            entropy_threshold: 4.3,
            entropy_min_len: 24,
            unique_subdomains: 60,
            window_secs: 120,
            cooldown_secs: 600,
            // `.invalid` never resolves (RFC 6761); browsers query it to probe DNS.
            ignore_suffixes: vec!["in-addr.arpa".into(), "ip6.arpa".into(), "local".into(), "invalid".into()],
        }
    }
}

/// Silences alerts that match every condition given. An empty condition
/// matches anything, but an entry needs at least one.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SuppressConfig {
    /// Rule ids, or prefixes ending in `*` (`NET-107*`).
    pub rules: Vec<String>,
    /// Source addresses, in rule syntax (`10.0.0.5`, `!10.0.0.0/8`, `$HOME_NET`).
    pub src: Vec<String>,
    /// Destination addresses.
    pub dst: Vec<String>,
    /// Addresses on either side.
    pub ip: Vec<String>,
    /// In Kubernetes: the pod or Service behind the source address
    /// (`src_k8s` in the alert), the destination's, the alert's process's
    /// pod, and any of those three.
    #[serde(skip_serializing_if = "K8sMatch::is_empty")]
    pub src_k8s: K8sMatch,
    #[serde(skip_serializing_if = "K8sMatch::is_empty")]
    pub dst_k8s: K8sMatch,
    #[serde(skip_serializing_if = "K8sMatch::is_empty")]
    pub process_k8s: K8sMatch,
    #[serde(skip_serializing_if = "K8sMatch::is_empty")]
    pub k8s: K8sMatch,
    /// Why; for whoever reads the config next.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Names in Kubernetes, each a list of names or prefixes ending in `*`. All
/// those given must hold; an alert without the names holds none of them.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct K8sMatch {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub namespace: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pod: Vec<String>,
    /// `Deployment/checkout`, `DaemonSet/*`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub workload: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub service: Vec<String>,
    /// The container's name, for a process.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub container: Vec<String>,
}

impl K8sMatch {
    pub fn is_empty(&self) -> bool {
        self.namespace.is_empty()
            && self.pod.is_empty()
            && self.workload.is_empty()
            && self.service.is_empty()
            && self.container.is_empty()
    }
}

/// Threat-intelligence lists: known-bad addresses, networks, domains and
/// JA4 fingerprints, matched against traffic.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IntelConfig {
    /// Where downloaded lists are kept, so they survive restarts.
    pub cache_dir: PathBuf,
    /// Downloaded lists are fetched again when their copy is this old.
    /// (Local files are re-read whenever they change.)
    pub refresh_secs: u64,
    /// A host raises at most one alert per indicator in this many seconds.
    pub alert_every_secs: u64,
    pub lists: Vec<IntelListConfig>,
}

impl Default for IntelConfig {
    fn default() -> Self {
        IntelConfig {
            cache_dir: PathBuf::from("intel-cache"),
            refresh_secs: 6 * 3600,
            alert_every_secs: 3600,
            lists: Vec::new(),
        }
    }
}

/// One list: a local file (`path`) or an HTTPS download (`url`), one
/// indicator per line.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntelListConfig {
    /// Shown in alerts and tags.
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default = "high")]
    pub severity: Severity,
}

fn high() -> Severity {
    Severity::High
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BeaconConfig {
    pub enabled: bool,
    /// Minimum number of connections before periodicity is evaluated.
    pub min_connections: usize,
    /// Maximum coefficient of variation (stddev/mean) of the intervals.
    pub max_cv: f64,
    pub min_interval_secs: f64,
    pub max_interval_secs: f64,
    pub cooldown_secs: u64,
    /// Destination ports whose periodic traffic is expected (DNS, NTP, mDNS, SSDP...).
    pub ignore_ports: Vec<u16>,
    /// Destinations whose periodic traffic is expected, in rule syntax
    /// (`17.0.0.0/8`, `$HOME_NET`...). Empty = none.
    pub ignore_dsts: Vec<String>,
}

impl Default for BeaconConfig {
    fn default() -> Self {
        BeaconConfig {
            enabled: true,
            min_connections: 8,
            max_cv: 0.15,
            min_interval_secs: 5.0,
            max_interval_secs: 6.0 * 3600.0,
            cooldown_secs: 3600,
            ignore_ports: vec![53, 67, 68, 123, 137, 138, 1900, 5353],
            ignore_dsts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HostAuthConfig {
    pub enabled: bool,
    pub failures: usize,
    pub window_secs: u64,
    pub cooldown_secs: u64,
}

impl Default for HostAuthConfig {
    fn default() -> Self {
        HostAuthConfig { enabled: true, failures: 5, window_secs: 300, cooldown_secs: 600 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FileIntegrityDetectConfig {
    pub enabled: bool,
}

impl Default for FileIntegrityDetectConfig {
    fn default() -> Self {
        FileIntegrityDetectConfig { enabled: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AnomalyConfig {
    pub enabled: bool,
    /// Width of a measurement bucket.
    pub bucket_secs: u64,
    /// Buckets observed before a host's baseline is trusted.
    pub warmup_buckets: u64,
    /// EWMA smoothing factor (0..1). Smaller = longer memory.
    pub alpha: f64,
    pub z_threshold: f64,
    /// Only hosts matching this (rule-style IP list) are profiled.
    pub monitored: String,
    /// Load/save the learned baseline here (JSON). Empty = in-memory only.
    pub baseline_path: Option<PathBuf>,
    /// Learn only, never alert.
    pub learn_only: bool,
    pub cooldown_secs: u64,
    /// In Kubernetes, alert when a workload connects somewhere none of its
    /// pods has before, once its destinations have been learned for this
    /// long. 0 turns it off.
    pub new_destinations_learn_secs: u64,
}

impl Default for AnomalyConfig {
    fn default() -> Self {
        AnomalyConfig {
            enabled: true,
            bucket_secs: 60,
            warmup_buckets: 15,
            alpha: 0.05,
            z_threshold: 5.0,
            monitored: "$HOME_NET".into(),
            baseline_path: None,
            learn_only: false,
            cooldown_secs: 900,
            new_destinations_learn_secs: 86_400,
        }
    }
}

// ---------------------------------------------------------------- kubernetes

/// Names for the pods on this node, from the Kubernetes API.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct KubernetesConfig {
    /// `"auto"`: when running in a pod with a service account token and the
    /// node's name. `true` fails without them; `false` never asks.
    pub enabled: Toggle,
    /// This node's name; default `$NODE_NAME` (the chart sets it).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// A Unix socket for pod names, between a process that can ask the API
    /// (it answers there) and one that cannot (it asks there).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket: Option<PathBuf>,
}

impl KubernetesConfig {
    /// The node's name, configured or from `$NODE_NAME`.
    pub fn node_name(&self) -> Option<String> {
        self.node
            .clone()
            .filter(|n| !n.is_empty())
            .or_else(|| std::env::var("NODE_NAME").ok().filter(|n| !n.is_empty()))
    }
}

// --------------------------------------------------------------------- agent

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct AgentConfig {
    /// Where the host's file system is mounted, when the agent runs in a
    /// container (`/host` in Kubernetes). The files in `[agent.fim]` and
    /// `[agent.logs]`, the accounts' home directories and the journal are
    /// read under it, and named in alerts as the host names them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root: Option<PathBuf>,
    pub fim: FimConfig,
    pub logs: LogsConfig,
    pub process: ProcessConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FimConfig {
    pub enabled: bool,
    pub interval_secs: u64,
    /// Files/directories whose integrity is checked (category "integrity").
    /// As root on Linux, `~/` here and in `persistence_paths` stands for
    /// every account's home directory.
    pub paths: Vec<PathBuf>,
    /// Autostart locations (category "persistence", higher severity).
    pub persistence_paths: Vec<PathBuf>,
    /// Path substrings to ignore.
    pub exclude: Vec<String>,
    /// Files larger than this are tracked by metadata only.
    pub max_file_size: u64,
    /// Maximum directory depth when walking.
    pub max_depth: usize,
    pub baseline: PathBuf,
}

impl Default for FimConfig {
    fn default() -> Self {
        let (paths, persistence_paths): (Vec<&str>, Vec<&str>) = if cfg!(target_os = "macos") {
            (
                vec![
                    "/etc/hosts",
                    "/etc/sudoers",
                    "/etc/sudoers.d",
                    "/etc/ssh",
                    "/etc/pam.d",
                    "~/.ssh",
                    "~/.zshrc",
                    "~/.bash_profile",
                ],
                vec![
                    "/Library/LaunchAgents",
                    "/Library/LaunchDaemons",
                    "~/Library/LaunchAgents",
                    "/etc/periodic",
                    "/usr/lib/cron/tabs",
                ],
            )
        } else {
            (
                vec![
                    "/etc/passwd",
                    "/etc/shadow",
                    "/etc/group",
                    "/etc/sudoers",
                    "/etc/sudoers.d",
                    "/etc/hosts",
                    "/etc/ssh",
                    "/etc/pam.d",
                    "/etc/ld.so.preload",
                    "/root/.ssh",
                    "~/.ssh",
                    "~/.bashrc",
                ],
                vec![
                    "/etc/crontab",
                    "/etc/cron.d",
                    "/etc/cron.daily",
                    "/etc/cron.hourly",
                    "/etc/cron.weekly",
                    "/etc/cron.monthly",
                    "/etc/anacrontab",
                    "/var/spool/cron",
                    "/etc/systemd/system",
                    "/lib/systemd/system",
                    "~/.config/systemd/user",
                    "/etc/rc.local",
                    "/etc/profile.d",
                    "/etc/init.d",
                ],
            )
        };
        FimConfig {
            enabled: true,
            interval_secs: 60,
            paths: paths.into_iter().map(PathBuf::from).collect(),
            persistence_paths: persistence_paths.into_iter().map(PathBuf::from).collect(),
            exclude: vec![".DS_Store".into()],
            max_file_size: 32 * 1024 * 1024,
            max_depth: 6,
            baseline: PathBuf::from("fim-baseline.json"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogsConfig {
    pub enabled: bool,
    /// Read logins from the systemd journal: `"auto"` (when systemd is
    /// running and `journalctl` works), `true` or `false`. While it is read,
    /// [`AUTH_LOG_FILES`] are not followed: the journal holds the same lines.
    pub journal: Toggle,
    /// Log files to follow (rotation-aware).
    pub files: Vec<PathBuf>,
    /// Commands whose stdout is followed line by line (e.g. macOS `log stream`).
    pub commands: Vec<String>,
    /// Read files from the beginning instead of the end on first open.
    pub from_start: bool,
    /// Where the position in the journal is kept, so that what was logged
    /// while the agent was stopped is read when it starts again.
    pub journal_cursor: PathBuf,
}

impl Default for LogsConfig {
    fn default() -> Self {
        if cfg!(target_os = "macos") {
            LogsConfig {
                enabled: true,
                journal: Toggle::Auto,
                files: vec![],
                commands: vec![
                    "log stream --style syslog --predicate 'process == \"sshd\" OR process == \"sudo\" OR process == \"su\" OR process == \"screensharingd\"'".into(),
                ],
                from_start: false,
                journal_cursor: PathBuf::from("journal-cursor"),
            }
        } else {
            LogsConfig {
                enabled: true,
                journal: Toggle::Auto,
                files: AUTH_LOG_FILES.iter().map(PathBuf::from).collect(),
                commands: vec![],
                from_start: false,
                journal_cursor: PathBuf::from("journal-cursor"),
            }
        }
    }
}

/// Where syslog daemons write logins: Debian and Ubuntu, Red Hat and its
/// relatives.
pub const AUTH_LOG_FILES: [&str; 2] = ["/var/log/auth.log", "/var/log/secure"];

/// A feature to use when the system supports it (`"auto"`), always (`true`,
/// failing without it) or never (`false`): `journal` in `[agent.logs]`,
/// `ebpf` in `[agent.process]`, `processes` in `[sensor]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Toggle {
    #[default]
    Auto,
    On,
    Off,
}

impl Serialize for Toggle {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Toggle::Auto => s.serialize_str("auto"),
            Toggle::On => s.serialize_bool(true),
            Toggle::Off => s.serialize_bool(false),
        }
    }
}

impl<'de> Deserialize<'de> for Toggle {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Bool(bool),
            Str(String),
        }
        match Raw::deserialize(d)? {
            Raw::Bool(true) => Ok(Toggle::On),
            Raw::Bool(false) => Ok(Toggle::Off),
            Raw::Str(s) if s == "auto" => Ok(Toggle::Auto),
            Raw::Str(s) => Err(serde::de::Error::custom(format!("expected \"auto\", true or false, not {s:?}"))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProcessConfig {
    pub enabled: bool,
    /// Programs reported by the kernel as they start (Linux 5.8 and later,
    /// as root), instead of polling the process table.
    pub ebpf: Toggle,
    /// How often to poll, without eBPF.
    pub interval_secs: u64,
}

impl Default for ProcessConfig {
    fn default() -> Self {
        ProcessConfig { enabled: true, ebpf: Toggle::Auto, interval_secs: 2 }
    }
}

/// Expands a leading `~/` to the user's home directory.
impl AgentConfig {
    /// `root`, unless it is the file system's own.
    pub fn host_root(&self) -> Option<&Path> {
        self.root.as_deref().filter(|r| !r.as_os_str().is_empty() && *r != Path::new("/"))
    }
}

/// Where `path`, as the host names it, is under `root` (`/etc/shadow` is at
/// `/host/etc/shadow`).
pub fn on_host(root: Option<&Path>, path: &Path) -> PathBuf {
    match root {
        Some(root) => root.join(path.strip_prefix("/").unwrap_or(path)),
        None => path.to_path_buf(),
    }
}

/// The host's name for `path`, found under `root`: the reverse of [`on_host`].
pub fn host_path(root: Option<&Path>, path: &Path) -> PathBuf {
    match root.and_then(|root| path.strip_prefix(root).ok()) {
        Some(rest) => Path::new("/").join(rest),
        None => path.to_path_buf(),
    }
}

pub fn expand_home(p: &Path) -> PathBuf {
    if let Ok(rest) = p.strip_prefix("~") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    p.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensor_takes_one_interface_or_several() {
        let sensor = |s: &str| toml::from_str::<Config>(&format!("[sensor]\n{s}")).unwrap().sensor;
        assert_eq!(sensor("interface = \"eth0\"").interface, ["eth0"]);
        assert_eq!(sensor("interface = [\"eth0\", \"br-*\"]").interface, ["eth0", "br-*"]);
        assert!(sensor("").interface.is_empty());
        let s = sensor("bpf = \"not port 22\"\n[sensor.filters]\ndocker0 = \"port 80\"\n\"br-*\" = \"not port 53\"");
        assert_eq!(s.filter_for("docker0"), Some("port 80"));
        assert_eq!(s.filter_for("br-1a2b"), Some("not port 53"));
        assert_eq!(s.filter_for("eth0"), Some("not port 22"));
        // Printed by `ids config` as it is read.
        let again: Config =
            toml::from_str(&toml::to_string(&Config { sensor: s, ..Default::default() }).unwrap()).unwrap();
        assert_eq!(again.sensor.filters.len(), 2);
    }

    #[test]
    fn journal_is_auto_true_or_false() {
        let journal =
            |v: &str| toml::from_str::<Config>(&format!("[agent.logs]\njournal = {v}")).map(|c| c.agent.logs.journal);
        assert_eq!(journal("\"auto\"").unwrap(), Toggle::Auto);
        assert_eq!(journal("true").unwrap(), Toggle::On);
        assert_eq!(journal("false").unwrap(), Toggle::Off);
        assert!(journal("\"yes\"").unwrap_err().to_string().contains("auto"));
        assert_eq!(toml::from_str::<Config>("").unwrap().agent.logs.journal, Toggle::Auto);
        // Printed by `ids config` as it is written.
        for v in ["\"auto\"", "true", "false"] {
            let printed =
                toml::to_string(&toml::from_str::<Config>(&format!("[agent.logs]\njournal = {v}")).unwrap()).unwrap();
            assert!(printed.contains(&format!("journal = {v}")), "{printed}");
        }
    }

    #[test]
    fn empty_config_is_valid() {
        let cfg: Config = toml::from_str("").unwrap();
        assert_eq!(cfg.server.listen, "127.0.0.1:8080");
        assert!(cfg.detect.vars.contains_key("HOME_NET"));
    }

    #[test]
    fn partial_override() {
        let cfg: Config = toml::from_str(
            r#"
            [detect.portscan]
            distinct_ports = 5
            [general]
            min_severity = "high"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.detect.portscan.distinct_ports, 5);
        assert_eq!(cfg.detect.portscan.window_secs, 60);
        assert_eq!(cfg.general.min_severity, Severity::High);
    }

    #[test]
    fn unknown_keys_rejected() {
        assert!(toml::from_str::<Config>("[detect.portscan]\nbogus = 1").is_err());
    }

    #[test]
    fn home_expansion() {
        std::env::set_var("HOME", "/home/test");
        assert_eq!(expand_home(Path::new("~/.ssh")), PathBuf::from("/home/test/.ssh"));
        assert_eq!(expand_home(Path::new("/etc")), PathBuf::from("/etc"));
    }

    #[test]
    fn paths_under_the_host_root() {
        let cfg: Config = toml::from_str("[agent]\nroot = \"/host\"").unwrap();
        let root = cfg.agent.host_root();
        assert_eq!(root, Some(Path::new("/host")));
        assert_eq!(on_host(root, Path::new("/etc/shadow")), PathBuf::from("/host/etc/shadow"));
        assert_eq!(host_path(root, Path::new("/host/etc/shadow")), PathBuf::from("/etc/shadow"));
        assert_eq!(host_path(root, Path::new("/host")), PathBuf::from("/"));
        assert_eq!(host_path(root, Path::new("/hostname")), PathBuf::from("/hostname"));
        for r in ["", "/"] {
            let cfg: Config = toml::from_str(&format!("[agent]\nroot = \"{r}\"")).unwrap();
            assert_eq!(cfg.agent.host_root(), None);
        }
        assert_eq!(on_host(None, Path::new("/etc/shadow")), PathBuf::from("/etc/shadow"));
        // `ids config` prints it before the tables.
        assert!(toml::to_string(&cfg).is_ok());
    }
}
