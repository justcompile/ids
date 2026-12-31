//! Names from the Kubernetes API, for alerts:
//! - about a process in a pod (`pod_uid`): the pod's namespace and name, its
//!   workload and the container's name (`process.k8s`);
//! - with the address of a pod on this node, or of a Service's cluster IP:
//!   the pod or Service that had it at the alert's time (`src_k8s`,
//!   `dst_k8s`). Addresses are reused as pods come and go, so each is kept
//!   with when its pod started and when it stopped having it.
//!
//! In a pod with a service account token, ids lists the pods on its node
//! (`spec.nodeName`) and every Service, then watches them from each list's
//! version, as `kubectl get --watch` does. Only `get`, `list` and `watch` on
//! pods and Services are needed: a pod's ReplicaSet is named for its
//! Deployment, and the `pod-template-hash` label tells the two apart.

use crate::connections::Enricher;
use anyhow::{bail, Context};
use ids_core::config::{KubernetesConfig, Toggle};
use ids_core::{Alert, K8sEndpoint, K8sPod};
use jiff::{SignedDuration, Timestamp};
use serde_json::Value;
use std::collections::HashMap;
use std::io::BufRead;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// Where Kubernetes mounts a pod's service account token.
const ACCOUNT: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
/// Pods are remembered this long after they are deleted, for late alerts.
const KEEP_DELETED: Duration = Duration::from_secs(600);
/// A node runs 110 pods by default; this is far more.
const MAX_PODS: usize = 10_000;
/// Kubernetes is tested with 150,000 pods in a cluster.
const MAX_CLUSTER_PODS: usize = 200_000;
/// How long after a pod starts it may still be waiting for its address to be
/// reported.
const AWAIT_IP_FOR: SignedDuration = SignedDuration::from_secs(60);
/// How often deleted pods and Services are forgotten.
const SWEEP_EVERY: Duration = Duration::from_secs(10);
/// Kubernetes is tested with 10,000 Services in a cluster.
const MAX_SERVICES: usize = 50_000;
/// An address fits a pod or Service from this long before the time the API
/// gives for its start: a Service's comes from the API server's clock.
const START_SLACK: SignedDuration = SignedDuration::from_secs(5);
/// The longest line of a watch (one pod) and the largest page of a list.
const MAX_LINE: usize = 4 << 20;
const MAX_PAGE: u64 = 64 << 20;
/// The API server ends each watch after this, and ids starts another.
const WATCH_SECS: u64 = 300;

#[derive(Debug, Clone, PartialEq)]
struct Pod {
    namespace: String,
    name: String,
    workload: Option<String>,
    node: Option<String>,
    /// Container names by their id's first 12 characters.
    containers: HashMap<String, String>,
    /// Its addresses (none on the node's network), from when it started
    /// until it ended: finished, or deleted.
    ips: Vec<IpAddr>,
    started: Timestamp,
    ended: Option<Timestamp>,
    deleted: Option<Instant>,
    /// Started on its node, but its address not in the API yet.
    awaiting_ip: bool,
}

#[derive(Debug, Clone, PartialEq)]
struct Service {
    namespace: String,
    name: String,
    /// Its cluster IPs, from when it was made until it was deleted.
    ips: Vec<IpAddr>,
    started: Timestamp,
    ended: Option<Timestamp>,
    deleted: Option<Instant>,
}

/// What ids watches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Resource {
    /// On this node.
    Pods,
    /// In the cluster.
    Services,
}

impl std::fmt::Display for Resource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Resource::Pods => "pods",
            Resource::Services => "services",
        })
    }
}

/// The pods watched (this node's, or the cluster's) and the cluster's
/// Services, by UID, with their UIDs by address.
#[derive(Debug)]
pub struct PodTable {
    pods: HashMap<String, Pod>,
    services: HashMap<String, Service>,
    pod_ips: HashMap<IpAddr, Vec<String>>,
    service_ips: HashMap<IpAddr, Vec<String>>,
    /// Pods that have started but whose addresses are not known yet.
    awaiting: std::collections::HashSet<String>,
    max_pods: usize,
    swept: Option<Instant>,
}

impl Default for PodTable {
    fn default() -> PodTable {
        PodTable::with_limit(MAX_PODS)
    }
}

/// Adds `uid` to `ips`'s entries in `index`.
fn index(index: &mut HashMap<IpAddr, Vec<String>>, ips: &[IpAddr], uid: &str) {
    for ip in ips {
        let uids = index.entry(*ip).or_default();
        if !uids.iter().any(|u| u == uid) {
            uids.push(uid.to_string());
        }
    }
}

/// Whether an address held from `started` until `ended` was held at `at`.
fn held(started: Timestamp, ended: Option<Timestamp>, at: Timestamp) -> bool {
    started - START_SLACK <= at && ended.is_none_or(|e| at <= e)
}

impl PodTable {
    fn with_limit(max_pods: usize) -> PodTable {
        PodTable {
            pods: HashMap::new(),
            services: HashMap::new(),
            pod_ips: HashMap::new(),
            service_ips: HashMap::new(),
            awaiting: Default::default(),
            max_pods,
            swept: None,
        }
    }

    /// The names for a process in pod `uid`, in container `container` (a
    /// 12-character id) if known.
    pub fn lookup(&self, uid: &str, container: Option<&str>) -> Option<K8sPod> {
        let p = self.pods.get(uid)?;
        Some(K8sPod {
            namespace: p.namespace.clone(),
            pod: p.name.clone(),
            container: container.and_then(|c| p.containers.get(c).cloned()),
            workload: p.workload.clone(),
            node: p.node.clone(),
        })
    }

    /// The pod or Service that had address `ip` at `at`: of two, the later
    /// to start, as an address is given out again only once it is free.
    pub fn lookup_addr(&self, ip: IpAddr, at: Timestamp) -> Option<K8sEndpoint> {
        let uids = |index: &HashMap<IpAddr, Vec<String>>| index.get(&ip).cloned().unwrap_or_default();
        let pod = uids(&self.pod_ips)
            .iter()
            .filter_map(|uid| self.pods.get(uid))
            .filter(|p| p.ips.contains(&ip) && held(p.started, p.ended, at))
            .max_by_key(|p| p.started);
        if let Some(p) = pod {
            return Some(K8sEndpoint {
                namespace: p.namespace.clone(),
                pod: Some(p.name.clone()),
                service: None,
                workload: p.workload.clone(),
                node: p.node.clone(),
            });
        }
        let s = uids(&self.service_ips)
            .iter()
            .filter_map(|uid| self.services.get(uid))
            .filter(|s| s.ips.contains(&ip) && held(s.started, s.ended, at))
            .max_by_key(|s| s.started)?;
        Some(K8sEndpoint { namespace: s.namespace.clone(), service: Some(s.name.clone()), ..Default::default() })
    }

    /// Whether a pod started around `at` might have had an address then
    /// that the API has not given yet: the kubelet reports it after the
    /// pod's first programs may have used it.
    pub fn awaiting_address(&self, at: Timestamp) -> bool {
        self.awaiting.iter().filter_map(|uid| self.pods.get(uid)).any(|p| {
            p.awaiting_ip && p.ended.is_none() && p.started - START_SLACK <= at && at - p.started < AWAIT_IP_FOR
        })
    }

    pub fn len(&self) -> usize {
        self.pods.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pods.is_empty()
    }

    /// A pod's watch event: `ADDED`, `MODIFIED` or `DELETED`.
    #[cfg(test)]
    pub(crate) fn apply(&mut self, kind: &str, object: &Value) {
        self.apply_to(Resource::Pods, kind, object, Timestamp::now());
    }

    fn apply_to(&mut self, what: Resource, kind: &str, object: &Value, now: Timestamp) {
        if !matches!(kind, "ADDED" | "MODIFIED" | "DELETED") {
            return;
        }
        let deleted = (kind == "DELETED").then(Instant::now);
        match what {
            Resource::Pods => {
                let Some((uid, mut pod)) = parse_pod(object, now) else { return };
                if let Some(old) = self.pods.get(&uid) {
                    // Container ids stay known after their containers exit,
                    // and addresses after the status stops giving them.
                    for (id, name) in &old.containers {
                        pod.containers.entry(id.clone()).or_insert_with(|| name.clone());
                    }
                    for ip in &old.ips {
                        if !pod.ips.contains(ip) {
                            pod.ips.push(*ip);
                        }
                    }
                    pod.started = pod.started.min(old.started);
                    pod.ended = old.ended.or(pod.ended);
                }
                pod.awaiting_ip &= pod.ips.is_empty() && pod.ended.is_none() && deleted.is_none();
                if pod.awaiting_ip {
                    self.awaiting.insert(uid.clone());
                } else {
                    self.awaiting.remove(&uid);
                }
                if deleted.is_some() {
                    pod.ended.get_or_insert(now);
                    pod.deleted = deleted;
                }
                index(&mut self.pod_ips, &pod.ips, &uid);
                self.pods.insert(uid, pod);
            }
            Resource::Services => {
                let Some((uid, mut svc)) = parse_service(object, now) else { return };
                if let Some(old) = self.services.get(&uid) {
                    svc.started = svc.started.min(old.started);
                }
                if deleted.is_some() {
                    svc.ended = Some(now);
                    svc.deleted = deleted;
                }
                index(&mut self.service_ips, &svc.ips, &uid);
                self.services.insert(uid, svc);
            }
        }
        // Not on every event: a cluster's pods are many, and change often.
        if self.swept.is_none_or(|t| t.elapsed() >= SWEEP_EVERY)
            || self.pods.len() > self.max_pods
            || self.services.len() > MAX_SERVICES
        {
            self.sweep();
        }
    }

    /// A full list: those not in it are gone.
    fn replace(&mut self, what: Resource, items: &[Value]) {
        let (now, at) = (Instant::now(), Timestamp::now());
        match what {
            Resource::Pods => self.pods.values_mut().for_each(|p| {
                p.deleted.get_or_insert(now);
                p.ended.get_or_insert(at);
            }),
            Resource::Services => self.services.values_mut().for_each(|s| {
                s.deleted.get_or_insert(now);
                s.ended.get_or_insert(at);
            }),
        }
        for item in items {
            // Listed again: not deleted after all, as when a watch was down.
            let uid = item.pointer("/metadata/uid").and_then(Value::as_str).unwrap_or("");
            match what {
                Resource::Pods => {
                    if let Some(p) = self.pods.get_mut(uid) {
                        (p.deleted, p.ended) = (None, None);
                    }
                }
                Resource::Services => {
                    if let Some(s) = self.services.get_mut(uid) {
                        (s.deleted, s.ended) = (None, None);
                    }
                }
            }
            self.apply_to(what, "ADDED", item, at);
        }
    }

    /// Forgets what was deleted long ago, and the oldest deleted beyond the
    /// limits.
    fn sweep(&mut self) {
        self.swept = Some(Instant::now());
        fn trim<T>(
            map: &mut HashMap<String, T>,
            index: &mut HashMap<IpAddr, Vec<String>>,
            deleted: impl Fn(&T) -> Option<Instant>,
            max: usize,
        ) {
            map.retain(|_, v| deleted(v).is_none_or(|t| t.elapsed() < KEEP_DELETED));
            if map.len() > max {
                let mut gone: Vec<(Instant, String)> =
                    map.iter().filter_map(|(uid, v)| Some((deleted(v)?, uid.clone()))).collect();
                gone.sort();
                for (_, uid) in gone.into_iter().take(map.len() - max) {
                    map.remove(&uid);
                }
            }
            index.retain(|_, uids| {
                uids.retain(|u| map.contains_key(u));
                !uids.is_empty()
            });
        }
        trim(&mut self.pods, &mut self.pod_ips, |p| p.deleted, self.max_pods);
        trim(&mut self.services, &mut self.service_ips, |s| s.deleted, MAX_SERVICES);
        let pods = &self.pods;
        self.awaiting.retain(|uid| pods.contains_key(uid));
    }
}

fn text(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

fn time(v: Option<&Value>) -> Option<Timestamp> {
    v?.as_str()?.parse().ok()
}

/// Addresses, from `[{"ip": …}]` (`podIPs`), else a single one.
fn addresses(list: Option<&Value>, one: Option<&Value>) -> Vec<IpAddr> {
    let mut ips: Vec<IpAddr> = list
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.get("ip").or(Some(v))?.as_str()?.parse().ok())
        .collect();
    if let Some(ip) = one.and_then(Value::as_str).and_then(|s| s.parse().ok()) {
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    ips
}

/// A Service's UID, name and cluster IPs, from the API's JSON.
fn parse_service(v: &Value, now: Timestamp) -> Option<(String, Service)> {
    let meta = v.get("metadata")?;
    let spec = v.get("spec");
    // `None` for a headless Service, which has no address of its own.
    let ips = addresses(spec.and_then(|s| s.get("clusterIPs")), spec.and_then(|s| s.get("clusterIP")));
    let svc = Service {
        namespace: text(meta, "namespace")?,
        name: text(meta, "name")?,
        ips,
        started: time(meta.get("creationTimestamp")).unwrap_or(now),
        ended: None,
        deleted: None,
    };
    Some((text(meta, "uid")?, svc))
}

/// A pod's UID and names, from the API's JSON.
fn parse_pod(v: &Value, now: Timestamp) -> Option<(String, Pod)> {
    let meta = v.get("metadata")?;
    let uid = text(meta, "uid")?;
    let labels = meta.get("labels");
    let hash = labels.and_then(|l| l.get("pod-template-hash")).and_then(Value::as_str);
    let owner = meta
        .get("ownerReferences")
        .and_then(Value::as_array)
        .and_then(|o| o.iter().find(|r| r.get("controller").and_then(Value::as_bool) == Some(true)));
    let workload = owner.and_then(|o| {
        let (kind, name) = (o.get("kind")?.as_str()?, o.get("name")?.as_str()?);
        // A Deployment names its ReplicaSets `<deployment>-<pod-template-hash>`.
        let deployment =
            (kind == "ReplicaSet").then(|| hash.and_then(|h| name.strip_suffix(&format!("-{h}")))).flatten();
        Some(match deployment {
            Some(d) => format!("Deployment/{d}"),
            None => format!("{kind}/{name}"),
        })
    });
    let status = v.get("status");
    let containers = ["containerStatuses", "initContainerStatuses", "ephemeralContainerStatuses"]
        .iter()
        .filter_map(|k| status?.get(k)?.as_array())
        .flatten()
        .filter_map(|c| {
            // `containerd://<64 hex digits>`, `cri-o://…`, `docker://…`.
            let id = c.get("containerID")?.as_str()?.rsplit_once("://")?.1;
            Some((id.get(..12)?.to_string(), text(c, "name")?))
        })
        .collect();
    let spec = v.get("spec");
    // On the node's network, its address is the node's.
    let host_network = spec.and_then(|s| s.get("hostNetwork")).and_then(Value::as_bool) == Some(true);
    let ips = if host_network {
        Vec::new()
    } else {
        addresses(status.and_then(|s| s.get("podIPs")), status.and_then(|s| s.get("podIP")))
    };
    // A finished pod's address is given back, though the pod stays.
    let phase = status.and_then(|s| s.get("phase")).and_then(Value::as_str);
    // Accepted by its kubelet (a start time), and not on the node's network.
    let start_time = time(status.and_then(|s| s.get("startTime")));
    let awaiting_ip = start_time.is_some() && !host_network && ips.is_empty();
    let pod = Pod {
        namespace: text(meta, "namespace")?,
        name: text(meta, "name")?,
        workload,
        node: spec.and_then(|s| text(s, "nodeName")),
        containers,
        ips,
        started: start_time.or(time(meta.get("creationTimestamp"))).unwrap_or(now),
        ended: matches!(phase, Some("Succeeded" | "Failed")).then_some(now),
        deleted: None,
        awaiting_ip,
    };
    Some((uid, pod))
}

/// The pod or Service that had an address at a time.
pub type AddrNamer = Box<dyn FnMut(IpAddr, Timestamp) -> Option<K8sEndpoint> + Send>;

/// Names pods in alerts for this process: from the API where it can ask
/// (answering on `socket` too, for a process next to it that cannot), else
/// by asking the process at `socket`. `None` if neither.
pub fn namer(cfg: &KubernetesConfig) -> anyhow::Result<Option<Enricher>> {
    Ok(namers(cfg)?.map(|(enrich, _)| enrich))
}

/// As [`namer`], with a way to name addresses as well, from the same source.
pub fn namers(cfg: &KubernetesConfig) -> anyhow::Result<Option<(Enricher, AddrNamer)>> {
    if let Some(names) = PodNames::start(cfg)? {
        #[cfg(unix)]
        if let Some(path) = &cfg.socket {
            crate::pod_socket::serve(names.table.clone(), path)?;
        }
        return Ok(Some((names.enricher(), names.addr_namer())));
    }
    #[cfg(unix)]
    if let (Some(path), false) = (&cfg.socket, cfg.enabled == Toggle::Off) {
        // One connection for both.
        let ask = Arc::new(std::sync::Mutex::new(crate::pod_socket::AskHost::new(path.clone())));
        let for_addrs = ask.clone();
        let enrich: Enricher = Box::new(move |a: &mut Alert| {
            let mut guard = ask.lock().unwrap_or_else(|e| e.into_inner());
            let ask = std::cell::RefCell::new(&mut *guard);
            name_alert(
                a,
                |uid, container| ask.borrow_mut().lookup(uid, container),
                |ip, at| ask.borrow_mut().lookup_addr(ip, at),
            )
        });
        let addrs: AddrNamer =
            Box::new(move |ip, at| for_addrs.lock().unwrap_or_else(|e| e.into_inner()).lookup_addr(ip, at));
        return Ok(Some((enrich, addrs)));
    }
    Ok(None)
}

/// Names what `alert` is about, where not named yet: the pod of its
/// process, by `pod`, and the pods or Services of its addresses at its time,
/// by `addr`.
fn name_alert(
    alert: &mut Alert,
    mut pod: impl FnMut(&str, Option<&str>) -> Option<K8sPod>,
    mut addr: impl FnMut(IpAddr, Timestamp) -> Option<K8sEndpoint>,
) {
    if let Some(p) = alert.process.as_mut() {
        if let (Some(uid), None) = (p.pod_uid.as_deref(), &p.k8s) {
            p.k8s = pod(uid, p.container.as_deref());
        }
    }
    // The end the process's connection was made from is its pod's: known
    // from the connection itself, before the API has the pod's address.
    let own = alert.process.as_ref().and_then(|p| {
        let k = p.k8s.as_ref()?;
        let endpoint = K8sEndpoint {
            namespace: k.namespace.clone(),
            pod: Some(k.pod.clone()),
            service: None,
            workload: k.workload.clone(),
            node: k.node.clone(),
        };
        Some((p.local_ip?, endpoint))
    });
    let at = alert.timestamp;
    for (ip, k8s) in [(alert.src_ip, &mut alert.src_k8s), (alert.dst_ip, &mut alert.dst_k8s)] {
        let Some(ip) = ip.filter(|_| k8s.is_none()) else { continue };
        *k8s = match &own {
            Some((local, endpoint)) if *local == ip => Some(endpoint.clone()),
            _ => addr(ip, at),
        };
    }
}

/// The pod table, kept up to date from the API on a thread of its own.
#[derive(Clone)]
pub struct PodNames {
    table: Arc<RwLock<PodTable>>,
    stop: Arc<AtomicBool>,
}

impl PodNames {
    /// Starts watching this node's pods and the cluster's Services, as
    /// `cfg` asks: `None` where there is no API to ask (`auto` outside
    /// Kubernetes).
    pub fn start(cfg: &KubernetesConfig) -> anyhow::Result<Option<PodNames>> {
        PodNames::start_scoped(cfg, false)
    }

    /// Starts watching every pod in the cluster and its Services, as the
    /// collector does, to name what agents could not: pods on other nodes.
    pub fn start_cluster(cfg: &KubernetesConfig) -> anyhow::Result<Option<PodNames>> {
        PodNames::start_scoped(cfg, true)
    }

    fn start_scoped(cfg: &KubernetesConfig, cluster: bool) -> anyhow::Result<Option<PodNames>> {
        if cfg.enabled == Toggle::Off {
            return Ok(None);
        }
        let node = match cluster {
            true => Ok(None),
            false => cfg.node_name().map(Some).context("the node's name is unknown: set kubernetes.node or $NODE_NAME"),
        };
        let api = match node.and_then(Api::in_cluster) {
            Ok(api) => api,
            Err(e) if cfg.enabled == Toggle::Auto => {
                tracing::debug!("not naming pods: {e:#}");
                return Ok(None);
            }
            Err(e) => return Err(e.context("kubernetes.enabled = true")),
        };
        match &api.node {
            Some(node) => {
                tracing::info!("naming pods on node {node} and Services from the Kubernetes API at {}", api.base)
            }
            None => tracing::info!("naming the cluster's pods and Services from the Kubernetes API at {}", api.base),
        }
        let table = PodTable::with_limit(if cluster { MAX_CLUSTER_PODS } else { MAX_PODS });
        let names = PodNames { table: Arc::new(RwLock::new(table)), stop: Arc::new(AtomicBool::new(false)) };
        let api = Arc::new(api);
        for what in [Resource::Pods, Resource::Services] {
            let (api, table, stop) = (api.clone(), names.table.clone(), names.stop.clone());
            // Not joined: a watch may wait minutes for its next line.
            std::thread::Builder::new().name(format!("ids-k8s-{what}")).spawn(move || api.run(what, &table, &stop))?;
        }
        Ok(Some(names))
    }

    /// Adds names to an alert: its process's pod, and its addresses' pods or
    /// Services.
    pub fn name(&self, alert: &mut Alert) {
        self.name_or_wait(alert);
    }

    /// [`name`](Self::name), and whether an address left unnamed might yet
    /// be named, by a pod that had started then and whose address the API
    /// has not given yet: worth asking again shortly.
    pub fn name_or_wait(&self, alert: &mut Alert) -> bool {
        let t = self.table.read().unwrap_or_else(|e| e.into_inner());
        name_alert(alert, |uid, c| t.lookup(uid, c), |ip, at| t.lookup_addr(ip, at));
        let unnamed =
            (alert.src_ip.is_some() && alert.src_k8s.is_none()) || (alert.dst_ip.is_some() && alert.dst_k8s.is_none());
        unnamed && t.awaiting_address(alert.timestamp)
    }

    pub fn enricher(&self) -> Enricher {
        let names = self.clone();
        Box::new(move |a: &mut Alert| names.name(a))
    }

    /// Names addresses, for the anomaly detector's baselines by workload.
    pub fn addr_namer(&self) -> AddrNamer {
        let table = self.table.clone();
        Box::new(move |ip, at| table.read().unwrap_or_else(|e| e.into_inner()).lookup_addr(ip, at))
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// How a watch ended.
enum Ended {
    /// At the server's time limit, or by stopping: watch again.
    Done,
    /// The version is too old to watch from (410 Gone): list again.
    Expired,
}

struct Api {
    base: String,
    /// This node, whose pods are watched; `None` for every pod.
    node: Option<String>,
    token_file: PathBuf,
    /// For lists, with a time limit; for watches, which last minutes.
    agent: ureq::Agent,
    watch_agent: ureq::Agent,
}

impl Api {
    /// The API server from inside a pod: its address from the environment
    /// Kubernetes sets, and the service account's token and CA.
    fn in_cluster(node: Option<String>) -> anyhow::Result<Api> {
        let host = std::env::var("KUBERNETES_SERVICE_HOST").context("not in a pod (no KUBERNETES_SERVICE_HOST)")?;
        let port = std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|_| "443".into());
        let dir = Path::new(ACCOUNT);
        let token_file = dir.join("token");
        if !token_file.exists() {
            bail!("no service account token in {ACCOUNT}");
        }
        let ca = std::fs::read(dir.join("ca.crt")).with_context(|| format!("reading {ACCOUNT}/ca.crt"))?;
        let certs = ureq::tls::parse_pem(&ca)
            .filter_map(|item| match item {
                Ok(ureq::tls::PemItem::Certificate(c)) => Some(c),
                _ => None,
            })
            .collect::<Vec<_>>();
        if certs.is_empty() {
            bail!("no certificate in {ACCOUNT}/ca.crt");
        }
        let tls = ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::Specific(Arc::new(certs))).build();
        let agent = |body: Option<Duration>| -> ureq::Agent {
            ureq::Agent::config_builder()
                .tls_config(tls.clone())
                // In-cluster: never through a proxy from the environment.
                .proxy(None)
                .http_status_as_error(false)
                .timeout_connect(Some(Duration::from_secs(10)))
                .timeout_recv_response(Some(Duration::from_secs(30)))
                .timeout_recv_body(body)
                .build()
                .into()
        };
        let host = if host.contains(':') { format!("[{host}]") } else { host };
        Ok(Api {
            base: format!("https://{host}:{port}"),
            node,
            token_file,
            agent: agent(Some(Duration::from_secs(60))),
            watch_agent: agent(Some(Duration::from_secs(WATCH_SECS + 30))),
        })
    }

    /// Lists, then watches, until stopped; after an error, again with
    /// back-off.
    fn run(&self, what: Resource, table: &RwLock<PodTable>, stop: &AtomicBool) {
        let mut wait = Duration::from_secs(1);
        let mut failing = false;
        while !stop.load(Ordering::Relaxed) {
            let result = self.list(what, table).and_then(|mut version| loop {
                match self.watch(what, &version, table, stop)? {
                    (Ended::Done, v) if !stop.load(Ordering::Relaxed) => version = v,
                    (Ended::Done, _) => return Ok(()),
                    (Ended::Expired, _) => return Ok(()),
                }
            });
            match result {
                Ok(()) => {
                    wait = Duration::from_secs(1);
                    failing = false;
                }
                Err(e) => {
                    if !failing {
                        tracing::warn!("watching {what}: {e:#}; trying again");
                        failing = true;
                    } else {
                        tracing::debug!("watching {what}: {e:#}");
                    }
                    std::thread::sleep(wait);
                    wait = (wait * 2).min(Duration::from_secs(30));
                }
            }
        }
    }

    fn url(&self, what: Resource, query: &str) -> String {
        match what {
            Resource::Pods => match &self.node {
                Some(node) => {
                    format!("{}/api/v1/pods?fieldSelector=spec.nodeName%3D{}&{query}", self.base, encode(node))
                }
                None => format!("{}/api/v1/pods?{query}", self.base),
            },
            Resource::Services => format!("{}/api/v1/services?{query}", self.base),
        }
    }

    fn get(&self, agent: &ureq::Agent, url: &str) -> anyhow::Result<ureq::http::Response<ureq::Body>> {
        // Read for each request: projected tokens are replaced as they expire.
        let token = std::fs::read_to_string(&self.token_file).context("reading the service account token")?;
        Ok(agent.get(url).header("Authorization", format!("Bearer {}", token.trim())).call()?)
    }

    /// Replaces the table with a full list, and returns its version.
    fn list(&self, what: Resource, table: &RwLock<PodTable>) -> anyhow::Result<String> {
        let mut items = Vec::new();
        let mut cont = String::new();
        loop {
            let url = self.url(what, &format!("limit=500&continue={}", encode(&cont)));
            let mut resp = self.get(&self.agent, &url)?;
            let status = resp.status().as_u16();
            let body = resp.body_mut().with_config().limit(MAX_PAGE).read_to_string()?;
            if status != 200 {
                bail!("listing {what}: HTTP {status}: {}", body.chars().take(300).collect::<String>());
            }
            let page: Value = serde_json::from_str(&body).with_context(|| format!("listing {what}"))?;
            items.extend(page.get("items").and_then(Value::as_array).cloned().unwrap_or_default());
            let meta = page.get("metadata");
            cont = meta.and_then(|m| m.get("continue")).and_then(Value::as_str).unwrap_or("").to_string();
            if cont.is_empty() {
                let version = meta.and_then(|m| m.get("resourceVersion")).and_then(Value::as_str).unwrap_or("");
                let mut t = table.write().unwrap_or_else(|e| e.into_inner());
                t.replace(what, &items);
                tracing::debug!("{} {what} listed", items.len());
                return Ok(version.to_string());
            }
        }
    }

    /// Watches from `version` until the server ends the watch: how it
    /// ended, and the version reached.
    fn watch(
        &self,
        what: Resource,
        version: &str,
        table: &RwLock<PodTable>,
        stop: &AtomicBool,
    ) -> anyhow::Result<(Ended, String)> {
        let url = self.url(
            what,
            &format!(
                "watch=1&allowWatchBookmarks=true&timeoutSeconds={WATCH_SECS}&resourceVersion={}",
                encode(version)
            ),
        );
        let resp = self.get(&self.watch_agent, &url)?;
        match resp.status().as_u16() {
            200 => {}
            410 => return Ok((Ended::Expired, version.to_string())),
            s => bail!("HTTP {s}"),
        }
        let reader = resp.into_body().into_with_config().limit(u64::MAX).reader();
        let mut lines = std::io::BufReader::new(reader);
        let mut version = version.to_string();
        let mut line = Vec::new();
        while !stop.load(Ordering::Relaxed) {
            line.clear();
            let n = std::io::Read::take(&mut lines, MAX_LINE as u64 + 1).read_until(b'\n', &mut line)?;
            if n == 0 {
                return Ok((Ended::Done, version));
            }
            if line.len() > MAX_LINE {
                bail!("a watch event over {MAX_LINE} bytes");
            }
            let Ok(event) = serde_json::from_slice::<Value>(&line) else { continue };
            let kind = event.get("type").and_then(Value::as_str).unwrap_or("");
            let Some(object) = event.get("object") else { continue };
            if kind == "ERROR" {
                // A Status: 410 when the version is too old.
                if object.get("code").and_then(Value::as_u64) == Some(410) {
                    return Ok((Ended::Expired, version));
                }
                bail!("{}", object.get("message").and_then(Value::as_str).unwrap_or("error"));
            }
            if let Some(v) = object.pointer("/metadata/resourceVersion").and_then(Value::as_str) {
                version = v.to_string();
            }
            if kind != "BOOKMARK" {
                table.write().unwrap_or_else(|e| e.into_inner()).apply_to(what, kind, object, Timestamp::now());
            }
        }
        Ok((Ended::Done, version))
    }
}

/// Percent-encodes a query value.
fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pod(
        uid: &str,
        name: &str,
        owner: Option<(&str, &str)>,
        hash: Option<&str>,
        containers: &[(&str, &str)],
    ) -> Value {
        let mut labels = serde_json::Map::new();
        if let Some(h) = hash {
            labels.insert("pod-template-hash".into(), json!(h));
        }
        let owners: Vec<Value> =
            owner.iter().map(|(k, n)| json!({ "kind": k, "name": n, "controller": true, "uid": "x" })).collect();
        let statuses: Vec<Value> = containers
            .iter()
            .map(|(n, id)| json!({ "name": n, "containerID": format!("containerd://{id}") }))
            .collect();
        json!({
            "metadata": { "uid": uid, "name": name, "namespace": "shop", "labels": labels, "ownerReferences": owners },
            "spec": { "nodeName": "worker-3" },
            "status": { "containerStatuses": statuses }
        })
    }

    const ID: &str = "80d582fa1e36387c82734be6962eb212406716ba49e11524822cfaf8a4654e88";

    #[test]
    fn names_pods_containers_and_workloads() {
        let mut t = PodTable::default();
        t.apply(
            "ADDED",
            &pod("u1", "checkout-7d9c5-x2f4q", Some(("ReplicaSet", "checkout-7d9c5")), Some("7d9c5"), &[]),
        );
        let k = t.lookup("u1", Some("80d582fa1e36")).unwrap();
        assert_eq!(
            k,
            K8sPod {
                namespace: "shop".into(),
                pod: "checkout-7d9c5-x2f4q".into(),
                container: None,
                workload: Some("Deployment/checkout".into()),
                node: Some("worker-3".into()),
            }
        );
        // The container's id arrives once it has started.
        t.apply(
            "MODIFIED",
            &pod("u1", "checkout-7d9c5-x2f4q", Some(("ReplicaSet", "checkout-7d9c5")), Some("7d9c5"), &[("app", ID)]),
        );
        assert_eq!(t.lookup("u1", Some("80d582fa1e36")).unwrap().container.as_deref(), Some("app"));
        assert_eq!(t.lookup("u1", Some("ffffffffffff")).unwrap().container, None);
        // Other owners as they are; a ReplicaSet of no Deployment too.
        t.apply("ADDED", &pod("u2", "agent-x", Some(("DaemonSet", "ids-agent")), None, &[]));
        t.apply("ADDED", &pod("u3", "rs-abc", Some(("ReplicaSet", "rs")), None, &[]));
        t.apply("ADDED", &pod("u4", "bare", None, None, &[]));
        let workload = |uid| t.lookup(uid, None).unwrap().workload;
        assert_eq!(workload("u2").as_deref(), Some("DaemonSet/ids-agent"));
        assert_eq!(workload("u3").as_deref(), Some("ReplicaSet/rs"));
        assert_eq!(workload("u4"), None);
        assert_eq!(t.lookup("nope", None), None);
    }

    #[test]
    fn keeps_deleted_pods_for_late_alerts() {
        let mut t = PodTable::default();
        t.apply("ADDED", &pod("u1", "a", None, None, &[("app", ID)]));
        // Its last status no longer lists the container: still named.
        t.apply("MODIFIED", &pod("u1", "a", None, None, &[]));
        assert_eq!(t.lookup("u1", Some("80d582fa1e36")).unwrap().container.as_deref(), Some("app"));
        t.apply("DELETED", &pod("u1", "a", None, None, &[]));
        assert!(t.lookup("u1", None).is_some());
        // Long gone: forgotten.
        t.pods.get_mut("u1").unwrap().deleted = Some(Instant::now() - KEEP_DELETED * 2);
        t.sweep();
        assert!(t.lookup("u1", None).is_none());
        // A relist marks pods it lacks as deleted, and keeps those it has.
        t.apply("ADDED", &pod("u2", "b", None, None, &[]));
        t.replace(Resource::Pods, &[pod("u3", "c", None, None, &[])]);
        assert!(t.pods["u2"].deleted.is_some() && t.pods["u3"].deleted.is_none());
    }

    #[test]
    fn names_alerts_about_processes_in_pods() {
        let names = PodNames { table: Default::default(), stop: Default::default() };
        names.table.write().unwrap().apply("ADDED", &pod("u1", "a", None, None, &[("app", ID)]));
        let mut a = Alert::new(
            ids_core::AlertSource::Host,
            ids_core::DetectionKind::Signature,
            ids_core::Severity::High,
            "R",
            "t",
        );
        names.name(&mut a);
        assert!(a.process.is_none());
        a.process = Some(ids_core::AlertProcess {
            pod_uid: Some("u1".into()),
            container: Some("80d582fa1e36".into()),
            ..Default::default()
        });
        (names.enricher())(&mut a);
        let k = a.process.unwrap().k8s.unwrap();
        assert_eq!((k.namespace.as_str(), k.pod.as_str(), k.container.as_deref()), ("shop", "a", Some("app")));
    }

    fn ts(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// A pod with an address, started at `start`, in `phase`.
    fn addressed(uid: &str, name: &str, addr: &str, start: &str, phase: &str) -> Value {
        let mut p = pod(uid, name, Some(("ReplicaSet", "web-5f6d7")), Some("5f6d7"), &[]);
        p["status"]["podIP"] = json!(addr);
        p["status"]["podIPs"] = json!([{ "ip": addr }, { "ip": "fd00::7" }]);
        p["status"]["startTime"] = json!(start);
        p["status"]["phase"] = json!(phase);
        p
    }

    #[test]
    fn names_addresses_by_who_had_them_at_the_time() {
        let mut t = PodTable::default();
        let t0 = ts("2026-12-30T10:00:00Z");
        t.apply_to(
            Resource::Pods,
            "ADDED",
            &addressed("u1", "web-a", "10.244.1.7", "2026-12-30T10:00:00Z", "Running"),
            t0,
        );
        fn at(t: &PodTable, s: &str) -> Option<String> {
            t.lookup_addr(ip("10.244.1.7"), ts(s)).map(|k| k.pod.unwrap())
        }
        assert_eq!(at(&t, "2026-12-30T10:00:30Z").as_deref(), Some("web-a"));
        let k = t.lookup_addr(ip("fd00::7"), ts("2026-12-30T10:00:30Z")).unwrap();
        assert_eq!(
            k,
            K8sEndpoint {
                namespace: "shop".into(),
                pod: Some("web-a".into()),
                service: None,
                workload: Some("Deployment/web".into()),
                node: Some("worker-3".into()),
            }
        );
        // Before it started: no one.
        assert_eq!(at(&t, "2026-12-30T09:59:00Z"), None);
        // It finishes at 10:01, and its address goes to another pod at 10:02.
        let t1 = ts("2026-12-30T10:01:00Z");
        t.apply_to(
            Resource::Pods,
            "MODIFIED",
            &addressed("u1", "web-a", "10.244.1.7", "2026-12-30T10:00:00Z", "Succeeded"),
            t1,
        );
        t.apply_to(
            Resource::Pods,
            "ADDED",
            &addressed("u2", "web-b", "10.244.1.7", "2026-12-30T10:02:00Z", "Running"),
            t1,
        );
        assert_eq!(at(&t, "2026-12-30T10:00:59Z").as_deref(), Some("web-a"));
        assert_eq!(at(&t, "2026-12-30T10:01:30Z"), None);
        assert_eq!(at(&t, "2026-12-30T10:03:00Z").as_deref(), Some("web-b"));
        // Deleted: the address is still named for the time it had it.
        t.apply_to(
            Resource::Pods,
            "DELETED",
            &addressed("u2", "web-b", "10.244.1.7", "2026-12-30T10:02:00Z", "Running"),
            ts("2026-12-30T10:05:00Z"),
        );
        assert_eq!(at(&t, "2026-12-30T10:04:00Z").as_deref(), Some("web-b"));
        assert_eq!(at(&t, "2026-12-30T10:06:00Z"), None);
        // On the node's network: not named by its address, the node's.
        let mut host = addressed("u3", "agent", "172.18.0.2", "2026-12-30T10:00:00Z", "Running");
        host["spec"]["hostNetwork"] = json!(true);
        t.apply_to(Resource::Pods, "ADDED", &host, t0);
        assert_eq!(t.lookup_addr(ip("172.18.0.2"), ts("2026-12-30T10:00:30Z")), None);
    }

    #[test]
    fn names_the_cluster_s_pods_by_address() {
        // Many pods, as a collector watching the cluster has: found by the
        // index, which forgets them with the pods.
        let mut t = PodTable::with_limit(MAX_CLUSTER_PODS);
        let t0 = ts("2026-12-30T10:00:00Z");
        for i in 0..2000 {
            let addr = format!("10.{}.{}.{}", 1 + i / 65536, (i / 256) % 256, i % 256);
            let p = addressed(&format!("u{i}"), &format!("p{i}"), &addr, "2026-12-30T10:00:00Z", "Running");
            t.apply_to(Resource::Pods, "ADDED", &p, t0);
        }
        // 7 * 256 + 207 = 1999.
        let k = t.lookup_addr(ip("10.1.7.207"), ts("2026-12-30T10:00:30Z")).unwrap();
        assert_eq!(k.pod.as_deref(), Some("p1999"));
        assert_eq!(t.pod_ips[&ip("10.1.7.207")], ["u1999"]);
        t.apply_to(
            Resource::Pods,
            "DELETED",
            &addressed("u5", "p5", "10.1.0.5", "2026-12-30T10:00:00Z", "Running"),
            t0,
        );
        t.pods.get_mut("u5").unwrap().deleted = Some(Instant::now() - KEEP_DELETED * 2);
        t.sweep();
        assert!(!t.pod_ips.contains_key(&ip("10.1.0.5")));
        assert!(t.pod_ips.contains_key(&ip("10.1.0.6")));
    }

    #[test]
    fn knows_when_an_address_may_yet_be_named() {
        let names = PodNames { table: Default::default(), stop: Default::default() };
        let t0 = ts("2026-12-30T10:00:00Z");
        let mut a = Alert::new(
            ids_core::AlertSource::Network,
            ids_core::DetectionKind::Signature,
            ids_core::Severity::High,
            "R",
            "t",
        );
        a.timestamp = ts("2026-12-30T10:00:01Z");
        a.src_ip = Some(ip("10.244.1.7"));
        assert!(!names.name_or_wait(&mut a.clone()));
        // Started, its address not reported yet: worth waiting for.
        let mut p = addressed("u1", "web-a", "10.244.1.7", "2026-12-30T10:00:00Z", "Running");
        p["status"].as_object_mut().unwrap().retain(|k, _| k != "podIP" && k != "podIPs");
        names.table.write().unwrap().apply_to(Resource::Pods, "ADDED", &p, t0);
        assert!(names.name_or_wait(&mut a.clone()));
        // Not for an alert long after it started.
        let mut late = a.clone();
        late.timestamp = ts("2026-12-30T10:05:00Z");
        assert!(!names.name_or_wait(&mut late));
        // Its address arrives: named, and nothing left to wait for.
        let p = addressed("u1", "web-a", "10.244.1.7", "2026-12-30T10:00:00Z", "Running");
        names.table.write().unwrap().apply_to(Resource::Pods, "MODIFIED", &p, t0);
        assert!(!names.name_or_wait(&mut a));
        assert_eq!(a.src_k8s.unwrap().pod.as_deref(), Some("web-a"));
    }

    #[test]
    fn names_service_addresses() {
        let mut t = PodTable::default();
        let svc = |uid: &str, name: &str, ips: Value| {
            json!({
                "metadata": { "uid": uid, "name": name, "namespace": "pay", "creationTimestamp": "2026-12-30T09:00:00Z" },
                "spec": { "clusterIP": ips[0], "clusterIPs": ips }
            })
        };
        let t0 = ts("2026-12-30T10:00:00Z");
        t.apply_to(Resource::Services, "ADDED", &svc("s1", "api", json!(["10.96.4.2", "fd00:96::2"])), t0);
        t.apply_to(Resource::Services, "ADDED", &svc("s2", "db", json!(["None"])), t0);
        let k = t.lookup_addr(ip("fd00:96::2"), t0).unwrap();
        assert_eq!((k.namespace.as_str(), k.service.as_deref(), k.pod.as_deref()), ("pay", Some("api"), None));
        assert_eq!(k.to_string(), "service pay/api");
        assert!(t.lookup_addr(ip("10.96.4.2"), ts("2026-12-30T08:00:00Z")).is_none());
        // Deleted at 10:00: named until then.
        t.apply_to(Resource::Services, "DELETED", &svc("s1", "api", json!(["10.96.4.2"])), t0);
        assert!(t.lookup_addr(ip("10.96.4.2"), ts("2026-12-30T09:59:00Z")).is_some());
        assert!(t.lookup_addr(ip("10.96.4.2"), ts("2026-12-30T10:00:01Z")).is_none());
        // A relist keeps what it lists, and ends the rest.
        t.apply_to(Resource::Services, "ADDED", &svc("s3", "web", json!(["10.96.4.3"])), t0);
        t.replace(Resource::Services, &[svc("s3", "web", json!(["10.96.4.3"]))]);
        assert!(t.services["s3"].ended.is_none() && t.services["s3"].deleted.is_none());
        assert_eq!(t.services.len(), 3);
    }

    #[test]
    fn names_alerts_by_their_addresses() {
        let names = PodNames { table: Default::default(), stop: Default::default() };
        names.table.write().unwrap().apply_to(
            Resource::Pods,
            "ADDED",
            &addressed("u1", "web-a", "10.244.1.7", "2026-12-30T10:00:00Z", "Running"),
            ts("2026-12-30T10:00:00Z"),
        );
        let mut a = Alert::new(
            ids_core::AlertSource::Network,
            ids_core::DetectionKind::Signature,
            ids_core::Severity::High,
            "R",
            "t",
        );
        a.timestamp = ts("2026-12-30T10:00:10Z");
        a.src_ip = Some(ip("10.244.1.7"));
        a.dst_ip = Some(ip("93.184.216.34"));
        names.name(&mut a);
        assert_eq!(a.src_k8s.unwrap().pod.as_deref(), Some("web-a"));
        assert_eq!(a.dst_k8s, None);
        // From a pod whose address the API has not given yet: named by the
        // connection its process was matched to.
        names.table.write().unwrap().apply("ADDED", &pod("u2", "new", None, None, &[]));
        a.src_ip = Some(ip("10.244.1.8"));
        a.src_k8s = None;
        a.dst_k8s = None;
        a.process = Some(ids_core::AlertProcess {
            pod_uid: Some("u2".into()),
            local_ip: Some(ip("10.244.1.8")),
            ..Default::default()
        });
        names.name(&mut a);
        assert_eq!(a.process.as_ref().unwrap().k8s.as_ref().unwrap().pod, "new");
        assert_eq!(a.src_k8s.unwrap().pod.as_deref(), Some("new"));
        assert_eq!(a.dst_k8s, None);
    }

    #[test]
    fn is_off_outside_kubernetes() {
        // `auto` without the environment a pod has.
        if std::env::var_os("KUBERNETES_SERVICE_HOST").is_none() {
            assert!(PodNames::start(&KubernetesConfig::default()).unwrap().is_none());
            let on = KubernetesConfig { enabled: Toggle::On, node: Some("n".into()), socket: None };
            assert!(PodNames::start(&on).is_err());
        }
        assert_eq!(encode("spec.nodeName=a b/c"), "spec.nodeName%3Da%20b%2Fc");
    }
}
