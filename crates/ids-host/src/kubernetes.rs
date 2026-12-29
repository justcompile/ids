//! Names for the pods on this node, from the Kubernetes API: an alert about a
//! process in a pod (`pod_uid`) gets the pod's namespace and name, its
//! workload and the container's name.
//!
//! In a pod with a service account token, ids lists the pods on its node
//! (`spec.nodeName`), then watches them from that list's version, as
//! `kubectl get pods --watch` does. Only `get`, `list` and `watch` on pods
//! are needed: a pod's ReplicaSet is named for its Deployment, and the
//! `pod-template-hash` label tells the two apart.

use crate::connections::Enricher;
use anyhow::{bail, Context};
use ids_core::config::{KubernetesConfig, Toggle};
use ids_core::{Alert, K8sPod};
use serde_json::Value;
use std::collections::HashMap;
use std::io::BufRead;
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
    deleted: Option<Instant>,
}

/// The pods on this node, by UID.
#[derive(Debug, Default)]
pub struct PodTable {
    pods: HashMap<String, Pod>,
}

impl PodTable {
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

    pub fn len(&self) -> usize {
        self.pods.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pods.is_empty()
    }

    /// A watch event: `ADDED`, `MODIFIED` or `DELETED`.
    pub(crate) fn apply(&mut self, kind: &str, object: &Value) {
        let Some((uid, mut pod)) = parse_pod(object) else { return };
        match kind {
            "ADDED" | "MODIFIED" => {
                // Container ids stay known after their containers exit.
                if let Some(old) = self.pods.get(&uid) {
                    for (id, name) in &old.containers {
                        pod.containers.entry(id.clone()).or_insert_with(|| name.clone());
                    }
                }
                self.pods.insert(uid, pod);
            }
            "DELETED" => {
                pod.deleted = Some(Instant::now());
                self.pods.insert(uid, pod);
            }
            _ => {}
        }
        self.sweep();
    }

    /// A full list: pods not in it are gone.
    fn replace(&mut self, items: &[Value]) {
        let now = Instant::now();
        for p in self.pods.values_mut() {
            p.deleted.get_or_insert(now);
        }
        for item in items {
            self.apply("ADDED", item);
        }
    }

    /// Forgets pods deleted long ago, and the oldest deleted beyond the limit.
    fn sweep(&mut self) {
        self.pods.retain(|_, p| p.deleted.is_none_or(|t| t.elapsed() < KEEP_DELETED));
        if self.pods.len() > MAX_PODS {
            let mut gone: Vec<(Instant, String)> =
                self.pods.iter().filter_map(|(uid, p)| Some((p.deleted?, uid.clone()))).collect();
            gone.sort();
            for (_, uid) in gone.into_iter().take(self.pods.len() - MAX_PODS) {
                self.pods.remove(&uid);
            }
        }
    }
}

/// A pod's UID and names, from the API's JSON.
fn parse_pod(v: &Value) -> Option<(String, Pod)> {
    let meta = v.get("metadata")?;
    let text = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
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
    let pod = Pod {
        namespace: text(meta, "namespace")?,
        name: text(meta, "name")?,
        workload,
        node: v.get("spec").and_then(|s| text(s, "nodeName")),
        containers,
        deleted: None,
    };
    Some((uid, pod))
}

/// Names pods in alerts for this process: from the API where it can ask
/// (answering on `socket` too, for a process next to it that cannot), else
/// by asking the process at `socket`. `None` if neither.
pub fn namer(cfg: &KubernetesConfig) -> anyhow::Result<Option<Enricher>> {
    if let Some(names) = PodNames::start(cfg)? {
        #[cfg(unix)]
        if let Some(path) = &cfg.socket {
            crate::pod_socket::serve(names.table.clone(), path)?;
        }
        return Ok(Some(names.enricher()));
    }
    #[cfg(unix)]
    if let (Some(path), false) = (&cfg.socket, cfg.enabled == Toggle::Off) {
        let mut ask = crate::pod_socket::AskHost::new(path.clone());
        return Ok(Some(Box::new(move |a: &mut Alert| {
            let Some(p) = a.process.as_mut() else { return };
            if let (Some(uid), None) = (p.pod_uid.as_deref(), &p.k8s) {
                p.k8s = ask.lookup(uid, p.container.as_deref());
            }
        })));
    }
    Ok(None)
}

/// The pod table, kept up to date from the API on a thread of its own.
#[derive(Clone)]
pub struct PodNames {
    table: Arc<RwLock<PodTable>>,
    stop: Arc<AtomicBool>,
}

impl PodNames {
    /// Starts watching this node's pods, as `cfg` asks: `None` where there
    /// is no API to ask (`auto` outside Kubernetes).
    pub fn start(cfg: &KubernetesConfig) -> anyhow::Result<Option<PodNames>> {
        if cfg.enabled == Toggle::Off {
            return Ok(None);
        }
        let api = match Api::in_cluster(cfg.node_name()) {
            Ok(api) => api,
            Err(e) if cfg.enabled == Toggle::Auto => {
                tracing::debug!("not naming pods: {e:#}");
                return Ok(None);
            }
            Err(e) => return Err(e.context("kubernetes.enabled = true")),
        };
        tracing::info!("naming pods on node {} from the Kubernetes API at {}", api.node, api.base);
        let names = PodNames { table: Default::default(), stop: Arc::new(AtomicBool::new(false)) };
        let (table, stop) = (names.table.clone(), names.stop.clone());
        // Not joined: a watch may wait minutes for its next line.
        std::thread::Builder::new().name("ids-k8s".into()).spawn(move || api.run(&table, &stop))?;
        Ok(Some(names))
    }

    /// Adds the pod's names to an alert about a process in a pod.
    pub fn name(&self, alert: &mut Alert) {
        let Some(p) = alert.process.as_mut() else { return };
        let Some(uid) = p.pod_uid.as_deref() else { return };
        if p.k8s.is_none() {
            p.k8s = self.table.read().unwrap_or_else(|e| e.into_inner()).lookup(uid, p.container.as_deref());
        }
    }

    pub fn enricher(&self) -> Enricher {
        let names = self.clone();
        Box::new(move |a: &mut Alert| names.name(a))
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
    node: String,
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
        let node = node.context("the node's name is unknown: set kubernetes.node or $NODE_NAME")?;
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
    fn run(self, table: &RwLock<PodTable>, stop: &AtomicBool) {
        let mut wait = Duration::from_secs(1);
        let mut failing = false;
        while !stop.load(Ordering::Relaxed) {
            let result = self.list(table).and_then(|mut version| loop {
                match self.watch(&version, table, stop)? {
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
                        tracing::warn!("watching pods: {e:#}; trying again");
                        failing = true;
                    } else {
                        tracing::debug!("watching pods: {e:#}");
                    }
                    std::thread::sleep(wait);
                    wait = (wait * 2).min(Duration::from_secs(30));
                }
            }
        }
    }

    fn pods_url(&self, query: &str) -> String {
        format!("{}/api/v1/pods?fieldSelector=spec.nodeName%3D{}&{query}", self.base, encode(&self.node))
    }

    fn get(&self, agent: &ureq::Agent, url: &str) -> anyhow::Result<ureq::http::Response<ureq::Body>> {
        // Read for each request: projected tokens are replaced as they expire.
        let token = std::fs::read_to_string(&self.token_file).context("reading the service account token")?;
        Ok(agent.get(url).header("Authorization", format!("Bearer {}", token.trim())).call()?)
    }

    /// Replaces the table with a full list, and returns its version.
    fn list(&self, table: &RwLock<PodTable>) -> anyhow::Result<String> {
        let mut items = Vec::new();
        let mut cont = String::new();
        loop {
            let url = self.pods_url(&format!("limit=500&continue={}", encode(&cont)));
            let mut resp = self.get(&self.agent, &url)?;
            let status = resp.status().as_u16();
            let body = resp.body_mut().with_config().limit(MAX_PAGE).read_to_string()?;
            if status != 200 {
                bail!("listing pods: HTTP {status}: {}", body.chars().take(300).collect::<String>());
            }
            let page: Value = serde_json::from_str(&body).context("listing pods")?;
            items.extend(page.get("items").and_then(Value::as_array).cloned().unwrap_or_default());
            let meta = page.get("metadata");
            cont = meta.and_then(|m| m.get("continue")).and_then(Value::as_str).unwrap_or("").to_string();
            if cont.is_empty() {
                let version = meta.and_then(|m| m.get("resourceVersion")).and_then(Value::as_str).unwrap_or("");
                let mut t = table.write().unwrap_or_else(|e| e.into_inner());
                t.replace(&items);
                tracing::debug!("{} pods on this node", t.len());
                return Ok(version.to_string());
            }
        }
    }

    /// Watches from `version` until the server ends the watch: how it
    /// ended, and the version reached.
    fn watch(&self, version: &str, table: &RwLock<PodTable>, stop: &AtomicBool) -> anyhow::Result<(Ended, String)> {
        let url = self.pods_url(&format!(
            "watch=1&allowWatchBookmarks=true&timeoutSeconds={WATCH_SECS}&resourceVersion={}",
            encode(version)
        ));
        let resp = self.get(&self.watch_agent, &url)?;
        match resp.status().as_u16() {
            200 => {}
            410 => return Ok((Ended::Expired, version.to_string())),
            s => bail!("watching pods: HTTP {s}"),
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
                bail!("watching pods: {}", object.get("message").and_then(Value::as_str).unwrap_or("error"));
            }
            if let Some(v) = object.pointer("/metadata/resourceVersion").and_then(Value::as_str) {
                version = v.to_string();
            }
            if kind != "BOOKMARK" {
                table.write().unwrap_or_else(|e| e.into_inner()).apply(kind, object);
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
        t.replace(&[pod("u3", "c", None, None, &[])]);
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
