//! Pod names over a Unix socket, from the process that can ask the
//! Kubernetes API to one that cannot: in the chart's agent pod, from the
//! `host` container, which has a token, to the `network` container, which
//! parses what arrives from the network and has none.
//!
//! One JSON object per line each way, on a connection kept open:
//! `{"pod_uid": "…", "container": "3f2a1b2c3d4e"}` is answered with the
//! pod's names (`K8sPod`) or `null`.

use crate::kubernetes::PodTable;
use anyhow::{bail, Context};
use ids_core::K8sPod;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// The longest request; one is about 100 bytes.
const MAX_REQUEST: u64 = 1024;
/// The longest answer read.
const MAX_ANSWER: u64 = 64 * 1024;
/// Connections served at once.
const MAX_CLIENTS: usize = 16;
/// How long the asking side waits for an answer.
const TIMEOUT: Duration = Duration::from_millis(200);
/// Answers kept by the asking side: complete ones long, others (the pod or
/// its container not known yet) briefly.
const KEEP_NAMED: Duration = Duration::from_secs(600);
const KEEP_UNKNOWN: Duration = Duration::from_secs(2);
const MAX_CACHED: usize = 10_000;

#[derive(Debug, Serialize, Deserialize)]
struct Request {
    pod_uid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    container: Option<String>,
}

/// Answers on `path` from `table`, on threads of their own.
pub(crate) fn serve(table: Arc<RwLock<PodTable>>, path: &Path) -> anyhow::Result<()> {
    // One left by an earlier run.
    if let Ok(md) = std::fs::symlink_metadata(path) {
        if !md.file_type().is_socket() {
            bail!("{} exists and is not a socket", path.display());
        }
        std::fs::remove_file(path).with_context(|| format!("removing {}", path.display()))?;
    }
    let listener = UnixListener::bind(path).with_context(|| format!("listening on {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    tracing::info!("answering for pod names on {}", path.display());
    let active = Arc::new(AtomicUsize::new(0));
    std::thread::Builder::new().name("ids-k8s-socket".into()).spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            if active.load(Ordering::Relaxed) >= MAX_CLIENTS {
                continue;
            }
            active.fetch_add(1, Ordering::Relaxed);
            let (table, mine) = (table.clone(), active.clone());
            let spawned = std::thread::Builder::new().name("ids-k8s-client".into()).spawn(move || {
                if let Err(e) = answer(stream, &table) {
                    tracing::debug!("pod names socket: {e:#}");
                }
                mine.fetch_sub(1, Ordering::Relaxed);
            });
            if spawned.is_err() {
                active.fetch_sub(1, Ordering::Relaxed);
            }
        }
    })?;
    Ok(())
}

/// Answers one connection's requests until it closes or misbehaves.
fn answer(stream: UnixStream, table: &RwLock<PodTable>) -> anyhow::Result<()> {
    let mut out = stream.try_clone()?;
    let mut lines = BufReader::new(stream);
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = (&mut lines).take(MAX_REQUEST + 1).read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok(());
        }
        if n as u64 > MAX_REQUEST {
            bail!("a request over {MAX_REQUEST} bytes");
        }
        let req: Request = serde_json::from_slice(&line).context("a request that is not one")?;
        let names = table.read().unwrap_or_else(|e| e.into_inner()).lookup(&req.pod_uid, req.container.as_deref());
        let mut reply = serde_json::to_vec(&names)?;
        reply.push(b'\n');
        out.write_all(&reply)?;
    }
}

/// Asks the process at the other end of a socket for pod names.
pub(crate) struct AskHost {
    path: PathBuf,
    conn: Option<(UnixStream, BufReader<UnixStream>)>,
    last_try: Option<Instant>,
    /// Whether it ever answered, and whether failing was reported.
    answered: bool,
    warned: bool,
    cache: HashMap<(String, Option<String>), Cached>,
}

/// An answer, when it came, and how long it is kept.
type Cached = (Instant, Duration, Option<K8sPod>);

impl AskHost {
    pub(crate) fn new(path: PathBuf) -> AskHost {
        AskHost { path, conn: None, last_try: None, answered: false, warned: false, cache: HashMap::new() }
    }

    /// The names for a process in pod `uid`, in container `container`.
    pub(crate) fn lookup(&mut self, uid: &str, container: Option<&str>) -> Option<K8sPod> {
        let key = (uid.to_string(), container.map(str::to_string));
        if let Some((at, keep, names)) = self.cache.get(&key) {
            if at.elapsed() < *keep {
                return names.clone();
            }
        }
        match self.ask(uid, container) {
            Ok(names) => {
                if !self.answered {
                    tracing::info!("naming pods by asking {}", self.path.display());
                    self.answered = true;
                }
                let complete = names.as_ref().is_some_and(|n| n.container.is_some() || container.is_none());
                if self.cache.len() >= MAX_CACHED {
                    self.cache.clear();
                }
                self.cache
                    .insert(key, (Instant::now(), if complete { KEEP_NAMED } else { KEEP_UNKNOWN }, names.clone()));
                names
            }
            Err(e) => {
                self.conn = None;
                if !self.warned && self.answered {
                    tracing::warn!("asking {} for pod names: {e:#}", self.path.display());
                    self.warned = true;
                } else {
                    tracing::debug!("asking {} for pod names: {e:#}", self.path.display());
                }
                None
            }
        }
    }

    fn ask(&mut self, uid: &str, container: Option<&str>) -> anyhow::Result<Option<K8sPod>> {
        if self.conn.is_none() {
            // Not more than once a second while the other side is away.
            if self.last_try.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
                bail!("not connected");
            }
            self.last_try = Some(Instant::now());
            let stream = UnixStream::connect(&self.path)?;
            stream.set_read_timeout(Some(TIMEOUT))?;
            stream.set_write_timeout(Some(TIMEOUT))?;
            self.conn = Some((stream.try_clone()?, BufReader::new(stream)));
        }
        let Some((out, lines)) = self.conn.as_mut() else { bail!("not connected") };
        let mut req =
            serde_json::to_vec(&Request { pod_uid: uid.to_string(), container: container.map(str::to_string) })?;
        req.push(b'\n');
        out.write_all(&req)?;
        let mut line = Vec::new();
        let n = lines.take(MAX_ANSWER).read_until(b'\n', &mut line)?;
        if n == 0 || !line.ends_with(b"\n") {
            bail!("no answer");
        }
        Ok(serde_json::from_slice(&line)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn table() -> Arc<RwLock<PodTable>> {
        let mut t = PodTable::default();
        t.apply(
            "ADDED",
            &json!({
                "metadata": { "uid": "u1", "name": "a", "namespace": "shop" },
                "status": { "containerStatuses": [{ "name": "app", "containerID": "containerd://80d582fa1e36387c" }] }
            }),
        );
        Arc::new(RwLock::new(t))
    }

    #[test]
    fn asks_the_other_side_for_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pods.sock");
        let t = table();
        serve(t.clone(), &path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let mut ask = AskHost::new(path.clone());
        let k = ask.lookup("u1", Some("80d582fa1e36")).unwrap();
        assert_eq!((k.namespace.as_str(), k.pod.as_str(), k.container.as_deref()), ("shop", "a", Some("app")));
        assert_eq!(ask.lookup("u2", None), None);
        // A pod not known yet is asked again once the cache lets it go.
        t.write().unwrap().apply("ADDED", &json!({ "metadata": { "uid": "u2", "name": "b", "namespace": "shop" } }));
        assert_eq!(ask.lookup("u2", None), None, "cached");
        ask.cache.clear();
        assert_eq!(ask.lookup("u2", None).map(|k| k.pod), Some("b".into()));
        // A second run replaces the socket the first left.
        serve(t, &path).unwrap();
    }

    #[test]
    fn refuses_what_is_not_a_request() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pods.sock");
        serve(table(), &path).unwrap();
        for bad in [vec![b'x'; 2000], b"not json\n".to_vec()] {
            let mut s = UnixStream::connect(&path).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            s.write_all(&bad).unwrap();
            let mut rest = Vec::new();
            // Closed without an answer.
            let _ = s.read_to_end(&mut rest);
            assert!(rest.is_empty());
        }
        // Not a socket: not replaced.
        let file = dir.path().join("file");
        std::fs::write(&file, "x").unwrap();
        assert!(serve(table(), &file).is_err());
    }

    #[test]
    fn does_without_the_other_side() {
        let dir = tempfile::tempdir().unwrap();
        let mut ask = AskHost::new(dir.path().join("none.sock"));
        let started = Instant::now();
        assert_eq!(ask.lookup("u1", None), None);
        assert_eq!(ask.lookup("u1", None), None);
        assert!(started.elapsed() < Duration::from_millis(100));
    }
}
