//! File integrity monitoring.
//!
//! Each scan walks the configured paths and compares SHA-256, size, mode and
//! ownership with the stored baseline. Content is only re-hashed when size,
//! mtime or ctime changed (ctime cannot be set from user space, so this is
//! not defeated by `touch -r`). The first scan silently builds the baseline.

use anyhow::Context;
use ids_core::config::{expand_home, host_path, on_host, FimConfig};
use ids_core::{FileChangeKind, HostEvent};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{File, Metadata};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FileMeta {
    pub sha256: Option<String>,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: i64,
    pub ctime: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
    pub category: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct BaselineFile {
    version: u32,
    files: BTreeMap<String, FileMeta>,
}

pub struct FimScanner {
    cfg: FimConfig,
    /// The host's file system, in a container (`[agent] root`).
    root: Option<PathBuf>,
    baseline: BTreeMap<String, FileMeta>,
    initialized: bool,
}

#[cfg(unix)]
fn unix_meta(m: &Metadata) -> (u32, u32, u32, i64, i64) {
    use std::os::unix::fs::MetadataExt;
    (m.mode() & 0o7777, m.uid(), m.gid(), m.mtime(), m.ctime())
}

#[cfg(not(unix))]
fn unix_meta(m: &Metadata) -> (u32, u32, u32, i64, i64) {
    let mtime =
        m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs() as i64);
    (0, 0, 0, mtime, mtime)
}

/// Every account's home directory when running as root on Linux, where the
/// agent looks after the whole machine: the host's, under `root`. Read for
/// each scan, so new accounts are covered. (`/etc/passwd` does not list the
/// people who use a Mac.)
#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
fn homes(root: Option<&Path>) -> Vec<PathBuf> {
    #[cfg(target_os = "linux")]
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        let passwd = on_host(root, Path::new("/etc/passwd"));
        return passwd_homes(&std::fs::read_to_string(passwd).unwrap_or_default());
    }
    Vec::new()
}

#[cfg(any(target_os = "linux", test))]
fn passwd_homes(passwd: &str) -> Vec<PathBuf> {
    let home = |line: &str| line.split(':').nth(5).filter(|h| h.starts_with('/')).map(PathBuf::from);
    let homes: std::collections::BTreeSet<_> = passwd.lines().filter_map(home).collect();
    homes.into_iter().collect()
}

/// `~/x` for each of `homes`, or for the current user if there are none.
fn expand_homes(p: &Path, homes: &[PathBuf]) -> Vec<PathBuf> {
    match p.strip_prefix("~") {
        Ok(rest) if !homes.is_empty() => homes.iter().map(|h| h.join(rest)).collect(),
        _ => vec![expand_home(p)],
    }
}

fn hash_file(path: &Path) -> std::io::Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

impl FimScanner {
    pub fn new(cfg: FimConfig) -> anyhow::Result<Self> {
        let mut s = FimScanner { cfg, root: None, baseline: BTreeMap::new(), initialized: false };
        if s.cfg.baseline.exists() {
            let text = std::fs::read_to_string(&s.cfg.baseline)
                .with_context(|| format!("reading FIM baseline {}", s.cfg.baseline.display()))?;
            let b: BaselineFile = serde_json::from_str(&text)
                .with_context(|| format!("parsing FIM baseline {}", s.cfg.baseline.display()))?;
            tracing::info!("loaded FIM baseline with {} files", b.files.len());
            s.baseline = b.files;
            s.initialized = true;
        }
        Ok(s)
    }

    /// Watches the host's files under `root` rather than this file system's.
    pub fn with_root(mut self, root: Option<&Path>) -> Self {
        self.root = root.map(Path::to_path_buf);
        self
    }

    pub fn tracked(&self) -> usize {
        self.baseline.len()
    }

    fn excluded(&self, p: &Path) -> bool {
        let s = p.to_string_lossy();
        self.cfg.exclude.iter().any(|e| !e.is_empty() && s.contains(e.as_str()))
    }

    /// The host's names for the files to watch.
    fn targets(&self) -> Vec<(PathBuf, &'static str)> {
        let homes = homes(self.root.as_deref());
        let expand = |paths: &[PathBuf], category| -> Vec<_> {
            paths.iter().flat_map(|p| expand_homes(p, &homes)).map(|p| (p, category)).collect()
        };
        [expand(&self.cfg.paths, "integrity"), expand(&self.cfg.persistence_paths, "persistence")].concat()
    }

    /// Walks all targets and returns the current state.
    fn snapshot(&self) -> BTreeMap<String, FileMeta> {
        let mut out = BTreeMap::new();
        let host = |p: &Path| host_path(self.root.as_deref(), p);
        for (target, category) in self.targets() {
            let target = on_host(self.root.as_deref(), &target);
            if std::fs::symlink_metadata(&target).is_err() {
                continue;
            }
            let walker = walkdir::WalkDir::new(&target).follow_links(false).max_depth(self.cfg.max_depth);
            for entry in walker.into_iter().filter_entry(|e| !self.excluded(&host(e.path()))) {
                let entry = match entry {
                    Ok(e) => e,
                    Err(e) => {
                        tracing::debug!("fim: {e}");
                        continue;
                    }
                };
                if entry.file_type().is_dir() {
                    continue;
                }
                let path = entry.path();
                let key = host(path).to_string_lossy().into_owned();
                let Ok(md) = std::fs::symlink_metadata(path) else { continue };
                let (mode, uid, gid, mtime, ctime) = unix_meta(&md);
                let link_target = if md.file_type().is_symlink() {
                    std::fs::read_link(path).ok().map(|t| t.to_string_lossy().into_owned())
                } else {
                    None
                };
                // Reuse the previous hash when nothing suggests content changed.
                let prev = self.baseline.get(&key);
                let unchanged = prev
                    .is_some_and(|p| p.size == md.len() && p.mtime == mtime && p.ctime == ctime && p.sha256.is_some());
                let sha256 = if md.file_type().is_symlink() {
                    None
                } else if unchanged {
                    prev.and_then(|p| p.sha256.clone())
                } else if md.len() <= self.cfg.max_file_size {
                    match hash_file(path) {
                        Ok(h) => Some(h),
                        Err(e) => {
                            tracing::debug!("fim: cannot hash {key}: {e}");
                            None
                        }
                    }
                } else {
                    None
                };
                // A file can be under both an integrity and a persistence root;
                // persistence wins.
                let category = match out.get(&key) {
                    Some(FileMeta { category: c, .. }) if c == "persistence" => "persistence",
                    _ => category,
                };
                out.insert(
                    key,
                    FileMeta {
                        sha256,
                        size: md.len(),
                        mode,
                        uid,
                        gid,
                        mtime,
                        ctime,
                        link_target,
                        category: category.to_string(),
                    },
                );
            }
        }
        out
    }

    /// Scans and returns change events. The first scan (with no stored
    /// baseline) records the baseline and returns nothing.
    pub fn scan(&mut self) -> Vec<HostEvent> {
        let current = self.snapshot();
        let mut events = Vec::new();
        let ts = Timestamp::now();
        if self.initialized {
            for (path, now) in &current {
                match self.baseline.get(path) {
                    None => events.push(HostEvent::FileChange {
                        ts,
                        path: path.clone(),
                        change: FileChangeKind::Created,
                        category: now.category.clone(),
                        old_hash: None,
                        new_hash: now.sha256.clone(),
                        details: Some(format!("mode {:o} uid {} size {}", now.mode, now.uid, now.size)),
                    }),
                    Some(old) => {
                        let content_changed = match (&old.sha256, &now.sha256) {
                            (Some(a), Some(b)) => a != b,
                            // Unreadable or oversized: fall back to size/mtime.
                            _ => old.size != now.size || old.mtime != now.mtime,
                        } || old.link_target != now.link_target;
                        let perm_changed = old.mode != now.mode || old.uid != now.uid || old.gid != now.gid;
                        if content_changed || perm_changed {
                            let mut details = Vec::new();
                            if old.mode != now.mode {
                                let mut d = format!("mode {:o} -> {:o}", old.mode, now.mode);
                                if now.mode & 0o6000 != 0 && old.mode & 0o6000 == 0 {
                                    d.push_str(" (setuid/setgid added)");
                                }
                                details.push(d);
                            }
                            if old.uid != now.uid || old.gid != now.gid {
                                details.push(format!("owner {}:{} -> {}:{}", old.uid, old.gid, now.uid, now.gid));
                            }
                            if old.size != now.size {
                                details.push(format!("size {} -> {}", old.size, now.size));
                            }
                            if old.link_target != now.link_target {
                                details.push(format!("symlink -> {}", now.link_target.as_deref().unwrap_or("?")));
                            }
                            events.push(HostEvent::FileChange {
                                ts,
                                path: path.clone(),
                                change: if content_changed {
                                    FileChangeKind::Modified
                                } else {
                                    FileChangeKind::Permissions
                                },
                                category: now.category.clone(),
                                old_hash: old.sha256.clone(),
                                new_hash: now.sha256.clone(),
                                details: (!details.is_empty()).then(|| details.join("; ")),
                            });
                        }
                    }
                }
            }
            for (path, old) in &self.baseline {
                if !current.contains_key(path) {
                    events.push(HostEvent::FileChange {
                        ts,
                        path: path.clone(),
                        change: FileChangeKind::Deleted,
                        category: old.category.clone(),
                        old_hash: old.sha256.clone(),
                        new_hash: None,
                        details: None,
                    });
                }
            }
        }
        let changed = !self.initialized || current != self.baseline;
        self.baseline = current;
        self.initialized = true;
        if changed {
            if let Err(e) = self.save() {
                tracing::warn!("saving FIM baseline: {e:#}");
            }
        }
        events
    }

    fn save(&self) -> anyhow::Result<()> {
        // Paths and hashes of the system's most sensitive files.
        let body = BaselineFile { version: 1, files: self.baseline.clone() };
        ids_core::util::write_private(&self.cfg.baseline, &serde_json::to_vec_pretty(&body)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scanner(dir: &Path) -> FimScanner {
        let cfg = FimConfig {
            paths: vec![dir.join("etc")],
            persistence_paths: vec![dir.join("LaunchAgents")],
            baseline: dir.join("state/baseline.json"),
            exclude: vec!["ignored".into()],
            ..Default::default()
        };
        FimScanner::new(cfg).unwrap()
    }

    fn kinds(evs: &[HostEvent]) -> Vec<(String, FileChangeKind, String)> {
        let mut v: Vec<_> = evs
            .iter()
            .map(|e| match e {
                HostEvent::FileChange { path, change, category, .. } => {
                    (Path::new(path).file_name().unwrap().to_string_lossy().into_owned(), *change, category.clone())
                }
                _ => unreachable!(),
            })
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }

    #[test]
    fn detects_changes() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        std::fs::create_dir_all(d.join("etc/sub")).unwrap();
        std::fs::create_dir_all(d.join("LaunchAgents")).unwrap();
        std::fs::write(d.join("etc/hosts"), "127.0.0.1 localhost\n").unwrap();
        std::fs::write(d.join("etc/sub/passwd"), "root:x:0:0\n").unwrap();
        std::fs::write(d.join("etc/remove-me"), "x").unwrap();
        std::fs::write(d.join("etc/ignored.log"), "x").unwrap();

        let mut s = scanner(d);
        assert!(s.scan().is_empty(), "first scan builds the baseline");
        assert_eq!(s.tracked(), 3);
        assert!(s.scan().is_empty(), "no changes, no events");

        std::fs::write(d.join("etc/hosts"), "127.0.0.1 localhost\n6.6.6.6 bank.com\n").unwrap();
        std::fs::remove_file(d.join("etc/remove-me")).unwrap();
        std::fs::write(d.join("LaunchAgents/com.evil.plist"), "<plist/>").unwrap();
        std::fs::write(d.join("etc/ignored.log"), "changed").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(d.join("etc/sub/passwd"), std::fs::Permissions::from_mode(0o4755)).unwrap();
        }

        let evs = s.scan();
        let mut expected = vec![
            ("com.evil.plist".to_string(), FileChangeKind::Created, "persistence".to_string()),
            ("hosts".to_string(), FileChangeKind::Modified, "integrity".to_string()),
            ("remove-me".to_string(), FileChangeKind::Deleted, "integrity".to_string()),
        ];
        #[cfg(unix)]
        expected.push(("passwd".to_string(), FileChangeKind::Permissions, "integrity".to_string()));
        expected.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(kinds(&evs), expected);
        #[cfg(unix)]
        {
            let perm = evs.iter().find(|e| e.field("change").as_deref() == Some("permissions")).unwrap();
            assert!(perm.field("details").unwrap().contains("setuid"));
        }

        // A new scanner instance picks up the persisted baseline.
        let mut s2 = scanner(d);
        assert!(s2.scan().is_empty());
    }

    #[test]
    fn home_paths_cover_every_account() {
        let homes = passwd_homes(
            "root:x:0:0:root:/root:/bin/bash\nal:x:1000:1000::/home/al:/bin/bash\n\
             daemon:x:2:2::/sbin:/sbin/nologin\nbin:x:1:1::/sbin:/sbin/nologin\nbroken\nnohome:x:3:3:::",
        );
        assert_eq!(homes, ["/home/al", "/root", "/sbin"].map(PathBuf::from));
        let keys = expand_homes(Path::new("~/.ssh"), &homes);
        assert_eq!(keys, ["/home/al/.ssh", "/root/.ssh", "/sbin/.ssh"].map(PathBuf::from));
        assert_eq!(expand_homes(Path::new("/etc/hosts"), &homes), [PathBuf::from("/etc/hosts")]);
        assert_eq!(expand_homes(Path::new("~/.ssh"), &[]), [expand_home(Path::new("~/.ssh"))]);
    }

    #[test]
    fn watches_the_host_under_its_root() {
        let host = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(host.path().join("etc")).unwrap();
        std::fs::write(host.path().join("etc/passwd"), "root:x:0:0::/root:/bin/sh\n").unwrap();
        let mut s = FimScanner::new(FimConfig {
            paths: vec!["/etc".into()],
            persistence_paths: vec![],
            baseline: host.path().join("baseline.json"),
            ..FimConfig::default()
        })
        .unwrap()
        .with_root(Some(host.path()));
        assert!(s.scan().is_empty());
        std::fs::write(host.path().join("etc/passwd"), "root:x:0:0::/root:/bin/sh\nevil:x:0:0::/:/bin/sh\n").unwrap();
        let changed: Vec<_> = s
            .scan()
            .into_iter()
            .map(|e| match e {
                HostEvent::FileChange { path, .. } => path,
                e => panic!("{e:?}"),
            })
            .collect();
        assert_eq!(changed, ["/etc/passwd"]);
    }

    #[test]
    fn missing_paths_are_fine() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = scanner(dir.path());
        assert!(s.scan().is_empty());
        assert_eq!(s.tracked(), 0);
    }
}
