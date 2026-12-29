//! Where a process runs, read from its control group (cgroup v2): its
//! systemd unit, its container, and its Kubernetes pod.
//!
//! The eBPF programs report a group by its id, which is its directory's
//! inode number in the cgroup file system, and by its own name and its
//! parent's, which the kernel sends cut to [`KERNEL_NAME_MAX`] bytes. The
//! full path is looked up in `/sys/fs/cgroup` (in Kubernetes, the node's,
//! as the chart mounts it); the names serve where it cannot be.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// The longest group name the eBPF programs send: their buffers are 64
/// bytes.
const KERNEL_NAME_MAX: usize = 63;

/// Groups remembered as not found, before a full scan starts afresh.
const MAX_MISSING: usize = 4096;

/// Where a process runs.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Placement {
    /// The control group's path, where it is known.
    pub cgroup: Option<String>,
    pub unit: Option<String>,
    /// The container's id, shortened to 12 characters.
    pub container: Option<String>,
    pub pod_uid: Option<String>,
}

impl Placement {
    /// From the group's `path` where it is known, else from the names the
    /// kernel gave (`parent/group`).
    pub fn of(path: Option<String>, names: &str) -> Placement {
        let from = path.as_deref().unwrap_or(names);
        let (unit, container) = unit_and_container(from);
        Placement { unit, container, pod_uid: pod_uid(from), cgroup: path }
    }

    /// From `/proc/PID/cgroup` (`0::/path`), as seen from this process's
    /// cgroup namespace: the path may start with `/..`, which is ignored.
    pub fn of_proc(pid: u32) -> Option<Placement> {
        let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
        let path = text.lines().find_map(|l| l.strip_prefix("0::"))?.trim();
        Some(Placement::of(Some(path.to_string()), ""))
    }
}

/// The UID of the Kubernetes pod a group is in:
/// `kubepods-besteffort-pod<uid, with _ for ->.slice` (the systemd driver)
/// or `kubepods/besteffort/pod<uid>` (cgroupfs).
fn pod_uid(path: &str) -> Option<String> {
    if !path.contains("kubepods") {
        return None;
    }
    let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    // A UUID; a static pod's UID is a hash of its manifest, 32 digits.
    let is_uid = |u: &str| {
        let groups: Vec<&str> = u.split('-').collect();
        let lens: Vec<usize> = groups.iter().map(|g| g.len()).collect();
        (lens == [8, 4, 4, 4, 12] || lens == [32]) && groups.iter().all(|g| hex(g))
    };
    path.split('/')
        .filter_map(|part| {
            let uid = match part.strip_suffix(".slice") {
                Some(slice) => slice.rsplit_once("-pod").map(|(_, uid)| uid.replace('_', "-")),
                None => part.strip_prefix("pod").map(str::to_string),
            };
            uid.filter(|u| is_uid(u))
        })
        .next_back()
}

/// Control group paths by id: a cgroup's id is its directory's inode
/// number in the cgroup v2 file system.
pub(crate) struct Cgroups {
    root: PathBuf,
    paths: HashMap<u64, String>,
    /// Looked for since the last full scan, and not found.
    missing: HashSet<u64>,
    last_full_scan: Option<Instant>,
    scans: u64,
}

impl Cgroups {
    pub(crate) fn new(root: PathBuf) -> Cgroups {
        Cgroups { root, paths: HashMap::new(), missing: HashSet::new(), last_full_scan: None, scans: 0 }
    }

    /// The path of control group `id`. A group not known yet (a transient
    /// unit, a container just started) is looked for at once, once; one
    /// still not found, at most every 5 s. It may be gone already.
    pub(crate) fn path(&mut self, id: u64) -> Option<String> {
        if id == 0 {
            return None;
        }
        if !self.paths.contains_key(&id) {
            let due = self.last_full_scan.is_none_or(|t| t.elapsed() >= Duration::from_secs(5));
            if due || self.missing.len() >= MAX_MISSING {
                self.missing.clear();
                self.last_full_scan = Some(Instant::now());
                self.scan();
            } else if !self.missing.contains(&id) {
                self.scan();
            }
            if !self.paths.contains_key(&id) {
                self.missing.insert(id);
            }
        }
        self.paths.get(&id).cloned()
    }

    fn scan(&mut self) {
        use std::os::unix::fs::MetadataExt;
        self.scans += 1;
        self.paths.clear();
        let walk = walkdir::WalkDir::new(&self.root).max_depth(16).into_iter();
        for entry in walk.filter_entry(|e| e.file_type().is_dir()).flatten() {
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else { continue };
            let Ok(rel) = entry.path().strip_prefix(&self.root) else { continue };
            self.paths.insert(meta.ino(), format!("/{}", rel.to_string_lossy()));
        }
    }
}

/// The systemd unit and the container a control group belongs to, such as
/// `/system.slice/nginx.service` or
/// `/system.slice/docker-<64 hex digits>.scope`.
fn unit_and_container(path: &str) -> (Option<String>, Option<String>) {
    let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    let is_id = |s: &str| s.len() == 64 && hex(s);
    let parts = || path.split('/').filter(|p| !p.is_empty());
    // docker-, cri-containerd-, crio-, libpod-<id>.scope; or a directory
    // named by the id (the cgroupfs driver).
    let container = parts().find_map(|part| {
        let id = part.strip_suffix(".scope").and_then(|s| s.rsplit_once('-')).map(|(_, id)| id);
        // The kernel's name for a group, cut short (`cri-containerd-` and
        // 48 digits): its start is the short id.
        let cut = (part.len() == KERNEL_NAME_MAX).then(|| part.rsplit_once('-')).flatten().map(|(_, id)| id);
        let cut = cut.filter(|id| id.len() >= 12 && hex(id));
        id.filter(|id| is_id(id)).or(cut).or(Some(part).filter(|p| is_id(p))).map(|id| id[..12].to_string())
    });
    // Inside a container, units are the container's own.
    let unit = container
        .is_none()
        .then(|| parts().rev().find(|p| p.ends_with(".service") || p.ends_with(".scope")).map(str::to_string))
        .flatten();
    (unit, container)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_units_and_containers_from_cgroups() {
        let id = "3f2a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8";
        let cases = [
            ("/system.slice/nginx.service", Some("nginx.service"), None),
            ("/user.slice/user-1000.slice/session-3.scope", Some("session-3.scope"), None),
            (&format!("/system.slice/docker-{id}.scope") as &str, None, Some("3f2a1b2c3d4e")),
            (&format!("/kubepods.slice/kubepods-pod1.slice/cri-containerd-{id}.scope"), None, Some("3f2a1b2c3d4e")),
            (&format!("/docker/{id}"), None, Some("3f2a1b2c3d4e")),
            (&format!("/system.slice/docker-{id}.scope/init.scope"), None, Some("3f2a1b2c3d4e")),
            ("/", None, None),
            // As the kernel names a group the scan has not found: cut to
            // 63 bytes.
            (&format!("libpod-{id}.scope/container"), None, Some("3f2a1b2c3d4e")),
            (&format!("libpod-{id}.scope")[..63], None, Some("3f2a1b2c3d4e")),
            (
                &format!("kubelet-kubepods-besteffort-pod1.slice/{}", &format!("cri-containerd-{id}.scope")[..63]),
                None,
                Some("3f2a1b2c3d4e"),
            ),
            // Not cut: a name that happens to end in digits.
            ("system.slice/user-1000abcdef12.scope", Some("user-1000abcdef12.scope"), None),
            ("system.slice/nginx.service", Some("nginx.service"), None),
        ];
        for (path, unit, container) in cases {
            let (u, c) = unit_and_container(path);
            assert_eq!((u.as_deref(), c.as_deref()), (unit, container), "{path}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_a_process_group_from_proc() {
        let p = Placement::of_proc(std::process::id()).expect("/proc/PID/cgroup");
        assert!(p.cgroup.is_some_and(|c| c.starts_with('/')));
    }

    #[test]
    fn reads_pods_from_cgroups() {
        let id = "80d582fa1e36387c82734be6962eb212406716ba49e11524822cfaf8a4654e88";
        let uid = "6c0c5234-e10b-4a10-ba91-99917f8b1dc9";
        let systemd = format!(
            "/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/\
             kubelet-kubepods-besteffort-pod{}.slice/cri-containerd-{id}.scope",
            uid.replace('-', "_")
        );
        let p = Placement::of(Some(systemd.clone()), "");
        assert_eq!(
            (p.cgroup.as_deref(), p.unit, p.container.as_deref(), p.pod_uid.as_deref()),
            (Some(systemd.as_str()), None, Some("80d582fa1e36"), Some(uid))
        );
        let guaranteed =
            format!("/kubepods.slice/kubepods-pod{}.slice/cri-containerd-{id}.scope", uid.replace('-', "_"));
        assert_eq!(Placement::of(Some(guaranteed), "").pod_uid.as_deref(), Some(uid));
        let cgroupfs = format!("/kubepods/burstable/pod{uid}/{id}");
        let p = Placement::of(Some(cgroupfs), "");
        assert_eq!((p.container.as_deref(), p.pod_uid.as_deref()), (Some("80d582fa1e36"), Some(uid)));
        // A static pod's UID, from its manifest.
        let p = Placement::of(Some("/kubepods/podd41d8cd98f00b204e9800998ecf8427e/x".into()), "");
        assert_eq!(p.pod_uid.as_deref(), Some("d41d8cd98f00b204e9800998ecf8427e"));
        // From the kernel's names alone: the pod's slice is cut short.
        let names = format!("kubelet-kubepods-besteffort-pod{}.slice/cri-containerd-{id}.scope", uid.replace('-', "_"));
        let (parent, leaf) = names.split_once('/').unwrap();
        let p = Placement::of(None, &format!("{}/{}", &parent[..63], &leaf[..63]));
        assert_eq!((p.cgroup, p.container.as_deref(), p.pod_uid), (None, Some("80d582fa1e36"), None));
        // Not Kubernetes.
        assert_eq!(Placement::of(Some("/system.slice/pod1234.slice".into()), "").pod_uid, None);
        assert_eq!(
            Placement::of(Some("/system.slice/nginx.service".into()), "").unit.as_deref(),
            Some("nginx.service")
        );
    }

    #[test]
    fn finds_cgroups_by_inode() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let ino = |p: &str| std::fs::metadata(dir.path().join(p)).unwrap().ino();
        std::fs::create_dir_all(dir.path().join("system.slice/nginx.service")).unwrap();
        let mut c = Cgroups::new(dir.path().to_path_buf());
        assert_eq!(c.path(ino("system.slice/nginx.service")).as_deref(), Some("/system.slice/nginx.service"));
        assert_eq!(c.path(ino("")).as_deref(), Some("/"));
        assert_eq!(c.scans, 1);
        // Not there: looked for once, then not again until the next full scan.
        assert_eq!(c.path(1), None);
        assert_eq!(c.path(1), None);
        assert_eq!(c.path(2), None);
        assert_eq!(c.path(1), None);
        assert_eq!(c.scans, 3);
        // A group created just after a scan: found at once.
        std::fs::create_dir_all(dir.path().join("kubepods.slice/x.scope")).unwrap();
        assert_eq!(c.path(ino("kubepods.slice/x.scope")).as_deref(), Some("/kubepods.slice/x.scope"));
        assert_eq!(c.scans, 4);
    }
}
