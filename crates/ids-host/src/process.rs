//! New-process monitoring by diffing the process table.
//!
//! Polling misses processes that live shorter than the poll interval. On
//! Linux, the eBPF monitor (`ebpf.rs`) is used instead where it can be;
//! EndpointSecurity would do the same on macOS.

use ids_core::HostEvent;
use jiff::Timestamp;
use std::collections::HashSet;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind, Users};

/// User names by id, read again when an id is not known.
pub(crate) struct UserNames {
    users: Users,
}

impl UserNames {
    pub(crate) fn new() -> Result<Self, sysinfo::Error> {
        Ok(UserNames { users: Users::new_with_refreshed_list()? })
    }

    /// `refreshed` limits rereading the user table to once per batch.
    pub(crate) fn name(&mut self, uid: &sysinfo::Uid, refreshed: &mut bool) -> Option<String> {
        let mut name = self.users.get_user_by_id(uid).map(|u| u.name().to_string());
        if name.is_none() && !*refreshed {
            self.users.refresh();
            *refreshed = true;
            name = self.users.get_user_by_id(uid).map(|u| u.name().to_string());
        }
        name
    }
}

pub struct ProcessMonitor {
    sys: System,
    users: UserNames,
    known: HashSet<(Pid, u64)>,
    seeded: bool,
}

impl ProcessMonitor {
    /// Fails if the platform's process or user tables cannot be read.
    pub fn new() -> Result<Self, sysinfo::Error> {
        Ok(ProcessMonitor { sys: System::new()?, users: UserNames::new()?, known: HashSet::new(), seeded: false })
    }

    /// Returns events for processes started since the previous poll. The
    /// first poll records the existing processes and returns nothing.
    pub fn poll(&mut self) -> Vec<HostEvent> {
        let kind = ProcessRefreshKind::nothing()
            .with_cmd(UpdateKind::OnlyIfNotSet)
            .with_exe(UpdateKind::OnlyIfNotSet)
            .with_user(UpdateKind::OnlyIfNotSet);
        self.sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
        let mut current = HashSet::with_capacity(self.sys.processes().len());
        let mut events = Vec::new();
        let mut refreshed_users = false;
        let ts = Timestamp::now();
        for (pid, p) in self.sys.processes() {
            let key = (*pid, p.start_time());
            current.insert(key);
            if !self.seeded || self.known.contains(&key) {
                continue;
            }
            let user = p.user_id().and_then(|uid| self.users.name(uid, &mut refreshed_users));
            let cmdline = p.cmd().iter().map(|a| a.to_string_lossy()).collect::<Vec<_>>().join(" ");
            // Linux only: elsewhere there is no /proc.
            let place = crate::cgroups::Placement::of_proc(pid.as_u32()).unwrap_or_default();
            events.push(HostEvent::ProcessStart {
                ts,
                pid: pid.as_u32(),
                ppid: p.parent().map(|pp| pp.as_u32()),
                name: p.name().to_string_lossy().into_owned(),
                exe: p.exe().map(|e| e.to_string_lossy().into_owned()),
                cmdline,
                user,
                cgroup: place.cgroup,
                unit: place.unit,
                container: place.container,
                pod_uid: place.pod_uid,
            });
        }
        self.known = current;
        self.seeded = true;
        events.sort_by_key(|e| e.field("pid").and_then(|p| p.parse::<u32>().ok()));
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sees_new_child_process() {
        let mut m = ProcessMonitor::new().expect("process monitor");
        assert!(m.poll().is_empty(), "first poll only seeds");
        let mut child = std::process::Command::new("sleep").arg("5").spawn().unwrap();
        let pid = child.id();
        let evs = m.poll();
        child.kill().ok();
        child.wait().ok();
        let ev = evs.iter().find(|e| e.field("pid").as_deref() == Some(&pid.to_string())).expect("child seen");
        assert_eq!(ev.field("name").as_deref(), Some("sleep"));
        assert!(ev.field("cmdline").unwrap().contains("sleep 5"));
        assert_eq!(ev.field("ppid").unwrap(), std::process::id().to_string());
    }
}
