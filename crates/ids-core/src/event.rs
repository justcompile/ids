use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::net::IpAddr;

/// Coarse event category, used by host rules (`host.event`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostEventKind {
    Process,
    File,
    Auth,
    Log,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileChangeKind {
    Created,
    Modified,
    Deleted,
    /// Ownership or permission bits changed but content did not.
    Permissions,
}

impl FileChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FileChangeKind::Created => "created",
            FileChangeKind::Modified => "modified",
            FileChangeKind::Deleted => "deleted",
            FileChangeKind::Permissions => "permissions",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthOutcome {
    Success,
    Failure,
}

impl AuthOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthOutcome::Success => "success",
            AuthOutcome::Failure => "failure",
        }
    }
}

/// Telemetry produced by the host agent and consumed by the detection engine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostEvent {
    ProcessStart {
        #[serde(with = "crate::util::rfc3339")]
        ts: Timestamp,
        pid: u32,
        ppid: Option<u32>,
        name: String,
        exe: Option<String>,
        cmdline: String,
        user: Option<String>,
        /// Where it runs: its control group, and the systemd unit, container
        /// and Kubernetes pod read from it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cgroup: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unit: Option<String>,
        /// The container's id, shortened to 12 characters.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        container: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pod_uid: Option<String>,
    },
    FileChange {
        #[serde(with = "crate::util::rfc3339")]
        ts: Timestamp,
        path: String,
        change: FileChangeKind,
        /// "integrity" for ordinary watched files, "persistence" for autostart locations.
        category: String,
        old_hash: Option<String>,
        new_hash: Option<String>,
        /// Free-form description (e.g. "mode 644 -> 4755").
        details: Option<String>,
    },
    Auth {
        #[serde(with = "crate::util::rfc3339")]
        ts: Timestamp,
        service: String,
        outcome: AuthOutcome,
        user: Option<String>,
        src_ip: Option<IpAddr>,
        line: String,
    },
    LogLine {
        #[serde(with = "crate::util::rfc3339")]
        ts: Timestamp,
        source: String,
        line: String,
    },
}

impl HostEvent {
    pub fn ts(&self) -> Timestamp {
        match self {
            HostEvent::ProcessStart { ts, .. }
            | HostEvent::FileChange { ts, .. }
            | HostEvent::Auth { ts, .. }
            | HostEvent::LogLine { ts, .. } => *ts,
        }
    }

    pub fn kind(&self) -> HostEventKind {
        match self {
            HostEvent::ProcessStart { .. } => HostEventKind::Process,
            HostEvent::FileChange { .. } => HostEventKind::File,
            HostEvent::Auth { .. } => HostEventKind::Auth,
            HostEvent::LogLine { .. } => HostEventKind::Log,
        }
    }

    /// Looks up a named field for rule matching. Field names per event:
    ///
    /// * process: `pid`, `ppid`, `name`, `exe`, `cmdline`, `user`
    /// * file: `path`, `change`, `category`, `old_hash`, `new_hash`, `details`
    /// * auth: `service`, `outcome`, `user`, `src_ip`, `line`
    /// * log: `source`, `line`
    pub fn field(&self, name: &str) -> Option<Cow<'_, str>> {
        match self {
            HostEvent::ProcessStart {
                pid,
                ppid,
                name: pname,
                exe,
                cmdline,
                user,
                cgroup,
                unit,
                container,
                pod_uid,
                ..
            } => match name {
                "pid" => Some(Cow::Owned(pid.to_string())),
                "ppid" => ppid.map(|p| Cow::Owned(p.to_string())),
                "name" => Some(Cow::Borrowed(pname)),
                "exe" => exe.as_deref().map(Cow::Borrowed),
                "cmdline" => Some(Cow::Borrowed(cmdline)),
                "user" => user.as_deref().map(Cow::Borrowed),
                "cgroup" => cgroup.as_deref().map(Cow::Borrowed),
                "unit" => unit.as_deref().map(Cow::Borrowed),
                "container" => container.as_deref().map(Cow::Borrowed),
                "pod_uid" => pod_uid.as_deref().map(Cow::Borrowed),
                _ => None,
            },
            HostEvent::FileChange { path, change, category, old_hash, new_hash, details, .. } => match name {
                "path" => Some(Cow::Borrowed(path)),
                "change" => Some(Cow::Borrowed(change.as_str())),
                "category" => Some(Cow::Borrowed(category)),
                "old_hash" => old_hash.as_deref().map(Cow::Borrowed),
                "new_hash" => new_hash.as_deref().map(Cow::Borrowed),
                "details" => details.as_deref().map(Cow::Borrowed),
                _ => None,
            },
            HostEvent::Auth { service, outcome, user, src_ip, line, .. } => match name {
                "service" => Some(Cow::Borrowed(service)),
                "outcome" => Some(Cow::Borrowed(outcome.as_str())),
                "user" => user.as_deref().map(Cow::Borrowed),
                "src_ip" => src_ip.map(|ip| Cow::Owned(ip.to_string())),
                "line" => Some(Cow::Borrowed(line)),
                _ => None,
            },
            HostEvent::LogLine { source, line, .. } => match name {
                "source" => Some(Cow::Borrowed(source)),
                "line" => Some(Cow::Borrowed(line)),
                _ => None,
            },
        }
    }

    /// Fields that exist for a given event kind (used to validate rules).
    pub fn field_names(kind: HostEventKind) -> &'static [&'static str] {
        match kind {
            HostEventKind::Process => {
                &["pid", "ppid", "name", "exe", "cmdline", "user", "cgroup", "unit", "container", "pod_uid"]
            }
            HostEventKind::File => &["path", "change", "category", "old_hash", "new_hash", "details"],
            HostEventKind::Auth => &["service", "outcome", "user", "src_ip", "line"],
            HostEventKind::Log => &["source", "line"],
        }
    }
}

impl HostEvent {
    /// The process a process event is about, for its alerts.
    pub fn alert_process(&self) -> Option<crate::AlertProcess> {
        match self {
            HostEvent::ProcessStart { pid, name, exe, user, cgroup, unit, container, pod_uid, .. } => {
                Some(crate::AlertProcess {
                    pid: *pid,
                    name: name.clone(),
                    exe: exe.clone(),
                    user: user.clone(),
                    unit: unit.clone(),
                    container: container.clone(),
                    pod_uid: pod_uid.clone(),
                    k8s: None,
                    cgroup: cgroup.clone(),
                    translated: false,
                    local_ip: None,
                })
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_are_exposed() {
        let ev = HostEvent::Auth {
            ts: Timestamp::now(),
            service: "sshd".into(),
            outcome: AuthOutcome::Failure,
            user: Some("root".into()),
            src_ip: Some("1.2.3.4".parse().unwrap()),
            line: "Failed password".into(),
        };
        assert_eq!(ev.kind(), HostEventKind::Auth);
        assert_eq!(ev.field("outcome").unwrap(), "failure");
        assert_eq!(ev.field("src_ip").unwrap(), "1.2.3.4");
        assert!(ev.field("nope").is_none());
        for f in HostEvent::field_names(HostEventKind::Auth) {
            assert!(ev.field(f).is_some(), "{f}");
        }
    }

    #[test]
    fn serde_tagged() {
        let ev = HostEvent::LogLine { ts: Timestamp::now(), source: "x".into(), line: "y".into() };
        let s = serde_json::to_string(&ev).unwrap();
        assert!(s.contains("\"type\":\"log_line\""));
    }
}
