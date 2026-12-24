//! Turns file integrity events from the host agent into alerts, with
//! severity depending on what changed and where.

use super::HostDetector;
use ids_core::{Alert, AlertSource, DetectionKind, FileChangeKind, HostEvent, Severity};

pub struct FileIntegrityDetector;

impl HostDetector for FileIntegrityDetector {
    fn name(&self) -> &'static str {
        "file_integrity"
    }

    fn on_event(&mut self, ev: &HostEvent, out: &mut Vec<Alert>) {
        let HostEvent::FileChange { ts, path, change, category, old_hash, new_hash, details } = ev else { return };
        let persistence = category == "persistence";
        let setuid = details.as_deref().is_some_and(|d| d.contains("setuid"));
        let (sev, id, title) = match (persistence, change) {
            (true, FileChangeKind::Created) => (Severity::High, "FIM-PERSIST-NEW", "New persistence item"),
            (true, FileChangeKind::Modified) => (Severity::High, "FIM-PERSIST-MOD", "Persistence item modified"),
            (true, FileChangeKind::Deleted) => (Severity::Low, "FIM-PERSIST-DEL", "Persistence item removed"),
            (true, FileChangeKind::Permissions) => {
                (Severity::Medium, "FIM-PERSIST-PERM", "Persistence item permissions changed")
            }
            (false, FileChangeKind::Modified) => (Severity::Medium, "FIM-MODIFIED", "Monitored file modified"),
            (false, FileChangeKind::Created) => (Severity::Low, "FIM-CREATED", "File created in monitored location"),
            (false, FileChangeKind::Deleted) => (Severity::Medium, "FIM-DELETED", "Monitored file deleted"),
            (false, FileChangeKind::Permissions) => {
                (Severity::Medium, "FIM-PERMISSIONS", "Monitored file permissions changed")
            }
        };
        let (sev, title) = if setuid { (Severity::High, "Set-UID bit added to file") } else { (sev, title) };
        let mut a = Alert::new(AlertSource::Host, DetectionKind::Behavior, sev, id, title)
            .at(*ts)
            .tags(if persistence { vec!["persistence", "fim"] } else { vec!["integrity", "fim"] })
            .description(format!("{path} {}", change.as_str()))
            .detail("path", path)
            .detail("change", change.as_str())
            .detail("category", category);
        if let Some(h) = old_hash {
            a = a.detail("old_sha256", h);
        }
        if let Some(h) = new_hash {
            a = a.detail("new_sha256", h);
        }
        if let Some(d) = details {
            a = a.detail("details", d);
        }
        out.push(a);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::Timestamp;

    fn ev(category: &str, change: FileChangeKind, details: Option<&str>) -> HostEvent {
        HostEvent::FileChange {
            ts: Timestamp::now(),
            path: "/x".into(),
            change,
            category: category.into(),
            old_hash: None,
            new_hash: Some("ab".into()),
            details: details.map(Into::into),
        }
    }

    #[test]
    fn severities() {
        let mut d = FileIntegrityDetector;
        let mut out = Vec::new();
        d.on_event(&ev("persistence", FileChangeKind::Created, None), &mut out);
        d.on_event(&ev("integrity", FileChangeKind::Created, None), &mut out);
        d.on_event(&ev("integrity", FileChangeKind::Permissions, Some("mode 755 -> 4755 (setuid)")), &mut out);
        let s: Vec<_> = out.iter().map(|a| a.severity).collect();
        assert_eq!(s, vec![Severity::High, Severity::Low, Severity::High]);
        assert_eq!(out[0].details["new_sha256"], "ab");
    }
}
