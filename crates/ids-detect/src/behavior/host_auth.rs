//! Authentication failures parsed from host logs: brute force / password
//! spraying, and the far more serious "success after many failures".

use super::HostDetector;
use crate::window::{make_room, worth, Cooldown, EventWindow, MAX_KEYS};
use ids_core::config::HostAuthConfig;
use ids_core::{Alert, AlertSource, AuthOutcome, DetectionKind, HostEvent, Severity};
use std::collections::{HashMap, HashSet};

pub struct HostAuthDetector {
    cfg: HostAuthConfig,
    failures: HashMap<String, (EventWindow, HashSet<String>)>,
    cooldown: Cooldown<String>,
}

impl HostAuthDetector {
    pub fn new(cfg: HostAuthConfig) -> Self {
        let cd = cfg.cooldown_secs as f64;
        HostAuthDetector { cfg, failures: HashMap::new(), cooldown: Cooldown::new(cd) }
    }
}

impl HostDetector for HostAuthDetector {
    fn name(&self) -> &'static str {
        "host_auth"
    }

    fn on_event(&mut self, ev: &HostEvent, out: &mut Vec<Alert>) {
        let HostEvent::Auth { ts, service, outcome, user, src_ip, line } = ev else { return };
        let now = ids_core::util::ts_secs(*ts);
        let window = self.cfg.window_secs as f64;
        // Key by source address when known, otherwise by user name.
        let key = match (src_ip, user) {
            (Some(ip), _) => ip.to_string(),
            (None, Some(u)) => format!("user:{u}"),
            (None, None) => format!("service:{service}"),
        };
        let base = |sev, id: &str, title: &str| {
            let mut a = Alert::new(AlertSource::Host, DetectionKind::Behavior, sev, id, title)
                .at(*ts)
                .tags(["credential-access", "bruteforce", "T1110"])
                .detail("service", service)
                .detail("last_line", line);
            if let Some(ip) = src_ip {
                a = a.src(*ip, None);
            }
            a
        };
        match outcome {
            AuthOutcome::Failure => {
                if !self.failures.contains_key(&key) {
                    make_room(&mut self.failures, MAX_KEYS, |(w, _)| worth(w.count(), w.last().unwrap_or(0.0)));
                }
                let entry = self.failures.entry(key.clone()).or_default();
                let n = entry.0.push(now, window);
                if let Some(u) = user {
                    if entry.1.len() < 1000 {
                        entry.1.insert(u.clone());
                    }
                }
                if n >= self.cfg.failures && self.cooldown.ready(&key, now) {
                    let users: Vec<&String> = entry.1.iter().take(20).collect();
                    let spraying = entry.1.len() > 3;
                    let title =
                        if spraying { "Password spraying detected" } else { "Repeated authentication failures" };
                    let sev = if n >= self.cfg.failures * 4 || spraying { Severity::High } else { Severity::Medium };
                    out.push(
                        base(sev, "BHV-AUTH-FAILURES", title)
                            .description(format!(
                                "{n} failed {service} logins from {key} within {}s",
                                self.cfg.window_secs
                            ))
                            .detail("failures", n)
                            .detail("users", users),
                    );
                }
            }
            AuthOutcome::Success => {
                if let Some((w, users)) = self.failures.get_mut(&key) {
                    w.prune(now, window);
                    let n = w.count();
                    if n >= self.cfg.failures {
                        out.push(
                            base(Severity::Critical, "BHV-AUTH-COMPROMISE", "Successful login after repeated failures")
                                .description(format!(
                                    "{service} login as {} from {key} succeeded after {n} failures",
                                    user.as_deref().unwrap_or("?")
                                ))
                                .tags(["T1078"])
                                .detail("failures_before_success", n)
                                .detail("user", user)
                                .detail("attempted_users", users.iter().take(20).collect::<Vec<_>>()),
                        );
                        self.failures.remove(&key);
                    }
                }
            }
        }
    }

    fn tracked(&self) -> usize {
        self.failures.len() + self.cooldown.len()
    }

    fn gc(&mut self, now: f64) {
        let window = self.cfg.window_secs as f64;
        self.failures.retain(|_, (w, _)| {
            w.prune(now, window);
            w.count() > 0
        });
        self.cooldown.gc(now);
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::at;
    use super::*;

    fn auth(outcome: AuthOutcome, user: &str, t: f64) -> HostEvent {
        HostEvent::Auth {
            ts: at(t),
            service: "sshd".into(),
            outcome,
            user: Some(user.into()),
            src_ip: Some("203.0.113.9".parse().unwrap()),
            line: "x".into(),
        }
    }

    #[test]
    fn failures_then_success() {
        let mut d = HostAuthDetector::new(HostAuthConfig::default());
        let mut out = Vec::new();
        for i in 0..8 {
            d.on_event(&auth(AuthOutcome::Failure, "root", f64::from(i)), &mut out);
        }
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].rule_id, "BHV-AUTH-FAILURES");
        assert_eq!(out[0].severity, Severity::Medium);
        d.on_event(&auth(AuthOutcome::Success, "root", 9.0), &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].rule_id, "BHV-AUTH-COMPROMISE");
        assert_eq!(out[1].severity, Severity::Critical);
    }

    #[test]
    fn spraying_is_high() {
        let mut d = HostAuthDetector::new(HostAuthConfig::default());
        let mut out = Vec::new();
        for (i, u) in ["admin", "test", "oracle", "ubuntu", "pi"].iter().enumerate() {
            d.on_event(&auth(AuthOutcome::Failure, u, i as f64), &mut out);
        }
        assert_eq!(out[0].title, "Password spraying detected");
        assert_eq!(out[0].severity, Severity::High);
    }

    #[test]
    fn normal_login_is_quiet() {
        let mut d = HostAuthDetector::new(HostAuthConfig::default());
        let mut out = Vec::new();
        d.on_event(&auth(AuthOutcome::Failure, "me", 0.0), &mut out);
        d.on_event(&auth(AuthOutcome::Success, "me", 5.0), &mut out);
        assert!(out.is_empty());
    }
}
