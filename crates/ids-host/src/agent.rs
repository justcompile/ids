//! Runs the host monitors on background threads and sends their events to
//! the engine over a channel.

use crate::fim::FimScanner;
use crate::logs::{spawn_command_source, FileTail, LogParser};
use crate::process::ProcessMonitor;
use crossbeam_channel::{unbounded, Sender};
use ids_core::config::{expand_home, AgentConfig};
use ids_core::HostEvent;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub struct HostAgent {
    handles: Vec<JoinHandle<()>>,
    stop: Arc<AtomicBool>,
}

fn sleep_until(stop: &AtomicBool, d: Duration) {
    let end = Instant::now() + d;
    while Instant::now() < end && !stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(100).min(end.saturating_duration_since(Instant::now())));
    }
}

impl HostAgent {
    /// Starts every enabled monitor. Events are sent to `tx` until
    /// [`stop`](Self::stop) is called or the receiver is dropped.
    pub fn start(cfg: &AgentConfig, tx: Sender<HostEvent>) -> anyhow::Result<HostAgent> {
        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();

        if cfg.process.enabled {
            let (tx, stop) = (tx.clone(), stop.clone());
            let interval = Duration::from_secs(cfg.process.interval_secs.max(1));
            let mut mon = ProcessMonitor::new().map_err(|e| {
                anyhow::anyhow!("process monitor: {e} (set agent.process.enabled = false to run without it)")
            })?;
            handles.push(std::thread::Builder::new().name("ids-proc".into()).spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    for ev in mon.poll() {
                        if tx.send(ev).is_err() {
                            return;
                        }
                    }
                    sleep_until(&stop, interval);
                }
            })?);
            tracing::info!("process monitor started (every {}s)", interval.as_secs());
        }

        if cfg.fim.enabled {
            let mut scanner = FimScanner::new(cfg.fim.clone())?;
            let (tx, stop) = (tx.clone(), stop.clone());
            let interval = Duration::from_secs(cfg.fim.interval_secs.max(1));
            handles.push(std::thread::Builder::new().name("ids-fim".into()).spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let started = Instant::now();
                    let events = scanner.scan();
                    tracing::debug!(
                        "fim scan: {} files, {} changes in {:?}",
                        scanner.tracked(),
                        events.len(),
                        started.elapsed()
                    );
                    for ev in events {
                        if tx.send(ev).is_err() {
                            return;
                        }
                    }
                    sleep_until(&stop, interval);
                }
            })?);
            tracing::info!("file integrity monitor started (every {}s)", interval.as_secs());
        }

        if cfg.logs.enabled && (!cfg.logs.files.is_empty() || !cfg.logs.commands.is_empty()) {
            let (line_tx, line_rx) = unbounded::<(String, String)>();
            for cmd in &cfg.logs.commands {
                handles.push(spawn_command_source(cmd.clone(), line_tx.clone(), stop.clone()));
            }
            let mut tails: Vec<FileTail> =
                cfg.logs.files.iter().map(|p| FileTail::new(&expand_home(p), cfg.logs.from_start)).collect();
            let (tx, stop) = (tx.clone(), stop.clone());
            drop(line_tx);
            handles.push(std::thread::Builder::new().name("ids-logs".into()).spawn(move || {
                let (mut lines, mut parser) = (Vec::new(), LogParser::default());
                while !stop.load(Ordering::Relaxed) {
                    for t in &mut tails {
                        lines.clear();
                        t.poll(&mut lines);
                        let source = t.path().display().to_string();
                        for l in &lines {
                            for ev in parser.events(&source, l) {
                                if tx.send(ev).is_err() {
                                    return;
                                }
                            }
                        }
                    }
                    while let Ok((source, l)) = line_rx.try_recv() {
                        for ev in parser.events(&source, &l) {
                            if tx.send(ev).is_err() {
                                return;
                            }
                        }
                    }
                    sleep_until(&stop, Duration::from_millis(500));
                }
            })?);
            tracing::info!(
                "log monitor started ({} files, {} commands)",
                cfg.logs.files.len(),
                cfg.logs.commands.len()
            );
        }

        if handles.is_empty() {
            tracing::warn!("host agent: all monitors are disabled");
        }
        Ok(HostAgent { handles, stop })
    }

    pub fn stop_flag(&self) -> Arc<AtomicBool> {
        self.stop.clone()
    }

    pub fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        for h in self.handles {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ids_core::config::{FimConfig, LogsConfig, ProcessConfig};
    use std::io::Write;

    #[test]
    fn agent_emits_log_and_file_events() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("auth.log");
        std::fs::write(&log, "").unwrap();
        let watched = dir.path().join("watched");
        std::fs::create_dir(&watched).unwrap();
        let cfg = AgentConfig {
            fim: FimConfig {
                paths: vec![watched.clone()],
                persistence_paths: vec![],
                baseline: dir.path().join("fim.json"),
                interval_secs: 1,
                ..Default::default()
            },
            logs: LogsConfig { files: vec![log.clone()], commands: vec![], from_start: false, enabled: true },
            process: ProcessConfig { enabled: false, interval_secs: 1 },
        };
        let (tx, rx) = unbounded();
        let agent = HostAgent::start(&cfg, tx).unwrap();
        std::thread::sleep(Duration::from_millis(700));
        let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        writeln!(f, "sshd[1]: Failed password for root from 192.0.2.1 port 22 ssh2").unwrap();
        std::fs::write(watched.join("new-file"), "x").unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        let (mut auth, mut file) = (false, false);
        while Instant::now() < deadline && !(auth && file) {
            if let Ok(ev) = rx.recv_timeout(Duration::from_millis(200)) {
                match ev {
                    HostEvent::Auth { .. } => auth = true,
                    HostEvent::FileChange { .. } => file = true,
                    _ => {}
                }
            }
        }
        agent.stop();
        assert!(auth, "auth event expected");
        assert!(file, "file change event expected");
    }
}
