//! Runs the host monitors on background threads and sends their events to
//! the engine over a channel.

use crate::fim::FimScanner;
use crate::logs::{
    journal_available, spawn_command_source, spawn_journal_source, FileTail, JournalPosition, LogParser, JOURNAL_LABEL,
};
use crate::process::ProcessMonitor;
use crossbeam_channel::{unbounded, Sender};
use ids_core::config::{expand_home, on_host, AgentConfig, LogsConfig, ProcessConfig, Toggle, AUTH_LOG_FILES};
use ids_core::HostEvent;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// New processes, from the kernel or by polling.
enum Processes {
    #[cfg(target_os = "linux")]
    Ebpf(crate::ebpf::ExecMonitor),
    /// The monitor, the interval and when to poll next.
    Poll(ProcessMonitor, Duration, Instant),
}

impl Processes {
    fn open(cfg: &ProcessConfig) -> anyhow::Result<Processes> {
        let interval = Duration::from_secs(cfg.interval_secs.max(1));
        #[cfg(target_os = "linux")]
        if cfg.ebpf != Toggle::Off {
            match crate::ebpf::ExecMonitor::start() {
                Ok(m) => {
                    tracing::info!("process monitor started (eBPF)");
                    return Ok(Processes::Ebpf(m));
                }
                Err(e) if cfg.ebpf == Toggle::On => {
                    return Err(e.context("eBPF process monitor (agent.process.ebpf = \"auto\" polls instead)"));
                }
                Err(e) => tracing::warn!(
                    "eBPF process monitor unavailable, so programs that run for less than {}s are missed: {e:#}",
                    interval.as_secs()
                ),
            }
        }
        #[cfg(not(target_os = "linux"))]
        if cfg.ebpf == Toggle::On {
            anyhow::bail!("agent.process.ebpf = true: eBPF is only available on Linux");
        }
        let mon = ProcessMonitor::new().map_err(|e| {
            anyhow::anyhow!("process monitor: {e} (set agent.process.enabled = false to run without it)")
        })?;
        tracing::info!("process monitor started (every {}s)", interval.as_secs());
        Ok(Processes::Poll(mon, interval, Instant::now()))
    }

    /// The processes started since the last call, waiting for some first.
    fn next(&mut self, stop: &AtomicBool) -> Vec<HostEvent> {
        match self {
            #[cfg(target_os = "linux")]
            Processes::Ebpf(m) => m.poll(Duration::from_millis(500)),
            Processes::Poll(m, interval, due) => {
                sleep_until(stop, due.saturating_duration_since(Instant::now()));
                *due = Instant::now() + *interval;
                if stop.load(Ordering::Relaxed) {
                    return Vec::new();
                }
                m.poll()
            }
        }
    }
}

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
            let mut mon = Processes::open(&cfg.process)?;
            handles.push(std::thread::Builder::new().name("ids-proc".into()).spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    for ev in mon.next(&stop) {
                        if tx.send(ev).is_err() {
                            return;
                        }
                    }
                }
            })?);
        }

        if cfg.fim.enabled {
            let mut scanner = FimScanner::new(cfg.fim.clone())?.with_root(cfg.host_root());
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

        let sources = if cfg.logs.enabled {
            let root = cfg.host_root();
            LogSources::choose(&cfg.logs, journal_available(root), |p| on_host(root, p).exists())?
        } else {
            LogSources::default()
        };
        if !sources.is_empty() {
            let (line_tx, line_rx) = unbounded::<(String, String)>();
            for cmd in &sources.commands {
                handles.push(spawn_command_source(cmd.clone(), line_tx.clone(), stop.clone()));
            }
            let mut position = None;
            if sources.journal {
                let (cursor, root) = (cfg.logs.journal_cursor.clone(), cfg.host_root().map(Path::to_path_buf));
                handles.push(spawn_journal_source(cursor, root, line_tx.clone(), stop.clone()));
                position = Some(JournalPosition::new(cfg.logs.journal_cursor.clone()));
            }
            // Labelled with the host's names for the files.
            let mut tails: Vec<(String, FileTail)> = sources
                .files
                .iter()
                .map(|p| (p.display().to_string(), FileTail::new(&on_host(cfg.host_root(), p), cfg.logs.from_start)))
                .collect();
            let (tx, stop) = (tx.clone(), stop.clone());
            drop(line_tx);
            handles.push(std::thread::Builder::new().name("ids-logs".into()).spawn(move || {
                let (mut lines, mut parser) = (Vec::new(), LogParser::default());
                'run: while !stop.load(Ordering::Relaxed) {
                    for (source, t) in &mut tails {
                        lines.clear();
                        t.poll(&mut lines);
                        for l in &lines {
                            for ev in parser.events(source, l) {
                                if tx.send(ev).is_err() {
                                    break 'run;
                                }
                            }
                        }
                    }
                    while let Ok((source, l)) = line_rx.try_recv() {
                        let events = if source == JOURNAL_LABEL {
                            parser.journal_events(&l)
                        } else {
                            parser.events(&source, &l)
                        };
                        for ev in events {
                            if tx.send(ev).is_err() {
                                break 'run;
                            }
                        }
                    }
                    if let Some(p) = &mut position {
                        p.update(parser.journal_cursor.as_deref(), false);
                    }
                    sleep_until(&stop, Duration::from_millis(500));
                }
                if let Some(p) = &mut position {
                    p.update(parser.journal_cursor.as_deref(), true);
                }
            })?);
            tracing::info!(
                "log monitor started ({}{} files, {} commands)",
                if sources.journal { "systemd journal, " } else { "" },
                sources.files.len(),
                cfg.logs.commands.len()
            );
        }
        if cfg.logs.enabled && !sources.logins {
            let journal = if cfg.logs.journal == Toggle::Off { "journal = false" } else { "no systemd journal" };
            tracing::warn!("logins are not monitored: {journal}, and neither {} exists", AUTH_LOG_FILES.join(" nor "));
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

/// What the log monitor follows.
#[derive(Debug, Default, PartialEq)]
struct LogSources {
    journal: bool,
    files: Vec<PathBuf>,
    /// The user's own; the journal is followed apart.
    commands: Vec<String>,
    /// Some source can report logins.
    logins: bool,
}

impl LogSources {
    fn choose(cfg: &LogsConfig, journal_available: bool, exists: impl Fn(&Path) -> bool) -> anyhow::Result<LogSources> {
        let journal = match cfg.journal {
            Toggle::Off => false,
            Toggle::Auto => journal_available,
            Toggle::On if journal_available => true,
            Toggle::On => {
                anyhow::bail!("agent.logs.journal = true, but this machine has no systemd journal (or no journalctl)")
            }
        };
        let is_auth_log = |p: &PathBuf| AUTH_LOG_FILES.iter().any(|a| p.as_os_str() == *a);
        // The journal holds the auth logs' lines: following both would count
        // every login twice. Without it, only the auth logs this system
        // writes are followed (Debian has no `secure`, Rocky no `auth.log`).
        let files: Vec<PathBuf> =
            cfg.files.iter().map(|p| expand_home(p)).filter(|p| !is_auth_log(p) || (!journal && exists(p))).collect();
        let commands = cfg.commands.clone();
        if journal {
            #[cfg(unix)]
            // SAFETY: geteuid has no preconditions and cannot fail.
            if unsafe { libc::geteuid() } != 0 {
                tracing::warn!("not running as root: the journal may not show other users' logins");
            }
        }
        // Commands are the user's own (macOS `log stream` by default) and
        // may well report logins.
        let logins = journal || files.iter().any(is_auth_log) || !cfg.commands.is_empty();
        Ok(LogSources { journal, files, commands, logins })
    }

    fn is_empty(&self) -> bool {
        !self.journal && self.files.is_empty() && self.commands.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ids_core::config::{FimConfig, LogsConfig, ProcessConfig};
    use std::io::Write;

    #[test]
    fn the_journal_replaces_the_auth_logs() {
        let linux = LogsConfig {
            enabled: true,
            journal: Toggle::Auto,
            files: vec!["/var/log/auth.log".into(), "/var/log/secure".into(), "/var/log/nginx/error.log".into()],
            commands: vec![],
            from_start: false,
            journal_cursor: "journal-cursor".into(),
        };
        let only_secure = |p: &Path| p == Path::new("/var/log/secure");
        let names = |s: &LogSources| s.files.iter().map(|p| p.display().to_string()).collect::<Vec<_>>();

        // Rocky: journal and `secure`. Only the journal, plus other files.
        let s = LogSources::choose(&linux, true, only_secure).unwrap();
        assert!(s.journal && s.logins);
        assert_eq!(names(&s), ["/var/log/nginx/error.log"]);
        assert!(s.commands.is_empty());

        // No systemd: the auth log that exists, quietly skipping the other.
        let s = LogSources::choose(&linux, false, only_secure).unwrap();
        assert!(!s.journal && s.logins);
        assert_eq!(names(&s), ["/var/log/secure", "/var/log/nginx/error.log"]);
        assert!(s.commands.is_empty());

        // Neither: nothing reports logins (and the agent says so).
        let s = LogSources::choose(&linux, false, |_| false).unwrap();
        assert!(!s.logins);
        assert_eq!(names(&s), ["/var/log/nginx/error.log"]);

        // Off: the auth logs, as before.
        let off = LogsConfig { journal: Toggle::Off, ..linux.clone() };
        assert!(!LogSources::choose(&off, true, only_secure).unwrap().journal);

        // On, without a journal: a configuration error.
        let on = LogsConfig { journal: Toggle::On, ..linux.clone() };
        assert!(LogSources::choose(&on, false, only_secure).is_err());

        // macOS: `log stream` reports logins.
        let mac = LogsConfig { files: vec![], commands: vec!["log stream".into()], ..linux };
        let s = LogSources::choose(&mac, false, |_| false).unwrap();
        assert!(s.logins && !s.journal);
    }

    #[test]
    fn agent_emits_log_and_file_events() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("auth.log");
        std::fs::write(&log, "").unwrap();
        let watched = dir.path().join("watched");
        std::fs::create_dir(&watched).unwrap();
        let cfg = AgentConfig {
            root: None,
            fim: FimConfig {
                paths: vec![watched.clone()],
                persistence_paths: vec![],
                baseline: dir.path().join("fim.json"),
                interval_secs: 1,
                ..Default::default()
            },
            logs: LogsConfig {
                files: vec![log.clone()],
                commands: vec![],
                from_start: false,
                enabled: true,
                journal: Toggle::Off,
                journal_cursor: dir.path().join("journal-cursor"),
            },
            process: ProcessConfig { enabled: false, ..Default::default() },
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
