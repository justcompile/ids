//! Log sources and authentication line parsing.

use crossbeam_channel::Sender;
use ids_core::{AuthOutcome, HostEvent};
use jiff::Timestamp;
use regex::Regex;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq)]
pub struct AuthInfo {
    pub service: String,
    pub outcome: AuthOutcome,
    pub user: Option<String>,
    pub src_ip: Option<IpAddr>,
}

struct Pattern {
    re: Regex,
    service: &'static str,
    outcome: AuthOutcome,
    /// Sums up a login attempt that may have been counted already, by an
    /// earlier line of the same process.
    summary: bool,
}

fn patterns() -> &'static [Pattern] {
    static P: OnceLock<Vec<Pattern>> = OnceLock::new();
    P.get_or_init(|| {
        let p = |re: &str, service, outcome| Pattern {
            // OpenSSH 9.8 and later log from a process per connection.
            re: Regex::new(&re.replace("SSHD", r"sshd(?:-session|-auth)?(?:\[\d+\])?")).expect("auth regex"),
            service,
            outcome,
            summary: false,
        };
        let summary = |re, service| Pattern { summary: true, ..p(re, service, AuthOutcome::Failure) };
        vec![
            // OpenSSH. "Invalid user" is logged before "Failed password for
            // invalid user", so only the former is counted.
            // The name is whatever the client sent, even "x from 1.2.3.4",
            // so the address is the last one.
            p(r"SSHD: Invalid user (?P<user>.*) from (?P<ip>\S+)(?: port \d+)?\s*$", "sshd", AuthOutcome::Failure),
            p(
                r"SSHD: Failed (?:password|publickey|keyboard-interactive/pam|none) for (?P<user>(?:[^i]|i[^n]|in[^v])\S*) from (?P<ip>\S+)",
                "sshd",
                AuthOutcome::Failure,
            ),
            p(r"SSHD: Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+)", "sshd", AuthOutcome::Success),
            // Refused keys are only logged like this, so on a server without
            // passwords it is the one trace of guessing at a real account.
            summary(
                r"SSHD: (?:Connection (?:closed|reset) by|Disconnected from|Disconnecting) authenticating user (?P<user>\S+) (?P<ip>\S+) port \d+",
                "sshd",
            ),
            // sudo / su
            p(r"sudo(?:\[\d+\])?:\s+(?P<user>\S+) : (?:\d+ )?incorrect password attempts?", "sudo", AuthOutcome::Failure),
            // Debian logs both of these to auth.log. Red Hat logs the first to
            // `secure` and the second to `messages`.
            summary(
                r"su(?:\[\d+\])?: pam_unix\(su(?:-l)?:auth\): authentication failure;.* ruser=(?P<user>\S*)",
                "su",
            ),
            summary(
                r"su(?:\[\d+\])?: (?:FAILED su for \S+ by (?P<user>\S+)|FAILED SU \(to \S+\) (?P<user2>\S+))",
                "su",
            ),
            // macOS Screen Sharing / VNC
            p(
                r"screensharingd(?:\[\d+\])?: Authentication: FAILED :: User Name: (?P<user>.*?) :: Viewer Address: (?P<ip>\S+)",
                "screensharing",
                AuthOutcome::Failure,
            ),
            p(
                r"screensharingd(?:\[\d+\])?: Authentication: SUCCEEDED :: User Name: (?P<user>.*?) :: Viewer Address: (?P<ip>\S+)",
                "screensharing",
                AuthOutcome::Success,
            ),
        ]
    })
}

/// Recognises authentication success/failure lines from sshd, sudo, su and
/// macOS screen sharing. Works on syslog, journald (`journalctl -o short`)
/// and macOS `log stream --style syslog` output.
pub fn parse_auth(line: &str) -> Option<AuthInfo> {
    find_auth(line).map(|(info, _)| info)
}

fn find_auth(line: &str) -> Option<(AuthInfo, &'static Pattern)> {
    patterns().iter().find_map(|p| {
        let c = p.re.captures(line)?;
        let user = c.name("user").or_else(|| c.name("user2")).map(|m| m.as_str().to_string()).filter(|u| !u.is_empty());
        let src_ip = c.name("ip").and_then(|m| m.as_str().parse::<IpAddr>().ok());
        Some((AuthInfo { service: p.service.to_string(), outcome: p.outcome, user, src_ip }, p))
    })
}

/// The process ID in a syslog line: `su[123]: ...`.
fn pid(line: &str) -> Option<u32> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"[\w-]\[(\d+)\]:").expect("pid regex"));
    re.captures(line)?[1].parse().ok()
}

/// Turns log lines into events.
#[derive(Default)]
pub struct LogParser {
    /// Processes that failed to log someone in, the latest last.
    failed: VecDeque<(&'static str, u32)>,
}

const MAX_FAILED: usize = 1000;

impl LogParser {
    /// Always a `LogLine`, plus an `Auth` event when the line is a new
    /// authentication result.
    pub fn events(&mut self, source: &str, line: &str) -> Vec<HostEvent> {
        let ts = Timestamp::now();
        let mut v = vec![HostEvent::LogLine { ts, source: source.to_string(), line: line.to_string() }];
        if let Some((a, _)) = find_auth(line).filter(|(_, p)| self.is_new(p, line)) {
            v.push(HostEvent::Auth {
                ts,
                service: a.service,
                outcome: a.outcome,
                user: a.user,
                src_ip: a.src_ip,
                line: line.to_string(),
            });
        }
        v
    }

    fn is_new(&mut self, p: &Pattern, line: &str) -> bool {
        let Some(pid) = pid(line).filter(|_| p.outcome == AuthOutcome::Failure) else { return true };
        let process = (p.service, pid);
        let known = self.failed.contains(&process);
        if !known {
            if self.failed.len() >= MAX_FAILED {
                self.failed.pop_front();
            }
            self.failed.push_back(process);
        }
        !(known && p.summary)
    }
}

/// Follows a log file like `tail -F`: survives rotation and truncation.
pub struct FileTail {
    path: PathBuf,
    reader: Option<BufReader<File>>,
    pos: u64,
    id: Option<(u64, u64)>,
    from_start: bool,
    started: bool,
    partial: String,
    warned: bool,
}

#[cfg(unix)]
fn file_id(md: &std::fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((md.dev(), md.ino()))
}

#[cfg(not(unix))]
fn file_id(_md: &std::fs::Metadata) -> Option<(u64, u64)> {
    None
}

const MAX_LINES_PER_POLL: usize = 50_000;

impl FileTail {
    pub fn new(path: &Path, from_start: bool) -> Self {
        FileTail {
            path: path.to_path_buf(),
            reader: None,
            pos: 0,
            id: None,
            from_start,
            started: false,
            partial: String::new(),
            warned: false,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn open(&mut self, seek_end: bool) -> bool {
        match File::open(&self.path) {
            Ok(f) => {
                let md = f.metadata().ok();
                self.id = md.as_ref().and_then(file_id);
                let mut r = BufReader::new(f);
                self.pos = if seek_end { r.seek(SeekFrom::End(0)).unwrap_or(0) } else { 0 };
                self.reader = Some(r);
                self.partial.clear();
                self.warned = false;
                true
            }
            Err(e) => {
                if !self.warned {
                    tracing::warn!("cannot open log {}: {e}", self.path.display());
                    self.warned = true;
                }
                false
            }
        }
    }

    /// Appends complete new lines to `out`.
    pub fn poll(&mut self, out: &mut Vec<String>) {
        if self.reader.is_none() {
            // Skip existing content only for a file that exists when we start;
            // a file that appears later is read from its beginning.
            let seek_end = !self.started && !self.from_start;
            self.started = true;
            if !self.open(seek_end) {
                return;
            }
        }
        // Rotation (new inode) or truncation (shorter than our position).
        if let Ok(md) = std::fs::metadata(&self.path) {
            let rotated = file_id(&md).is_some() && file_id(&md) != self.id;
            if rotated || md.len() < self.pos {
                self.drain(out); // finish the old file first
                if !self.open(false) {
                    return;
                }
            }
        }
        self.drain(out);
    }

    fn drain(&mut self, out: &mut Vec<String>) {
        let Some(r) = self.reader.as_mut() else { return };
        let mut buf = String::new();
        let mut n = 0;
        while n < MAX_LINES_PER_POLL {
            buf.clear();
            match r.read_line(&mut buf) {
                Ok(0) => break,
                Ok(len) => {
                    self.pos += len as u64;
                    if buf.ends_with('\n') {
                        self.partial.push_str(buf.trim_end_matches(['\r', '\n']));
                        out.push(std::mem::take(&mut self.partial));
                        n += 1;
                    } else {
                        self.partial.push_str(&buf);
                    }
                }
                Err(e) => {
                    tracing::warn!("reading {}: {e}", self.path.display());
                    self.reader = None;
                    break;
                }
            }
        }
    }
}

/// Runs a shell command and streams its stdout lines to `tx` (restarting it
/// with back-off if it exits) until `stop` is set.
///
/// Reading happens on a helper thread so that stopping never waits for the
/// command's next line: commands like `log stream` can stay silent for hours.
/// On stop the command's whole process group is terminated, which also ends
/// grandchildren started through `sh -c` that would keep the pipe open.
pub fn spawn_command_source(
    cmd: String,
    tx: Sender<(String, String)>,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("ids-logcmd".into())
        .spawn(move || {
            let mut backoff = 5u64;
            while !stop.load(Ordering::Relaxed) {
                let mut command = Command::new("sh");
                command.arg("-c").arg(&cmd).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
                #[cfg(unix)]
                {
                    use std::os::unix::process::CommandExt;
                    // Own process group, so the command (and anything it
                    // spawns) can be signalled together.
                    command.process_group(0);
                }
                let mut child = match command.spawn() {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::warn!("log command failed to start ({cmd}): {e}");
                        sleep_until(&stop, backoff);
                        backoff = (backoff * 2).min(300);
                        continue;
                    }
                };
                tracing::info!("following command output: {cmd}");
                let stdout = child.stdout.take().expect("piped stdout");
                let started = std::time::Instant::now();
                let (reader_tx, source) = (tx.clone(), cmd.clone());
                let reader = std::thread::Builder::new()
                    .name("ids-logcmd-read".into())
                    .spawn(move || {
                        for line in BufReader::new(stdout).lines() {
                            let Ok(line) = line else { break };
                            if reader_tx.send((source.clone(), line)).is_err() {
                                return false; // receiver gone
                            }
                        }
                        true
                    })
                    .expect("spawn log reader thread");

                // Wait for the command to exit, the reader to finish, or a stop request.
                while !stop.load(Ordering::Relaxed) && !reader.is_finished() {
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                terminate(&mut child);
                let receiver_alive = reader.join().unwrap_or(false);
                if stop.load(Ordering::Relaxed) || !receiver_alive {
                    return;
                }
                if started.elapsed() > Duration::from_secs(60) {
                    backoff = 5;
                }
                tracing::warn!("log command exited; restarting in {backoff}s: {cmd}");
                sleep_until(&stop, backoff);
                backoff = (backoff * 2).min(300);
            }
        })
        .expect("spawn log command thread")
}

/// Stops a command started by [`spawn_command_source`] and reaps it.
fn terminate(child: &mut std::process::Child) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        #[cfg(unix)]
        signal_group(child.id(), libc::SIGKILL); // stray grandchildren may still hold the pipe
        return;
    }
    #[cfg(unix)]
    {
        signal_group(child.id(), libc::SIGTERM);
        for _ in 0..20 {
            if matches!(child.try_wait(), Ok(Some(_))) {
                signal_group(child.id(), libc::SIGKILL);
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        signal_group(child.id(), libc::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(unix)]
fn signal_group(pid: u32, sig: libc::c_int) {
    // The child leads its own process group (process_group(0)), so -pid
    // addresses the group. Errors (group already gone) are expected and ignored.
    // SAFETY: kill(2) has no memory-safety preconditions.
    unsafe {
        libc::kill(-(pid as libc::pid_t), sig);
    }
}

fn sleep_until(stop: &AtomicBool, secs: u64) {
    for _ in 0..secs * 10 {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn parses_ssh_lines() {
        let a = parse_auth("Dec 17 10:00:01 host sshd[123]: Failed password for root from 203.0.113.9 port 51234 ssh2")
            .unwrap();
        assert_eq!((a.outcome, a.user.as_deref(), a.src_ip), (AuthOutcome::Failure, Some("root"), ip("203.0.113.9")));

        let a = parse_auth("sshd[9]: Invalid user oracle from 2001:db8::1 port 22").unwrap();
        assert_eq!((a.user.as_deref(), a.src_ip), (Some("oracle"), ip("2001:db8::1")));

        // Counted via the "Invalid user" line instead.
        assert!(parse_auth("sshd[9]: Failed password for invalid user oracle from 1.2.3.4 port 22 ssh2").is_none());
        // ...but a real user whose name starts with "in" is still counted.
        assert!(parse_auth("sshd[9]: Failed password for ingrid from 1.2.3.4 port 22 ssh2").is_some());

        let a = parse_auth("2026-12-17 10:00:00.000 host sshd[77]: Accepted publickey for alice from 10.0.0.5 port 50000 ssh2: ED25519").unwrap();
        assert_eq!((a.outcome, a.user.as_deref()), (AuthOutcome::Success, Some("alice")));
    }

    #[test]
    fn parses_sudo_su_vnc() {
        let a = parse_auth("Dec 17 10:00:01 host sudo[5]:     bob : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh").unwrap();
        assert_eq!((a.service.as_str(), a.user.as_deref()), ("sudo", Some("bob")));
        let a = parse_auth("su[1]: FAILED SU (to root) eve on pts/1").unwrap();
        assert_eq!(a.user.as_deref(), Some("eve"));
        let a = parse_auth("screensharingd[88]: Authentication: FAILED :: User Name: admin :: Viewer Address: 198.51.100.4 :: Type: DH").unwrap();
        assert_eq!((a.service.as_str(), a.src_ip), ("screensharing", ip("198.51.100.4")));
        assert!(parse_auth("kernel: eth0 link up").is_none());
    }

    /// Who failed to log in, according to `log`.
    fn failures(log: &str) -> Vec<String> {
        let mut parser = LogParser::default();
        let events = log.lines().flat_map(|l| parser.events("secure", l));
        let failed = |e| match e {
            HostEvent::Auth { service, outcome: AuthOutcome::Failure, user, src_ip, .. } => {
                Some(format!("{service} {} {}", user.unwrap_or_default(), src_ip.map_or("-".into(), |i| i.to_string())))
            }
            _ => None,
        };
        events.filter_map(failed).collect()
    }

    #[test]
    fn parses_openssh_9_8_process_names() {
        // From Rocky Linux 9.9.
        let user = "Dec 26 23:32:08 host sshd-session[20142]: Invalid user admin9 from 192.168.64.1 port 57379";
        assert_eq!(failures(user), ["sshd admin9 192.168.64.1"]);
        let ok =
            parse_auth("host sshd-session[2]: Accepted password for root from 192.168.64.1 port 57594 ssh2").unwrap();
        assert_eq!((ok.outcome, ok.user.as_deref()), (AuthOutcome::Success, Some("root")));
        let forged = "sshd[4]: Invalid user x from 8.8.8.8 port 1 from 192.168.64.1 port 57379";
        assert_eq!(failures(forged), ["sshd x from 8.8.8.8 port 1 192.168.64.1"]);
        assert!(parse_auth("host sshd-auth[3]: Failed password for root from 1.2.3.4 port 5 ssh2").is_some());
    }

    #[test]
    fn refused_keys_count_once_per_connection() {
        // Only the last line tells of a refused key.
        let log = "sshd-session[7]: Connection closed by authenticating user root 192.168.64.1 port 57592 [preauth]\n\
                   sshd-session[8]: Disconnected from authenticating user root 192.168.64.1 port 57593 [preauth]";
        assert_eq!(failures(log), ["sshd root 192.168.64.1"; 2]);
        // Wrong passwords were counted already.
        let log = "sshd-session[9]: Failed password for bob from 192.168.64.1 port 57554 ssh2\n\
                   sshd-session[9]: Failed password for bob from 192.168.64.1 port 57554 ssh2\n\
                   sshd-session[9]: Connection closed by authenticating user bob 192.168.64.1 port 57554 [preauth]";
        assert_eq!(failures(log).len(), 2);
        let log = "sshd[5]: Invalid user oracle from 1.2.3.4 port 22\n\
                   sshd[5]: Connection closed by invalid user oracle 1.2.3.4 port 22 [preauth]";
        assert_eq!(failures(log), ["sshd oracle 1.2.3.4"]);
    }

    #[test]
    fn su_failures_count_once_wherever_they_are_logged() {
        let pam = "su[20476]: pam_unix(su-l:auth): authentication failure; logname=al uid=1000 euid=0 tty= ruser=al rhost=  user=root";
        let own = "su[20476]: FAILED SU (to root) al on none";
        assert_eq!(failures(pam), ["su al -"]);
        assert_eq!(failures(own), ["su al -"]);
        assert_eq!(failures(&format!("{pam}\n{own}")), ["su al -"]);
    }

    #[test]
    fn remembered_processes_are_bounded() {
        let mut parser = LogParser::default();
        for pid in 0..5000 {
            parser.events("secure", &format!("sshd[{pid}]: Failed password for root from 1.2.3.4 port 1 ssh2"));
        }
        assert_eq!(parser.failed.len(), MAX_FAILED);
    }

    #[test]
    fn a_line_becomes_a_log_event_and_an_auth_event() {
        let mut parser = LogParser::default();
        let evs = parser.events("auth.log", "sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2");
        assert_eq!(evs.len(), 2);
        assert_eq!(parser.events("auth.log", "hello").len(), 1);
    }

    #[test]
    fn tail_follows_appends_rotation_and_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.log");
        std::fs::write(&path, "old line\n").unwrap();
        let mut t = FileTail::new(&path, false);
        let mut out = Vec::new();
        t.poll(&mut out);
        assert!(out.is_empty(), "starts at end of file");

        let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        write!(f, "one\ntw").unwrap();
        t.poll(&mut out);
        assert_eq!(out, vec!["one"]);
        writeln!(f, "o").unwrap();
        t.poll(&mut out);
        assert_eq!(out, vec!["one", "two"]);

        // Rotation: rename and create a new file.
        std::fs::rename(&path, dir.path().join("auth.log.1")).unwrap();
        std::fs::write(&path, "three\n").unwrap();
        t.poll(&mut out);
        assert_eq!(out.last().unwrap(), "three");

        // Truncation.
        std::fs::write(&path, "").unwrap();
        t.poll(&mut out);
        std::fs::write(&path, "four\n").unwrap();
        t.poll(&mut out);
        assert_eq!(out.last().unwrap(), "four");
    }

    #[test]
    fn tail_reads_files_created_later_from_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("late.log");
        let mut t = FileTail::new(&path, false);
        let mut out = Vec::new();
        t.poll(&mut out);
        std::fs::write(&path, "a\nb\n").unwrap();
        t.poll(&mut out);
        assert_eq!(out, vec!["a", "b"]);
    }

    #[test]
    fn command_source_streams_lines() {
        let (tx, rx) = crossbeam_channel::unbounded();
        let stop = Arc::new(AtomicBool::new(false));
        let h = spawn_command_source("printf 'x\\ny\\n'".into(), tx, stop.clone());
        let a = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let b = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!((a.1.as_str(), b.1.as_str()), ("x", "y"));
        stop.store(true, Ordering::Relaxed);
        h.join().unwrap();
    }

    #[test]
    fn command_source_stops_promptly_while_command_is_silent() {
        let (tx, _rx) = crossbeam_channel::unbounded();
        let stop = Arc::new(AtomicBool::new(false));
        // A pipeline keeps sh alive with a grandchild holding stdout open, the
        // case that used to block shutdown until the next line arrived.
        let h = spawn_command_source("sleep 30 | cat".into(), tx, stop.clone());
        std::thread::sleep(Duration::from_millis(300));
        let t = std::time::Instant::now();
        stop.store(true, Ordering::Relaxed);
        h.join().unwrap();
        assert!(t.elapsed() < Duration::from_secs(3), "stop took {:?}", t.elapsed());
    }
}
