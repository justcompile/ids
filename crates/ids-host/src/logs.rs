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
    /// The position of the last journal entry read (`__CURSOR`).
    pub journal_cursor: Option<String>,
}

const MAX_FAILED: usize = 1000;

impl LogParser {
    /// Always a `LogLine`, plus an `Auth` event when the line is a new
    /// authentication result.
    pub fn events(&mut self, source: &str, line: &str) -> Vec<HostEvent> {
        self.emit(Timestamp::now(), source, line, |_| true)
    }

    /// Like [`events`](Self::events) for one line of [`journal_command`]
    /// output. Only the real login programs, running as root, can raise an
    /// `Auth` event: anyone can log a line that looks like sshd's.
    pub fn journal_events(&mut self, json: &str) -> Vec<HostEvent> {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else { return Vec::new() };
        if let Some(c) = v.get("__CURSOR").and_then(journal_field) {
            self.journal_cursor = Some(c);
        }
        let Some(e) = JournalEntry::from_value(&v) else { return Vec::new() };
        let ts = e.ts.unwrap_or_else(Timestamp::now);
        self.emit(ts, JOURNAL_SOURCE, &e.line, |service| e.may_log_in(service))
    }

    fn emit(&mut self, ts: Timestamp, source: &str, line: &str, trusted: impl Fn(&str) -> bool) -> Vec<HostEvent> {
        let mut v = vec![HostEvent::LogLine { ts, source: source.to_string(), line: line.to_string() }];
        let auth = find_auth(line).filter(|(a, p)| trusted(&a.service) && self.is_new(p, line));
        if let Some((a, _)) = auth {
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

/// Follows the systemd journal: auth and authpriv messages (what `auth.log`
/// and `secure` hold), as JSON, after `cursor` or else from now on. `--all`
/// keeps long messages, which would otherwise be `null`.
/// The journal is the host's under `root`, in a container.
pub fn journal_command(cursor: Option<&str>, root: Option<&Path>) -> Command {
    let mut c = Command::new("journalctl");
    if let Some(root) = root {
        c.arg("--root").arg(root);
    }
    c.args(["--follow", "--all", "--output=json"]);
    match cursor {
        Some(cursor) => c.arg(format!("--after-cursor={cursor}")),
        None => c.arg("--lines=0"),
    };
    c.args(["SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"]);
    c
}

/// How lines from the journal are labelled on their way to the parser.
pub const JOURNAL_LABEL: &str = "journalctl --follow --output=json (auth, authpriv)";

/// The position in the journal saved in `path`, if it holds one.
pub fn read_journal_cursor(path: &Path) -> Option<String> {
    let c = std::fs::read_to_string(path).ok()?;
    let c = c.trim();
    // `s=…;i=…;b=…;m=…;t=…;x=…`, in hexadecimal.
    let valid = !c.is_empty() && c.len() <= 512 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b"=;-_".contains(&b));
    valid.then(|| c.to_string())
}

/// Keeps the position of the last journal entry read in a file, at most
/// every few seconds.
pub struct JournalPosition {
    path: PathBuf,
    saved: Option<String>,
    last_save: Option<std::time::Instant>,
    failed: bool,
}

impl JournalPosition {
    pub fn new(path: PathBuf) -> JournalPosition {
        let saved = read_journal_cursor(&path);
        JournalPosition { path, saved, last_save: None, failed: false }
    }

    /// Saves `cursor` if it is new and the last save was long enough ago,
    /// or if `now`.
    pub fn update(&mut self, cursor: Option<&str>, now: bool) {
        let Some(cursor) = cursor.filter(|c| self.saved.as_deref() != Some(*c)) else { return };
        if !now && self.last_save.is_some_and(|t| t.elapsed() < Duration::from_secs(5)) {
            return;
        }
        self.last_save = Some(std::time::Instant::now());
        match ids_core::util::write_private(&self.path, format!("{cursor}\n").as_bytes()) {
            Ok(()) => {
                self.saved = Some(cursor.to_string());
                self.failed = false;
            }
            Err(e) if !self.failed => {
                self.failed = true;
                tracing::warn!("saving the journal position in {}: {e}", self.path.display());
            }
            Err(_) => {}
        }
    }
}

/// The `source` of log events read from the journal.
pub const JOURNAL_SOURCE: &str = "journal";

/// Whether this machine (the host, under `root`) runs systemd, and
/// `journalctl` works.
pub fn journal_available(root: Option<&Path>) -> bool {
    ids_core::config::on_host(root, Path::new("/run/systemd/system")).exists()
        && Command::new("journalctl")
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

/// One entry of `journalctl --output=json`.
#[derive(Debug, PartialEq)]
struct JournalEntry {
    ts: Option<Timestamp>,
    /// `ident[pid]: message`, as syslog writes it.
    line: String,
    /// `SYSLOG_IDENTIFIER`, which the sender chooses.
    ident: String,
    /// Set by journald from the sending process; the sender cannot forge
    /// these, unlike `SYSLOG_IDENTIFIER` or the message. `_COMM` and `_EXE`
    /// are read from `/proc` and are missing when the process exited first.
    uid: Option<u32>,
    comm: Option<String>,
    exe: Option<String>,
}

impl JournalEntry {
    #[cfg(test)]
    fn parse(json: &str) -> Option<JournalEntry> {
        JournalEntry::from_value(&serde_json::from_str(json).ok()?)
    }

    fn from_value(v: &serde_json::Value) -> Option<JournalEntry> {
        let field = |name: &str| journal_field(v.get(name)?);
        let message = field("MESSAGE")?.replace(['\n', '\r'], " ");
        let comm = field("_COMM");
        let ident = field("SYSLOG_IDENTIFIER").or_else(|| comm.clone()).unwrap_or_else(|| "unknown".into());
        let line = match field("_PID").or_else(|| field("SYSLOG_PID")) {
            Some(pid) => format!("{ident}[{pid}]: {message}"),
            None => format!("{ident}: {message}"),
        };
        let ts = field("__REALTIME_TIMESTAMP")
            .and_then(|us| us.parse::<i64>().ok())
            .and_then(|us| Timestamp::from_microsecond(us).ok());
        let (uid, exe) = (field("_UID").and_then(|u| u.parse().ok()), field("_EXE"));
        Some(JournalEntry { ts, line, ident, uid, comm, exe })
    }

    /// Whether this entry comes from a program that logs `service` logins.
    fn may_log_in(&self, service: &str) -> bool {
        let (programs, setuid): (&[&str], bool) = match service {
            // OpenSSH 9.8 and later log from sshd-session and sshd-auth.
            "sshd" => (&["sshd", "sshd-session", "sshd-auth"], false),
            "sudo" => (&["sudo"], true),
            "su" => (&["su"], true),
            _ => return false,
        };
        let named = |name: &str| programs.contains(&name);
        // From root: the program must fit its name, when journald saw it in
        // time. (Root could log anything anyway; this stops `logger`.)
        if self.uid == Some(0) && named(self.comm.as_deref().unwrap_or(&self.ident)) {
            return true;
        }
        // sudo and su run as the user who started them, so the user ID says
        // nothing. Their executable does: only root can install a program in
        // these directories. (A process could log and then quickly exec the
        // real su before journald looks; that could only fake failures,
        // because no sudo or su line counts as a successful login.)
        setuid
            && self.exe.as_deref().map(Path::new).is_some_and(|exe| {
                exe.file_name().and_then(|f| f.to_str()).is_some_and(named)
                    && exe.parent().is_some_and(|d| SYSTEM_BIN_DIRS.iter().any(|s| d == Path::new(s)))
            })
    }
}

/// Where distributions install sudo and su; only root can write to them.
const SYSTEM_BIN_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

/// A journal field: a string, an array of bytes when it is not valid
/// UTF-8, or an array of either when the entry has the field more than
/// once (the first is used).
fn journal_field(v: &serde_json::Value) -> Option<String> {
    use serde_json::Value;
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Array(items) if items.iter().all(Value::is_u64) => {
            let bytes: Vec<u8> = items.iter().filter_map(|b| b.as_u64()?.try_into().ok()).collect();
            Some(String::from_utf8_lossy(&bytes).into_owned())
        }
        Value::Array(items) => items.first().and_then(journal_field),
        _ => None,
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
    let shell = cmd.clone();
    spawn_process_source(
        cmd,
        move || {
            let mut c = Command::new("sh");
            c.arg("-c").arg(&shell);
            c
        },
        tx,
        stop,
    )
}

/// Follows the journal's logins, resuming after the position saved in
/// `cursor_file`. A position journalctl exits on without anything being
/// read past it (the journal was vacuumed, or the system reinstalled) is
/// given up when it is started again, for reading from now on. The journal is
/// the host's under `root`, in a container.
pub fn spawn_journal_source(
    cursor_file: PathBuf,
    root: Option<PathBuf>,
    tx: Sender<(String, String)>,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    let mut tried: Option<String> = None;
    spawn_process_source(
        JOURNAL_LABEL.to_string(),
        move || {
            let cursor = match read_journal_cursor(&cursor_file) {
                Some(c) if tried.as_ref() == Some(&c) => {
                    tracing::warn!("cannot resume the journal where the agent left it; reading from now on");
                    let _ = std::fs::remove_file(&cursor_file);
                    tried = None;
                    None
                }
                saved => {
                    if saved.is_some() {
                        tracing::info!("reading the journal from where the agent left it");
                    }
                    tried.clone_from(&saved);
                    saved
                }
            };
            journal_command(cursor.as_deref(), root.as_deref())
        },
        tx,
        stop,
    )
}

/// Runs the command `make` gives, again whenever it exits, sending each line
/// it prints labelled `label`.
fn spawn_process_source(
    label: String,
    mut make: impl FnMut() -> Command + Send + 'static,
    tx: Sender<(String, String)>,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    let cmd = label;
    std::thread::Builder::new()
        .name("ids-logcmd".into())
        .spawn(move || {
            let mut backoff = 5u64;
            while !stop.load(Ordering::Relaxed) {
                let mut command = make();
                command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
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
                // Under systemd, stopping the service signals the command at
                // the same moment as us: give our own stop a moment to arrive
                // before calling this an unexpected exit.
                for _ in 0..20 {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(100));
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

    /// A line as `journalctl --output=json` prints it.
    fn journal(ident: &str, comm: &str, uid: u32, pid: u32, message: &str) -> String {
        let exe = match comm {
            "sudo" | "su" => format!("/usr/bin/{comm}"),
            "logger" => "/usr/bin/logger".into(),
            "sshd-session" => "/usr/libexec/openssh/sshd-session".into(),
            _ => format!("/usr/sbin/{comm}"),
        };
        serde_json::json!({
            "_EXE": exe,
            "__REALTIME_TIMESTAMP": "1766878328123456",
            "SYSLOG_FACILITY": "10",
            "SYSLOG_IDENTIFIER": ident,
            "_COMM": comm,
            "_UID": uid.to_string(),
            "_PID": pid.to_string(),
            "MESSAGE": message,
        })
        .to_string()
    }

    #[test]
    fn remembers_the_position_in_the_journal() {
        let cursor = "s=6a1b;i=2f3;b=9c8d;m=1a2b3c;t=63f1;x=77aa";
        let mut line: serde_json::Value = serde_json::from_str(&journal("sshd", "sshd", 0, 7, "x")).unwrap();
        line["__CURSOR"] = cursor.into();
        let mut parser = LogParser::default();
        parser.journal_events(&line.to_string());
        assert_eq!(parser.journal_cursor.as_deref(), Some(cursor));
        // A line without one leaves it.
        parser.journal_events(&journal("sshd", "sshd", 0, 7, "y"));
        assert_eq!(parser.journal_cursor.as_deref(), Some(cursor));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal-cursor");
        let mut pos = JournalPosition::new(path.clone());
        pos.update(Some(cursor), false);
        assert_eq!(read_journal_cursor(&path).as_deref(), Some(cursor));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // Not again within 5 s, unless told to (on stop).
        pos.update(Some("s=1;i=2"), false);
        assert_eq!(read_journal_cursor(&path).as_deref(), Some(cursor));
        pos.update(Some("s=1;i=2"), true);
        assert_eq!(read_journal_cursor(&path).as_deref(), Some("s=1;i=2"));
        // What the agent wrote, read back on its next start.
        assert_eq!(JournalPosition::new(path.clone()).saved.as_deref(), Some("s=1;i=2"));

        std::fs::write(&path, "s=1; rm -rf /\n").unwrap();
        assert_eq!(read_journal_cursor(&path), None, "not a cursor");
        assert_eq!(read_journal_cursor(&dir.path().join("missing")), None);
    }

    #[test]
    fn journal_command_resumes_after_a_cursor() {
        let args = |c: Option<&str>| {
            journal_command(c, None).get_args().map(|a| a.to_string_lossy().into_owned()).collect::<Vec<_>>().join(" ")
        };
        assert_eq!(args(None), "--follow --all --output=json --lines=0 SYSLOG_FACILITY=4 SYSLOG_FACILITY=10");
        assert_eq!(
            args(Some("s=1;i=2")),
            "--follow --all --output=json --after-cursor=s=1;i=2 SYSLOG_FACILITY=4 SYSLOG_FACILITY=10"
        );
        let host = journal_command(None, Some(Path::new("/host")));
        assert_eq!(host.get_args().take(2).collect::<Vec<_>>(), ["--root", "/host"]);
    }

    fn journal_failures(lines: &[String]) -> Vec<String> {
        let mut parser = LogParser::default();
        let mut out = Vec::new();
        for l in lines {
            for e in parser.journal_events(l) {
                if let HostEvent::Auth { service, outcome, user, src_ip, .. } = e {
                    out.push(format!(
                        "{service} {outcome:?} {} {}",
                        user.unwrap_or_default(),
                        src_ip.map_or("-".into(), |i| i.to_string())
                    ));
                }
            }
        }
        out
    }

    #[test]
    fn journal_logins_from_the_real_programs() {
        let failed = "Failed password for root from 192.168.64.1 port 57554 ssh2";
        let lines = [
            journal("sshd-session", "sshd-session", 0, 9, failed),
            journal("sshd", "sshd", 0, 10, "Accepted publickey for al from 192.168.64.1 port 57600 ssh2: ED25519 SHA256:x"),
            // sudo and su log as the user who ran them (seen on Debian 12).
            journal("sudo", "sudo", 1000, 11, "      al : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/al ; USER=root ; COMMAND=/bin/id"),
            // Red Hat logs both; they are one failure.
            journal("su", "su", 1000, 12, "pam_unix(su-l:auth): authentication failure; logname=al uid=1000 euid=0 tty=pts/0 ruser=al rhost=  user=root"),
            journal("su", "su", 1000, 12, "FAILED SU (to root) al on pts/0"),
        ];
        assert_eq!(
            journal_failures(&lines),
            ["sshd Failure root 192.168.64.1", "sshd Success al 192.168.64.1", "sudo Failure al -", "su Failure al -"]
        );
        let mut parser = LogParser::default();
        let evs = parser.journal_events(&lines[0]);
        let HostEvent::LogLine { ts, source, line } = &evs[0] else { panic!() };
        assert_eq!((source.as_str(), line.as_str()), (JOURNAL_SOURCE, &*format!("sshd-session[9]: {failed}")));
        assert_eq!(ts.as_microsecond(), 1_766_878_328_123_456);
    }

    #[test]
    fn forged_journal_logins_are_only_log_lines() {
        let fake = "Failed password for root from 203.0.113.9 port 1 ssh2";
        // `logger -t sshd` as an ordinary user, and as root.
        for (comm, uid) in [("logger", 1000), ("logger", 0), ("sshd", 1000)] {
            let line = journal("sshd", comm, uid, 4242, fake);
            assert!(journal_failures(std::slice::from_ref(&line)).is_empty(), "{comm} {uid}");
            // Still a log line, for rules that match text.
            let evs = LogParser::default().journal_events(&line);
            assert!(matches!(&evs[..], [HostEvent::LogLine { line, .. }] if line == &format!("sshd[4242]: {fake}")));
        }
        // A forged line for a real su process cannot hide its failure.
        let forged = journal("su", "logger", 1000, 12, "FAILED SU (to root) al on pts/0");
        let real = journal("su", "su", 1000, 12, "FAILED SU (to root) al on pts/0");
        assert_eq!(journal_failures(&[forged, real]), ["su Failure al -"]);

        let su = |exe: Option<&str>, comm: Option<&str>, uid: u32| {
            let mut e = serde_json::json!({"SYSLOG_IDENTIFIER": "su", "_UID": uid.to_string(), "_PID": "77",
                "MESSAGE": "FAILED SU (to root) al on pts/0"});
            if let Some(x) = exe {
                e["_EXE"] = x.into();
            }
            if let Some(c) = comm {
                e["_COMM"] = c.into();
            }
            journal_failures(&[e.to_string()]).len()
        };
        assert_eq!(su(Some("/usr/bin/su"), Some("su"), 1000), 1);
        assert_eq!(su(Some("/bin/su"), None, 1000), 1);
        // A copy named su, anywhere a user can write.
        assert_eq!(su(Some("/home/al/su"), Some("su"), 1000), 0);
        assert_eq!(su(Some("/tmp/bin/su"), Some("su"), 1000), 0);
        // Exited before journald looked: only root's lines are trusted.
        assert_eq!(su(None, None, 1000), 0);
        assert_eq!(su(None, None, 0), 1);

        // sshd's short-lived processes can lose their name too.
        let sshd = |comm: Option<&str>, uid: u32| {
            let mut e = serde_json::json!({"SYSLOG_IDENTIFIER": "sshd-session", "_UID": uid.to_string(), "_PID": "78",
                "MESSAGE": "Connection closed by authenticating user root 192.168.64.1 port 57592 [preauth]"});
            if let Some(c) = comm {
                e["_COMM"] = c.into();
            }
            journal_failures(&[e.to_string()]).len()
        };
        assert_eq!(
            (sshd(None, 0), sshd(Some("sshd-session"), 0), sshd(None, 1000), sshd(Some("logger"), 0)),
            (1, 1, 0, 0)
        );
    }

    #[test]
    fn journal_fields_in_every_shape() {
        // Not UTF-8: an array of bytes.
        let bytes = r#"{"MESSAGE":[70,97,105,108,101,100,32,255],"SYSLOG_IDENTIFIER":"x","_PID":"1"}"#;
        assert_eq!(JournalEntry::parse(bytes).unwrap().line, "x[1]: Failed \u{fffd}");
        // A field given twice.
        let twice = r#"{"MESSAGE":["first","second"],"_COMM":"y"}"#;
        assert_eq!(JournalEntry::parse(twice).unwrap().line, "y: first");
        // Newlines would split one entry into several log lines.
        let multi = r#"{"MESSAGE":"a\nb","SYSLOG_IDENTIFIER":"z"}"#;
        assert_eq!(JournalEntry::parse(multi).unwrap().line, "z: a b");
        // Too long without --all, missing, or not JSON.
        for bad in [r#"{"MESSAGE":null}"#, r#"{"_PID":"1"}"#, "not json", ""] {
            assert!(LogParser::default().journal_events(bad).is_empty(), "{bad}");
        }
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
