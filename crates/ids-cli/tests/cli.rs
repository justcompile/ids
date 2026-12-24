//! Drives the real `ids` binary.

use std::path::Path;
use std::process::{Command, Output};

fn ids(args: &[&str], cwd: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ids")).args(args).current_dir(cwd).env("NO_COLOR", "1").output().expect("run ids")
}

fn rules_dir() -> String {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules").to_string_lossy().into_owned()
}

#[test]
fn synth_then_pcap_json() {
    let dir = tempfile::tempdir().unwrap();
    let out = ids(&["synth", "demo.pcap"], dir.path());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("syn-flood"));

    let rules = rules_dir();
    let out = ids(&["--rules", &rules, "pcap", "demo.pcap", "--json", "--alert-log", "alerts.jsonl"], dir.path());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).unwrap();
    let alerts: Vec<serde_json::Value> = stdout.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(alerts.len() >= 20);
    assert!(alerts.iter().any(|a| a["rule_id"] == "BHV-PORTSCAN"));
    assert!(alerts.iter().all(|a| !a["sensor"].as_str().unwrap().is_empty()));
    // The alert log holds the same alerts.
    let log = std::fs::read_to_string(dir.path().join("alerts.jsonl")).unwrap();
    assert_eq!(log.lines().count(), alerts.len());
    // The summary goes to stderr.
    assert!(String::from_utf8_lossy(&out.stderr).contains("summary"));
}

#[test]
fn min_severity_filters() {
    let dir = tempfile::tempdir().unwrap();
    assert!(ids(&["synth", "d.pcap"], dir.path()).status.success());
    let rules = rules_dir();
    let out = ids(
        &["--rules", &rules, "--no-alert-log", "--min-severity", "critical", "pcap", "d.pcap", "--json"],
        dir.path(),
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.lines().count() >= 1);
    assert!(stdout.lines().all(|l| l.contains("\"severity\":\"critical\"")));
}

#[test]
fn rules_check_and_errors() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_dir();
    let out = ids(&["--rules", &rules, "rules", "check"], dir.path());
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("OK:"));

    std::fs::write(dir.path().join("bad.yaml"), "- { id: X, title: x, network: { proto: sctp } }").unwrap();
    let out = ids(&["--rules", "bad.yaml", "rules", "check"], dir.path());
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown proto"));

    let out = ids(&["--rules", "nope", "pcap", "missing.pcap"], dir.path());
    assert!(!out.status.success());
}

#[test]
fn config_output_round_trips() {
    let dir = tempfile::tempdir().unwrap();
    let out = ids(&["config"], dir.path());
    assert!(out.status.success());
    std::fs::write(dir.path().join("ids.toml"), &out.stdout).unwrap();
    // ./ids.toml is picked up automatically and must parse.
    let again = ids(&["config"], dir.path());
    assert!(again.status.success(), "{}", String::from_utf8_lossy(&again.stderr));
    assert_eq!(out.stdout, again.stdout);
}

#[test]
fn example_config_is_valid() {
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/ids.example.toml");
    let dir = tempfile::tempdir().unwrap();
    let out = ids(&["--config", example.to_str().unwrap(), "config"], dir.path());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

/// Kills the process when a test ends, however it ends.
#[cfg(unix)]
struct Running(std::process::Child);

#[cfg(unix)]
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(unix)]
#[test]
fn reload_by_api_and_signal() {
    use std::time::Duration;
    let dir = tempfile::tempdir().unwrap();
    assert!(ids(&["synth", "d.pcap"], dir.path()).status.success());
    let write_rules = |n: usize| {
        let rule = |i| format!("- {{ id: R-{i}, title: t, network: {{ proto: tcp, dst_port: {} }} }}\n", i + 1);
        std::fs::write(dir.path().join("r.yaml"), (0..n).map(rule).collect::<String>()).unwrap();
    };
    write_rules(1);
    std::fs::write(dir.path().join("ids.toml"), "[general]\nrules = [\"r.yaml\"]\n").unwrap();

    let addr = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();
    // At real speed the replay outlasts the test, so the engine stays up.
    let child = Command::new(env!("CARGO_BIN_EXE_ids"))
        .args(["serve", "--quiet", "--listen", &addr, "--token", "tok", "--replay", "d.pcap", "--replay-speed", "1"])
        .current_dir(dir.path())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let running = Running(child);

    let loaded = || -> Option<u64> {
        let mut r = ureq::get(&format!("http://{addr}/api/stats")).call().ok()?;
        let v: serde_json::Value = r.body_mut().read_json().ok()?;
        v["sensors"][0]["stats"]["rules_network"].as_u64()
    };
    let wait_for = |n: u64| {
        for _ in 0..100 {
            if loaded() == Some(n) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("expected {n} rules, have {:?}", loaded());
    };
    let post =
        || ureq::post(&format!("http://{addr}/api/rules/reload")).header("Authorization", "Bearer tok").send_empty();
    let hup = || {
        let pid = running.0.id().to_string();
        assert!(Command::new("kill").args(["-HUP", &pid]).status().unwrap().success());
    };
    wait_for(1);

    write_rules(2);
    let v: serde_json::Value = post().unwrap().body_mut().read_json().unwrap();
    assert_eq!((v["rules_network"].as_u64(), v["restart_needed"].as_bool()), (Some(2), Some(false)));
    wait_for(2);

    write_rules(3);
    hup();
    wait_for(3);

    // A broken suppression keeps everything as it was, new rules included.
    write_rules(4);
    let config = |extra: &str| {
        std::fs::write(dir.path().join("ids.toml"), format!("[general]\nrules = [\"r.yaml\"]\n{extra}")).unwrap()
    };
    config("[[detect.suppress]]\nrules = [\"*\"]\n");
    assert!(matches!(post(), Err(ureq::Error::StatusCode(422))));
    hup();
    std::thread::sleep(Duration::from_millis(2500));
    assert_eq!(loaded(), Some(3));

    config("[[detect.suppress]]\nrules = [\"R-1\"]\n[detect.portscan]\ndistinct_ports = 9\n");
    let v: serde_json::Value = post().unwrap().body_mut().read_json().unwrap();
    assert_eq!((v["suppressions"].as_u64(), v["restart_needed"].as_bool()), (Some(1), Some(true)));
    wait_for(4);
}

/// SIGHUP also means "your terminal is gone": a sensor started in one must
/// stop then, not reload and carry on unattended.
#[cfg(unix)]
#[test]
fn closing_the_terminal_stops_it() {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    let dir = tempfile::tempdir().unwrap();
    assert!(ids(&["synth", "d.pcap"], dir.path()).status.success());
    let addr = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();

    let (mut master, mut slave) = (0, 0);
    // SAFETY: openpty fills in two descriptors that nothing else owns.
    let (master, slave) = unsafe {
        let null = std::ptr::null_mut();
        assert_eq!(libc::openpty(&mut master, &mut slave, null, null.cast(), null.cast()), 0);
        (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave))
    };
    // The child must not inherit the end whose closing it should notice.
    // SAFETY: a plain fcntl on a descriptor we own.
    assert_eq!(unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) }, 0);

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ids"));
    cmd.args(["--no-alert-log", "serve", "--quiet", "--listen", &addr, "--replay", "d.pcap", "--replay-speed", "1"])
        .current_dir(dir.path())
        .stdin(slave)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // SAFETY: only async-signal-safe calls: the child leads a new session
    // whose controlling terminal is its stdin.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut running = Running(cmd.spawn().unwrap());
    drop(cmd);
    let pause = || std::thread::sleep(std::time::Duration::from_millis(100));
    let up = (0..100).any(|_| {
        pause();
        std::net::TcpStream::connect(&addr).is_ok()
    });
    assert!(up, "server never came up");

    drop(master);
    let status = (0..100).find_map(|_| {
        pause();
        running.0.try_wait().unwrap()
    });
    // A clean stop, not death by signal.
    assert!(status.expect("still running after its terminal closed").success());
}
