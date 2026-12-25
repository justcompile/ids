//! Alone in its file, and so in its process, on purpose: a test running in
//! parallel could start a child between the terminal being opened and marked
//! close-on-exec. That child would hold the terminal open.
#![cfg(unix)]

use std::process::Command;

/// Kills the process when the test ends, however it ends.
struct Running(std::process::Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// SIGHUP also means "your terminal is gone": a sensor started in one must
/// stop then, not reload and carry on unattended.
#[test]
fn closing_the_terminal_stops_it() {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    let dir = tempfile::tempdir().unwrap();
    let ids = || Command::new(env!("CARGO_BIN_EXE_ids"));
    assert!(ids().args(["synth", "d.pcap"]).current_dir(dir.path()).output().unwrap().status.success());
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

    let mut cmd = ids();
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
