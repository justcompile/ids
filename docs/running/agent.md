# Host agent

```sh
sudo ids agent    # root lets it read /etc/sudoers, the journal or auth logs, all processes
```

The agent watches the following:

- **File integrity:** SHA-256, mode and ownership of `/etc/passwd`, `/etc/sudoers`, `~/.ssh`, and similar files. As root on Linux, `~/` covers every account's home directory. On its first run it records a silent baseline.
- **Persistence locations:** LaunchAgents and LaunchDaemons on macOS; cron, systemd units and `rc.local` on Linux.
- **Authentication logs:** on Linux with systemd, the journal (`journalctl`), so it works on systems that write no log files, such as a default Debian 12 or Amazon Linux 2023. A login counts only when the journal shows it came from the real sshd (running as root), sudo or su (their executable in `/usr/bin` or similar): anyone can write a fake sshd line with `logger`. The agent remembers where it stopped reading (`journal-cursor`), so logins logged while it was stopped are read when it starts again. Without systemd, or with `journal = false` in `[agent.logs]`, it follows `/var/log/auth.log` or `/var/log/secure`. If there is neither, it warns that logins are not monitored. On macOS it reads `log stream` for sshd, sudo, su and Screen Sharing.
- **New processes:** command lines are checked against host rules such as reverse shells, download-and-execute, and disabling security controls. On Linux, as root, the kernel reports every program as it starts, through eBPF, so even one that runs for a millisecond is seen with its arguments. Elsewhere, or with `ebpf = false` in `[agent.process]`, the process table is read every 2 s.
