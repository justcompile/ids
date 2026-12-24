//! Reloading rules and suppressions into a running engine, on SIGHUP or
//! `POST /api/rules/reload`.

use crate::pipeline;
use crossbeam_channel::{bounded, Receiver, Sender};
use ids_core::config::Config;
use ids_detect::{RuleSet, Suppressions};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// What the engine thread swaps in, together or not at all.
pub struct Update {
    pub rules: RuleSet,
    pub suppress: Suppressions,
}

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub rules_network: usize,
    pub rules_host: usize,
    pub rules_disabled: usize,
    pub suppressions: usize,
    /// Other settings in the config file changed; they need a restart.
    pub restart_needed: bool,
}

pub struct Reloader {
    /// The config file read at startup, if there was one.
    config: Option<PathBuf>,
    /// `--rules`, which overrides the file's `general.rules`.
    cli_rules: Vec<PathBuf>,
    /// The file as it was at startup, to notice changes a reload can't apply.
    started_with: Config,
    /// A rules path that disappears is an error unless there were no rules.
    had_rules: bool,
    tx: Sender<Update>,
    /// One reload at a time.
    busy: Mutex<()>,
}

/// The parts of a config that only a restart applies.
fn fixed_part(cfg: &Config) -> serde_json::Value {
    let mut cfg = cfg.clone();
    cfg.general.rules.clear();
    cfg.detect.suppress.clear();
    serde_json::to_value(cfg).unwrap_or_default()
}

impl Reloader {
    pub fn new(
        config: Option<PathBuf>,
        cli_rules: Vec<PathBuf>,
        started_with: Config,
        had_rules: bool,
    ) -> (Arc<Reloader>, Receiver<Update>) {
        let (tx, rx) = bounded(1);
        (Arc::new(Reloader { config, cli_rules, started_with, had_rules, tx, busy: Mutex::new(()) }), rx)
    }

    /// Reads the config file and rules again and hands them to the engine.
    /// On any error the engine keeps what it has.
    pub fn reload(&self) -> anyhow::Result<Summary> {
        let _one = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        let mut cfg = match &self.config {
            Some(p) => Config::load(p)?,
            None if Path::new(crate::DEFAULT_CONFIG).exists() => Config::load(Path::new(crate::DEFAULT_CONFIG))?,
            None => Config::default(),
        };
        let restart_needed = fixed_part(&cfg) != fixed_part(&self.started_with);
        if !self.cli_rules.is_empty() {
            cfg.general.rules = self.cli_rules.clone();
        }
        // The detectors still use the variables from startup; so must these.
        cfg.detect.vars = self.started_with.detect.vars.clone();
        let rules = pipeline::rules(&cfg, self.had_rules)?;
        let suppress = Suppressions::compile(&cfg.detect.suppress, &cfg.detect.vars)?;
        let summary = Summary {
            rules_network: rules.net.len(),
            rules_host: rules.host.len(),
            rules_disabled: rules.disabled,
            suppressions: suppress.len(),
            restart_needed,
        };
        self.tx.send(Update { rules, suppress }).map_err(|_| anyhow::anyhow!("the detection engine has stopped"))?;
        if restart_needed {
            tracing::warn!("other settings in the config file changed; restart to apply them");
        }
        Ok(summary)
    }

    fn reload_and_log(&self) {
        match self.reload() {
            Ok(s) => tracing::info!("reloaded rules and {} suppressions", s.suppressions),
            Err(e) => tracing::error!("reload failed, keeping the current rules: {e:#}"),
        }
    }
}

/// Reloads on SIGHUP. A terminal closing sends the same signal, and must
/// still end a sensor started in it, so that case calls `hangup` instead.
#[cfg(unix)]
pub fn on_sighup(reloader: Arc<Reloader>, hangup: impl Fn() + Send + 'static) -> anyhow::Result<()> {
    use anyhow::Context;
    // Under nohup the signal is ignored: outliving the terminal is the point.
    let nohup = sighup_ignored();
    let started_in_terminal = has_terminal();
    let mut signals =
        signal_hook::iterator::Signals::new([signal_hook::consts::SIGHUP]).context("installing SIGHUP handler")?;
    std::thread::Builder::new().name("ids-reload".into()).spawn(move || {
        for _ in signals.forever() {
            if started_in_terminal && !has_terminal() {
                if !nohup {
                    hangup();
                }
                continue;
            }
            reloader.reload_and_log();
        }
    })?;
    Ok(())
}

/// Whether the controlling terminal is still there. For the process that owns
/// the session, macOS keeps opening `/dev/tty` after the terminal has closed;
/// only writing (even nothing) then fails.
#[cfg(unix)]
fn has_terminal() -> bool {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK);
    options.open("/dev/tty").is_ok_and(|mut tty| tty.write(&[]).is_ok())
}

#[cfg(unix)]
fn sighup_ignored() -> bool {
    // SAFETY: a null new action only queries; `old` is a valid out-pointer.
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        libc::sigaction(libc::SIGHUP, std::ptr::null(), &mut old) == 0 && old.sa_sigaction == libc::SIG_IGN
    }
}

#[cfg(not(unix))]
pub fn on_sighup(_: Arc<Reloader>, _: impl Fn() + Send + 'static) -> anyhow::Result<()> {
    Ok(())
}
