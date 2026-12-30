//! `ids` – a network and host intrusion detection system.

#[cfg(feature = "live")]
mod capture;
mod pipeline;
mod reload;

use anyhow::Context;
use clap::{Parser, Subcommand};
use crossbeam_channel::{bounded, Receiver, Sender};
use ids_core::config::Config;
use ids_core::sink::{AlertSink, FnSink};
use ids_core::{Alert, Severity};
use ids_detect::{Engine, EngineSnapshot, RuleSet, Suppressions};
use ids_net::Packet;
use pipeline::{SinkOptions, StatsFn};
use reload::{Reloader, Update};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(name = "ids", version, about = "Network and host intrusion detection system", propagate_version = true)]
struct Cli {
    /// Configuration file (TOML). Defaults to ./ids.toml when present.
    #[arg(short, long, global = true, env = "IDS_CONFIG")]
    config: Option<PathBuf>,
    /// Rule file or directory (repeatable). Overrides `general.rules`.
    #[arg(short, long, global = true)]
    rules: Vec<PathBuf>,
    /// JSON-lines alert log. Overrides `general.alert_log`.
    #[arg(long, global = true, conflicts_with = "no_alert_log")]
    alert_log: Option<PathBuf>,
    /// Do not write the JSON-lines alert log.
    #[arg(long, global = true)]
    no_alert_log: bool,
    /// Drop alerts below this severity (info, low, medium, high, critical).
    #[arg(long, global = true)]
    min_severity: Option<Severity>,
    /// More logging (-v debug, -vv trace).
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    verbose: u8,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Analyse pcap/pcapng files offline.
    Pcap {
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Anomaly baseline file: loaded if it exists, saved afterwards.
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Only learn the anomaly baseline; raise no anomaly alerts.
        #[arg(long, requires = "baseline")]
        learn: bool,
        /// Print alerts as JSON lines on stdout instead of text.
        #[arg(long)]
        json: bool,
        /// Print only the summary.
        #[arg(short, long)]
        quiet: bool,
    },
    /// Capture live traffic from network interfaces (needs root).
    Sensor {
        /// Interface to capture on (default: first usable interface).
        /// Repeat it, or separate names with commas, for several; `*` in a
        /// name matches any interface that fits, such as `br-*`.
        #[arg(short, long, value_delimiter = ',')]
        interface: Vec<String>,
        /// BPF capture filter, e.g. "not port 22".
        #[arg(long)]
        bpf: Option<String>,
        /// Send alerts to a central `ids serve` (e.g. http://10.0.0.5:8080).
        #[arg(long)]
        forward: Option<String>,
        #[arg(long, env = "IDS_TOKEN", hide_env_values = true)]
        token: Option<String>,
        #[arg(long)]
        baseline: Option<PathBuf>,
    },
    /// Run the host agent (file integrity, auth logs, processes).
    Agent {
        #[arg(long)]
        forward: Option<String>,
        #[arg(long, env = "IDS_TOKEN", hide_env_values = true)]
        token: Option<String>,
    },
    /// Run the dashboard and alert collector, optionally with an in-process
    /// sensor, host agent, or pcap replay.
    Serve {
        /// Address to listen on (default 127.0.0.1:8080).
        #[arg(short, long)]
        listen: Option<String>,
        /// Also capture live on this interface (several: repeat it, or
        /// separate them with commas).
        #[arg(long, value_name = "INTERFACE", value_delimiter = ',')]
        sensor: Vec<String>,
        /// Also run the host agent.
        #[arg(long)]
        agent: bool,
        /// Replay pcap files through the engine (repeatable).
        #[arg(long, value_name = "PCAP")]
        replay: Vec<PathBuf>,
        /// Replay speed multiplier (0 = as fast as possible).
        #[arg(long, default_value_t = 0.0)]
        replay_speed: f64,
        /// Bearer token required by POST /api/ingest.
        #[arg(long, env = "IDS_TOKEN", hide_env_values = true)]
        token: Option<String>,
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Do not print alerts on the console.
        #[arg(short, long)]
        quiet: bool,
    },
    /// Validate or list rules.
    Rules {
        #[command(subcommand)]
        cmd: RulesCmd,
    },
    /// Download, list or search threat-intel lists ([detect.intel]).
    Intel {
        #[command(subcommand)]
        cmd: IntelCmd,
    },
    /// List capture interfaces.
    Interfaces,
    /// Write a synthetic capture with labelled attacks (for demos and testing).
    Synth {
        out: PathBuf,
        /// Minutes of background traffic (attacks need at least 36).
        #[arg(long, default_value_t = 40)]
        minutes: u32,
        /// Benign traffic only.
        #[arg(long)]
        benign: bool,
        #[arg(long, default_value_t = 0x1D5)]
        seed: u64,
    },
    /// Print the effective configuration as TOML.
    Config,
}

#[derive(Subcommand)]
enum IntelCmd {
    /// Download every list with a url now (a running sensor does this
    /// itself every refresh_secs).
    Update,
    /// Show how many indicators each list holds.
    List,
    /// Check addresses, domains or JA4 fingerprints against the lists.
    Lookup {
        #[arg(required = true)]
        values: Vec<String>,
    },
}

#[derive(Subcommand)]
enum RulesCmd {
    /// Parse and compile all rules; exit non-zero on any error.
    Check,
    /// List loaded rules.
    List,
}

/// Read from the working directory when `--config` is not given.
const DEFAULT_CONFIG: &str = "ids.toml";

static STOP: AtomicBool = AtomicBool::new(false);

/// Stops cleanly on Ctrl-C, and on SIGTERM: how systemd and containers stop
/// a service. A second signal exits at once.
fn install_stop(notify: Option<Arc<tokio::sync::Notify>>) -> anyhow::Result<()> {
    let stop = move || {
        if STOP.swap(true, Ordering::SeqCst) {
            eprintln!("\nforced exit");
            std::process::exit(130);
        }
        eprintln!("\nstopping (press Ctrl-C again to force)...");
        if let Some(n) = &notify {
            n.notify_one();
        }
    };
    #[cfg(unix)]
    {
        // Not ctrlc's `termination` feature: that takes SIGHUP too, which reloads.
        let mut signals = signal_hook::iterator::Signals::new([signal_hook::consts::SIGTERM])
            .context("installing SIGTERM handler")?;
        let stop = stop.clone();
        std::thread::Builder::new().name("ids-stop".into()).spawn(move || signals.forever().for_each(|_| stop()))?;
    }
    ctrlc::set_handler(stop).context("installing Ctrl-C handler")
}

fn main() {
    let cli = Cli::parse();
    let level = match cli.verbose {
        0 => "info",
        1 => "debug",
        _ => "trace",
    };
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_env("IDS_LOG").unwrap_or_else(|_| level.into()))
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_target(false)
        .init();
    if let Err(e) = run(cli) {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

/// Where the configuration came from, kept so it can be read again.
struct Origin {
    path: Option<PathBuf>,
    cli_rules: Vec<PathBuf>,
    /// The file's contents, without command-line overrides.
    file: Config,
}

impl Origin {
    fn load(cli: &Cli) -> anyhow::Result<Origin> {
        let path = match &cli.config {
            Some(p) => Some(p.clone()),
            None if Path::new(DEFAULT_CONFIG).exists() => {
                tracing::info!("using ./{DEFAULT_CONFIG}");
                Some(PathBuf::from(DEFAULT_CONFIG))
            }
            None => None,
        };
        let file = path.as_deref().map(Config::load).transpose()?.unwrap_or_default();
        Ok(Origin { path, cli_rules: cli.rules.clone(), file })
    }

    fn reloader(self, rules: &RuleSet) -> (Arc<Reloader>, Receiver<Update>) {
        let had_rules = !rules.net.is_empty() || !rules.host.is_empty();
        Reloader::new(self.path, self.cli_rules, self.file, had_rules)
    }
}

fn apply_overrides(mut cfg: Config, cli: &Cli) -> Config {
    if !cli.rules.is_empty() {
        cfg.general.rules = cli.rules.clone();
    }
    if let Some(p) = &cli.alert_log {
        cfg.general.alert_log = Some(p.clone());
    }
    if cli.no_alert_log {
        cfg.general.alert_log = None;
    }
    if let Some(s) = cli.min_severity {
        cfg.general.min_severity = s;
    }
    cfg
}

fn run(cli: Cli) -> anyhow::Result<()> {
    let origin = Origin::load(&cli)?;
    let mut cfg = apply_overrides(origin.file.clone(), &cli);
    let explicit_rules = !cli.rules.is_empty() || cli.config.is_some();
    match cli.cmd {
        Cmd::Pcap { files, baseline, learn, json, quiet } => {
            if let Some(b) = baseline {
                cfg.detect.anomaly.baseline_path = Some(b);
            }
            cfg.detect.anomaly.learn_only |= learn;
            cmd_pcap(&cfg, explicit_rules, &files, json, quiet)
        }
        Cmd::Sensor { interface, bpf, forward, token, baseline } => {
            apply_forward(&mut cfg, forward, token);
            if let Some(b) = baseline {
                cfg.detect.anomaly.baseline_path = Some(b);
            }
            if !interface.is_empty() {
                cfg.sensor.interface = interface;
            }
            if bpf.is_some() {
                cfg.sensor.bpf = bpf;
            }
            cmd_sensor(&cfg, explicit_rules, origin)
        }
        Cmd::Agent { forward, token } => {
            apply_forward(&mut cfg, forward, token);
            cmd_agent(&cfg, explicit_rules, origin)
        }
        Cmd::Serve { listen, sensor, agent, replay, replay_speed, token, baseline, quiet } => {
            if let Some(l) = listen {
                cfg.server.listen = l;
            }
            if token.is_some() {
                cfg.server.token = token;
            }
            if let Some(b) = baseline {
                cfg.detect.anomaly.baseline_path = Some(b);
            }
            cmd_serve(&cfg, explicit_rules, origin, ServeOpts { sensor, agent, replay, replay_speed, quiet })
        }
        Cmd::Rules { cmd } => cmd_rules(&cfg, cmd),
        Cmd::Intel { cmd } => cmd_intel(&cfg, cmd),
        Cmd::Interfaces => cmd_interfaces(),
        Cmd::Synth { out, minutes, benign, seed } => {
            let now = jiff::Timestamp::now().as_second() as f64;
            let opts = ids_net::synth::SynthOptions {
                seed,
                // End the capture "now" so replayed alerts look current.
                start: now - f64::from(minutes) * 60.0 - 60.0,
                minutes,
                attacks: !benign,
                ..Default::default()
            };
            let s = ids_net::synth::write_pcap(&out, &opts)?;
            println!("wrote {} packets ({:.0}s) to {}", s.packets, s.duration_secs, out.display());
            if s.scenarios.is_empty() && !benign {
                println!("note: attack scenarios need --minutes >= 36");
            }
            for sc in &s.scenarios {
                println!("  t+{:>4.1}m  {:<18} {}", sc.start_minute, sc.name, sc.description);
            }
            Ok(())
        }
        Cmd::Config => {
            print!("{}", toml::to_string_pretty(&cfg)?);
            Ok(())
        }
    }
}

fn apply_forward(cfg: &mut Config, url: Option<String>, token: Option<String>) {
    if url.is_some() {
        cfg.forward.url = url;
    }
    if token.is_some() {
        cfg.forward.token = token;
    }
}

// --------------------------------------------------------------------- pcap

/// Alert counts for the offline summary: (by severity, by (rule id, title)).
#[derive(Default)]
struct Tally(BTreeMap<Severity, u64>, BTreeMap<(String, String), u64>);

fn cmd_pcap(cfg: &Config, explicit_rules: bool, files: &[PathBuf], json: bool, quiet: bool) -> anyhow::Result<()> {
    let rules = pipeline::rules(cfg, explicit_rules)?;
    let mut engine = Engine::new(&cfg.detect, rules)?;

    let counts: Arc<Mutex<Tally>> = Arc::default();
    let c2 = counts.clone();
    let mut extra: Vec<Arc<dyn AlertSink>> = vec![Arc::new(FnSink(move |a: &Alert| {
        let mut c = c2.lock().unwrap();
        *c.0.entry(a.severity).or_default() += 1;
        *c.1.entry((a.rule_id.clone(), a.title.clone())).or_default() += 1;
    }))];
    if json && !quiet {
        extra.push(Arc::new(FnSink(|a: &Alert| {
            if let Ok(s) = serde_json::to_string(a) {
                println!("{s}");
            }
        })));
    }
    let sinks = pipeline::sinks(cfg, SinkOptions { console: !json && !quiet, alert_log: true, role: "pcap", extra })?;
    let d = sinks.dispatcher;

    let started = Instant::now();
    let mut out = Vec::new();
    let (mut first, mut last) = (f64::MAX, f64::MIN);
    for f in files {
        let stats = ids_net::capture::read_file(f, |p| {
            let t = p.ts_secs();
            first = first.min(t);
            last = last.max(t);
            engine.process_packet(&p, &mut out);
            for a in out.drain(..) {
                d.dispatch(a);
            }
            !STOP.load(Ordering::Relaxed)
        })?;
        tracing::info!(
            "{}: {} frames, {} decoded, {} skipped",
            f.display(),
            stats.frames,
            stats.decoded,
            stats.skipped
        );
    }
    engine.flush(&mut out);
    for a in out.drain(..) {
        d.dispatch(a);
    }
    d.flush();
    engine.save_baseline()?;
    if let Some(p) = &cfg.detect.anomaly.baseline_path {
        tracing::info!(
            "anomaly baseline for {} hosts saved to {}",
            engine.baseline().map_or(0, |b| b.hosts.len()),
            p.display()
        );
    }

    let snap = engine.snapshot();
    let elapsed = started.elapsed().as_secs_f64();
    let c = counts.lock().unwrap();
    let mut e = std::io::stderr().lock();
    use std::io::Write;
    writeln!(e)?;
    writeln!(e, "── summary ─────────────────────────────────────────────")?;
    writeln!(
        e,
        "packets   {:>10}   ({:.1} MB, {:.0}s of traffic)",
        snap.packets,
        snap.bytes as f64 / 1e6,
        if last > first { last - first } else { 0.0 }
    )?;
    writeln!(
        e,
        "flows     {:>10}   dns queries {}   http requests {}   tls hellos {}   dns names {}",
        snap.flows_total, snap.dns_queries, snap.http_requests, snap.tls_hellos, snap.dns_names
    )?;
    writeln!(e, "processed in {:.2}s ({:.0} packets/s)", elapsed, snap.packets as f64 / elapsed.max(1e-9))?;
    let total: u64 = c.0.values().sum();
    let sev: Vec<String> = Severity::ALL.iter().rev().filter_map(|s| c.0.get(s).map(|n| format!("{s} {n}"))).collect();
    writeln!(e, "alerts    {:>10}   {}", total, sev.join(" · "))?;
    if snap.suppressed > 0 {
        writeln!(e, "suppressed{:>10}", snap.suppressed)?;
    }
    let mut by_rule: Vec<_> = c.1.iter().collect();
    by_rule.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    for ((id, title), n) in by_rule.iter().take(25) {
        writeln!(e, "  {n:>6}  {id:<22} {title}")?;
    }
    if by_rule.len() > 25 {
        writeln!(e, "  ... {} more rules", by_rule.len() - 25)?;
    }
    Ok(())
}

// ------------------------------------------------------------ live sources

fn snapshot_json(s: &EngineSnapshot, drops: &AtomicU64) -> serde_json::Value {
    let mut v = serde_json::to_value(s).unwrap_or_default();
    v["capture_drops"] = drops.load(Ordering::Relaxed).into();
    v
}

/// Starts live capture, on the interfaces `wanted` names or the config's.
#[cfg(feature = "live")]
fn spawn_capture(
    cfg: &Config,
    wanted: &[String],
    tx: Sender<Packet>,
    drops: Arc<AtomicU64>,
) -> anyhow::Result<std::thread::JoinHandle<()>> {
    capture::spawn(cfg, wanted, tx, drops)
}

#[cfg(not(feature = "live"))]
fn spawn_capture(
    _: &Config,
    _: &[String],
    _: Sender<Packet>,
    _: Arc<AtomicU64>,
) -> anyhow::Result<std::thread::JoinHandle<()>> {
    anyhow::bail!("this build has no live capture support (rebuild with the `live` feature)")
}

fn status_logger(name: &'static str) -> impl Fn(&EngineSnapshot) + Send {
    let last = Mutex::new(Instant::now());
    move |s: &EngineSnapshot| {
        let mut l = last.lock().unwrap();
        if l.elapsed() >= Duration::from_secs(60) {
            *l = Instant::now();
            tracing::info!(
                "{name}: {} packets, {} host events, {} active flows, {} alerts",
                s.packets,
                s.host_events,
                s.flows_active,
                s.alerts
            );
        }
    }
}

fn wait_for_stop() {
    while !STOP.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn cmd_sensor(cfg: &Config, explicit_rules: bool, origin: Origin) -> anyhow::Result<()> {
    install_stop(None)?;
    let rules = pipeline::rules(cfg, explicit_rules)?;
    let (reloader, updates) = origin.reloader(&rules);
    let mut engine = Engine::new(&cfg.detect, rules)?;
    reload::on_sighup(reloader, || STOP.store(true, Ordering::SeqCst))?;
    if let Some(feed) = engine.intel_feed() {
        ids_detect::intel::spawn_refresher(cfg.detect.intel.clone(), feed);
    }
    let sinks = pipeline::sinks(cfg, SinkOptions { console: true, alert_log: true, role: "sensor", extra: vec![] })?;
    let drops = Arc::new(AtomicU64::new(0));
    let (tx, rx) = bounded(65_536);
    let cap = spawn_capture(cfg, &[], tx, drops.clone())?;
    // Kept until the engine has stopped.
    let tracking = ids_host::connections::Tracking::start(cfg.sensor.processes)?;
    let fwd = sinks.forward.clone();
    let log = status_logger("sensor");
    let d2 = drops.clone();
    let on_stats: StatsFn = Box::new(move |s| {
        if let Some(f) = &fwd {
            f.set_stats(snapshot_json(s, &d2));
        }
        log(s);
    });
    let (pods, addrs) = ids_host::kubernetes::namers(&cfg.kubernetes)?.unzip();
    if let Some(addrs) = addrs {
        engine.name_pods(addrs);
    }
    let enrich = pipeline::enrichers([tracking.enricher(), pods]);
    let eng = pipeline::spawn_engine(engine, sinks.dispatcher, Some(rx), None, updates, on_stats, enrich);
    wait_for_stop();
    let _ = cap.join();
    let _ = eng.join();
    if let Some(f) = sinks.forward {
        f.shutdown();
    }
    let d = drops.load(Ordering::Relaxed);
    if d > 0 {
        tracing::warn!("{d} packets dropped because the engine could not keep up");
    }
    Ok(())
}

fn cmd_agent(cfg: &Config, explicit_rules: bool, origin: Origin) -> anyhow::Result<()> {
    install_stop(None)?;
    let rules = pipeline::rules(cfg, explicit_rules)?;
    let (reloader, updates) = origin.reloader(&rules);
    let engine = Engine::new(&cfg.detect, rules)?;
    reload::on_sighup(reloader, || STOP.store(true, Ordering::SeqCst))?;
    let sinks = pipeline::sinks(cfg, SinkOptions { console: true, alert_log: true, role: "agent", extra: vec![] })?;
    let (tx, rx) = bounded(65_536);
    let agent = ids_host::HostAgent::start(&cfg.agent, tx)?;
    let fwd = sinks.forward.clone();
    let log = status_logger("agent");
    let drops = AtomicU64::new(0);
    let on_stats: StatsFn = Box::new(move |s| {
        if let Some(f) = &fwd {
            f.set_stats(snapshot_json(s, &drops));
        }
        log(s);
    });
    let enrich = ids_host::kubernetes::namer(&cfg.kubernetes)?;
    let eng = pipeline::spawn_engine(engine, sinks.dispatcher, None, Some(rx), updates, on_stats, enrich);
    wait_for_stop();
    agent.stop();
    let _ = eng.join();
    if let Some(f) = sinks.forward {
        f.shutdown();
    }
    Ok(())
}

// -------------------------------------------------------------------- serve

struct ServeOpts {
    sensor: Vec<String>,
    agent: bool,
    replay: Vec<PathBuf>,
    replay_speed: f64,
    quiet: bool,
}

fn spawn_replay(files: Vec<PathBuf>, speed: f64, tx: Sender<Packet>) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("ids-replay".into())
        .spawn(move || {
            let wall = Instant::now();
            let mut first: Option<f64> = None;
            for f in &files {
                let res = ids_net::capture::read_file(f, |p| {
                    if speed > 0.0 {
                        let t = p.ts_secs();
                        let t0 = *first.get_or_insert(t);
                        let due = Duration::from_secs_f64(((t - t0) / speed).max(0.0));
                        while wall.elapsed() < due {
                            if STOP.load(Ordering::Relaxed) {
                                return false;
                            }
                            std::thread::sleep((due - wall.elapsed()).min(Duration::from_millis(100)));
                        }
                    }
                    tx.send(p).is_ok() && !STOP.load(Ordering::Relaxed)
                });
                match res {
                    Ok(s) => tracing::info!("replayed {}: {} packets", f.display(), s.decoded),
                    Err(e) => tracing::error!("replay {}: {e:#}", f.display()),
                }
            }
        })
        .expect("spawn replay thread")
}

fn cmd_serve(cfg: &Config, explicit_rules: bool, origin: Origin, opts: ServeOpts) -> anyhow::Result<()> {
    let notify = Arc::new(tokio::sync::Notify::new());
    install_stop(Some(notify.clone()))?;
    let state = ids_server::ServerState::new(cfg.server.max_alerts, cfg.server.token.clone());
    if let Some(p) = cfg.general.alert_log.as_ref().filter(|p| p.exists()) {
        let n = state.load_history(p)?;
        tracing::info!("loaded {n} historical alerts from {}", p.display());
    }
    if cfg.server.token.is_none()
        && !cfg.server.listen.starts_with("127.")
        && !cfg.server.listen.starts_with("localhost")
    {
        tracing::warn!(
            "listening on {} without an ingest token: anyone who can reach it can submit alerts",
            cfg.server.listen
        );
    }

    let mut roles = Vec::new();
    if !opts.sensor.is_empty() || !opts.replay.is_empty() {
        roles.push("sensor");
    }
    if opts.agent {
        roles.push("agent");
    }
    let role: &'static str = match roles.as_slice() {
        ["sensor", "agent"] => "sensor+agent",
        ["agent"] => "agent",
        _ => "sensor",
    };

    let mut threads = Vec::new();
    let mut engine_handle = None;
    let mut host_agent = None;
    // Kept until the engine has stopped.
    let mut tracking = None;
    // The collector names what its senders could not (pods on other nodes),
    // then applies its own suppressions to what they send.
    let cluster = ids_host::kubernetes::PodNames::start_cluster(&cfg.kubernetes)?;
    let ingest_suppress =
        Arc::new(std::sync::RwLock::new(Suppressions::compile(&cfg.detect.suppress, &cfg.detect.vars)?));
    {
        let (names, suppress) = (cluster.clone(), ingest_suppress.clone());
        state.on_ingest(move |a, last| {
            if names.as_ref().is_some_and(|n| n.name_or_wait(a)) && !last {
                return ids_server::Ingest::Hold;
            }
            match suppress.read().unwrap_or_else(|e| e.into_inner()).matches_any(a) {
                true => ids_server::Ingest::Drop,
                false => ids_server::Ingest::Keep,
            }
        });
    }
    if !roles.is_empty() {
        let rules = pipeline::rules(cfg, explicit_rules)?;
        let (reloader, reloaded) = origin.reloader(&rules);
        let (to_engine, updates) = bounded(1);
        share_updates(reloaded, ingest_suppress, Some(to_engine))?;
        let mut engine = Engine::new(&cfg.detect, rules)?;
        let r = reloader.clone();
        state.on_reload(move || Ok(serde_json::to_value(r.reload()?)?));
        let n = notify.clone();
        reload::on_sighup(reloader, move || {
            STOP.store(true, Ordering::SeqCst);
            n.notify_one();
        })?;
        tracing::info!("detectors: {}", engine.active_detectors().join(", "));
        if let Some(feed) = engine.intel_feed() {
            ids_detect::intel::spawn_refresher(cfg.detect.intel.clone(), feed);
        }
        let server_sink: Arc<dyn AlertSink> = Arc::new(ids_server::ServerSink(state.clone()));
        let sinks = pipeline::sinks(
            cfg,
            SinkOptions { console: !opts.quiet, alert_log: true, role, extra: vec![server_sink] },
        )?;
        let drops = Arc::new(AtomicU64::new(0));

        let pkt_rx = if !opts.sensor.is_empty() || !opts.replay.is_empty() {
            let (tx, rx) = bounded(65_536);
            if !opts.sensor.is_empty() {
                threads.push(spawn_capture(cfg, &opts.sensor, tx.clone(), drops.clone())?);
                tracking = Some(ids_host::connections::Tracking::start(cfg.sensor.processes)?);
            }
            if !opts.replay.is_empty() {
                threads.push(spawn_replay(opts.replay.clone(), opts.replay_speed, tx));
            }
            Some(rx)
        } else {
            None
        };
        let host_rx = if opts.agent {
            let (tx, rx) = bounded(65_536);
            host_agent = Some(ids_host::HostAgent::start(&cfg.agent, tx)?);
            Some(rx)
        } else {
            None
        };

        let name = cfg.sensor_name();
        let st = state.clone();
        st.touch_sensor(&name, role, None, true);
        let on_stats: StatsFn = Box::new(move |s| st.touch_sensor(&name, role, Some(snapshot_json(s, &drops)), true));
        let (pods, addrs) = match &cluster {
            Some(names) => (Some(names.enricher()), Some(names.addr_namer())),
            None => ids_host::kubernetes::namers(&cfg.kubernetes)?.unzip(),
        };
        if let Some(addrs) = addrs {
            engine.name_pods(addrs);
        }
        let enrich = pipeline::enrichers([tracking.as_ref().and_then(|t| t.enricher()), pods]);
        engine_handle =
            Some(pipeline::spawn_engine(engine, sinks.dispatcher, pkt_rx, host_rx, updates, on_stats, enrich));
    } else {
        tracing::info!("collector only: waiting for remote sensors and agents on /api/ingest");
        // Reloading applies to the suppressions of what is sent to it.
        let (reloader, reloaded) = origin.reloader(&RuleSet::default());
        share_updates(reloaded, ingest_suppress, None)?;
        let r = reloader.clone();
        state.on_reload(move || Ok(serde_json::to_value(r.reload()?)?));
        let n = notify.clone();
        reload::on_sighup(reloader, move || {
            STOP.store(true, Ordering::SeqCst);
            n.notify_one();
        })?;
    }

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let n = notify.clone();
    let res = rt.block_on(ids_server::serve(state, &cfg.server.listen, async move { n.notified().await }));
    STOP.store(true, Ordering::Relaxed);
    if let Some(a) = host_agent {
        a.stop();
    }
    for t in threads {
        let _ = t.join();
    }
    if let Some(h) = engine_handle {
        let _ = h.join();
    }
    res
}

/// Applies reloaded suppressions to the alerts sent to the collector too,
/// and hands the update on to the engine, if one runs.
fn share_updates(
    reloaded: Receiver<Update>,
    ingest: Arc<std::sync::RwLock<Suppressions>>,
    engine: Option<Sender<Update>>,
) -> anyhow::Result<()> {
    std::thread::Builder::new().name("ids-reload-share".into()).spawn(move || {
        for u in reloaded {
            *ingest.write().unwrap_or_else(|e| e.into_inner()) = u.suppress.clone();
            if let Some(tx) = &engine {
                if tx.send(u).is_err() {
                    break;
                }
            }
        }
    })?;
    Ok(())
}

// -------------------------------------------------------------------- misc

fn cmd_intel(cfg: &Config, cmd: IntelCmd) -> anyhow::Result<()> {
    use ids_detect::intel;
    let icfg = &cfg.detect.intel;
    intel::validate(icfg)?;
    anyhow::ensure!(
        !icfg.lists.is_empty(),
        "no threat-intel lists configured (add [[detect.intel.lists]] to the config)"
    );
    match cmd {
        IntelCmd::Update => {
            let mut failed = 0;
            for d in intel::update(icfg, true) {
                match d.result {
                    Ok(n) => println!("{:<20} {} indicators", d.name, n.unwrap_or(0)),
                    Err(e) => {
                        failed += 1;
                        println!("{:<20} failed: {e:#}", d.name);
                    }
                }
            }
            anyhow::ensure!(failed == 0, "{failed} list(s) failed to download");
        }
        IntelCmd::List => {
            println!(
                "{:<20} {:<9} {:>9} {:>9} {:>9} {:>6} {:>8}",
                "LIST", "SEVERITY", "ADDRESSES", "NETWORKS", "DOMAINS", "JA4", "SKIPPED"
            );
            for l in intel::load(icfg).lists() {
                print!(
                    "{:<20} {:<9} {:>9} {:>9} {:>9} {:>6} {:>8}",
                    l.name,
                    l.severity.as_str(),
                    l.addresses,
                    l.networks,
                    l.domains,
                    l.ja4,
                    l.skipped
                );
                match &l.error {
                    Some(e) => println!("   {e}"),
                    None => println!(),
                }
            }
        }
        IntelCmd::Lookup { values } => {
            let set = intel::load(icfg);
            let mut found = 0;
            for v in &values {
                match set.lookup(v) {
                    Some(h) => {
                        found += 1;
                        let l = &set.lists()[h.list];
                        println!("{v}: {} {} on {} ({})", h.kind, h.indicator, l.name, l.severity.as_str());
                    }
                    None => println!("{v}: not listed"),
                }
            }
            // Like grep: success only when something matched.
            if found == 0 {
                std::process::exit(1);
            }
        }
    }
    Ok(())
}

fn cmd_rules(cfg: &Config, cmd: RulesCmd) -> anyhow::Result<()> {
    let set = ids_detect::load_rules(&cfg.general.rules, &cfg.detect.vars)?;
    let suppress = Suppressions::compile(&cfg.detect.suppress, &cfg.detect.vars)?;
    match cmd {
        RulesCmd::Check => {
            println!(
                "OK: {} network and {} host rules ({} disabled) in {} files, {} suppressions",
                set.net.len(),
                set.host.len(),
                set.disabled,
                set.sources.len(),
                suppress.len()
            );
        }
        RulesCmd::List => {
            println!("{:<14} {:<9} {:<8} TITLE", "ID", "SEVERITY", "TYPE");
            for r in &set.net {
                println!("{:<14} {:<9} {:<8} {}", r.meta.id, r.meta.severity.as_str(), "network", r.meta.title);
            }
            for r in &set.host {
                println!("{:<14} {:<9} {:<8} {}", r.meta.id, r.meta.severity.as_str(), "host", r.meta.title);
            }
        }
    }
    Ok(())
}

#[cfg(feature = "live")]
fn cmd_interfaces() -> anyhow::Result<()> {
    for i in ids_net::capture::live::list_interfaces()? {
        let flags = [(i.up, "up"), (i.loopback, "loopback")]
            .iter()
            .filter(|(b, _)| *b)
            .map(|(_, s)| *s)
            .collect::<Vec<_>>()
            .join(",");
        println!("{:<12} {:<14} {}", i.name, flags, i.addresses.join(" "));
    }
    Ok(())
}

#[cfg(not(feature = "live"))]
fn cmd_interfaces() -> anyhow::Result<()> {
    anyhow::bail!("this build has no live capture support (rebuild with the `live` feature)")
}
