//! Glue between event sources, the engine and alert sinks.

use crate::reload::Update;
use crossbeam_channel::{never, select, Receiver};
use ids_core::config::Config;
use ids_core::sink::{AlertSink, ConsoleSink, Dispatcher, ForwardSink, JsonLinesSink};
use ids_core::HostEvent;
use ids_detect::{load_rules, Engine, EngineSnapshot, RuleSet};
use ids_host::connections::Enricher;
use ids_net::Packet;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Loads the configured rules. A missing *default* rules directory is only a
/// warning so the binary works from any directory.
pub fn rules(cfg: &Config, explicit: bool) -> anyhow::Result<RuleSet> {
    let paths: Vec<PathBuf> = cfg.general.rules.clone();
    let existing: Vec<PathBuf> = paths.iter().filter(|p| p.exists()).cloned().collect();
    if existing.len() < paths.len() {
        let missing: Vec<String> = paths.iter().filter(|p| !p.exists()).map(|p| p.display().to_string()).collect();
        if explicit {
            anyhow::bail!("rules path not found: {}", missing.join(", "));
        }
        tracing::warn!("rules path not found: {} (signature rules disabled; pass --rules)", missing.join(", "));
    }
    let set = load_rules(&existing, &cfg.detect.vars)?;
    tracing::info!(
        "loaded {} network and {} host rules ({} disabled) from {} files",
        set.net.len(),
        set.host.len(),
        set.disabled,
        set.sources.len()
    );
    Ok(set)
}

pub struct Sinks {
    pub dispatcher: Arc<Dispatcher>,
    pub forward: Option<Arc<ForwardSink>>,
}

pub struct SinkOptions {
    pub console: bool,
    pub alert_log: bool,
    pub role: &'static str,
    pub extra: Vec<Arc<dyn AlertSink>>,
}

pub fn sinks(cfg: &Config, opts: SinkOptions) -> anyhow::Result<Sinks> {
    let sensor = cfg.sensor_name();
    let mut d = Dispatcher::new(sensor.clone(), cfg.general.min_severity);
    if opts.console {
        d.add_sink(Arc::new(ConsoleSink::new()));
    }
    if opts.alert_log {
        if let Some(path) = cfg.general.alert_log.as_ref().filter(|p| !p.as_os_str().is_empty()) {
            d.add_sink(Arc::new(JsonLinesSink::open(path)?));
            tracing::info!("writing alerts to {}", path.display());
        }
    }
    let mut forward = None;
    if let Some(url) = cfg.forward.url.as_deref().filter(|u| !u.is_empty()) {
        let f = Arc::new(ForwardSink::new(url, cfg.forward.token.clone(), sensor, opts.role));
        d.add_sink(f.clone());
        tracing::info!("forwarding alerts to {url}");
        forward = Some(f);
    }
    for s in opts.extra {
        d.add_sink(s);
    }
    Ok(Sinks { dispatcher: Arc::new(d), forward })
}

pub type StatsFn = Box<dyn Fn(&EngineSnapshot) + Send>;

/// Runs the engine on its own thread, fed by packet and host-event channels.
/// `updates` delivers reloaded rules, applied between two events. `enrich`
/// adds what the engine cannot know (the process behind a connection) to
/// each alert before it is sent. Returns the engine when both channels are
/// closed.
pub fn spawn_engine(
    mut engine: Engine,
    dispatcher: Arc<Dispatcher>,
    packets: Option<Receiver<Packet>>,
    host: Option<Receiver<HostEvent>>,
    mut updates: Receiver<Update>,
    on_stats: StatsFn,
    mut enrich: Option<Enricher>,
) -> JoinHandle<Engine> {
    std::thread::Builder::new()
        .name("ids-engine".into())
        .spawn(move || {
            let (mut pkt_open, mut host_open) = (packets.is_some(), host.is_some());
            let mut pkt_rx = packets.unwrap_or_else(never);
            let mut host_rx = host.unwrap_or_else(never);
            let mut out = Vec::new();
            let mut last_stats = Instant::now();
            let mut last_save = Instant::now();
            while pkt_open || host_open {
                select! {
                    recv(pkt_rx) -> m => match m {
                        Ok(p) => engine.process_packet(&p, &mut out),
                        Err(_) => {
                            pkt_open = false;
                            pkt_rx = never();
                        }
                    },
                    recv(host_rx) -> m => match m {
                        Ok(e) => engine.process_host_event(&e, &mut out),
                        Err(_) => {
                            host_open = false;
                            host_rx = never();
                        }
                    },
                    recv(updates) -> m => match m {
                        Ok(u) => {
                            engine.replace_rules(u.rules);
                            engine.replace_suppressions(u.suppress);
                        }
                        Err(_) => updates = never(),
                    },
                    default(Duration::from_millis(500)) => {}
                }
                for mut a in out.drain(..) {
                    if let Some(e) = &mut enrich {
                        e(&mut a);
                    }
                    if engine.suppressed_once_named(&a) {
                        continue;
                    }
                    dispatcher.dispatch(a);
                }
                if last_stats.elapsed() >= Duration::from_secs(2) {
                    last_stats = Instant::now();
                    on_stats(&engine.snapshot());
                    // High-severity alerts are written at once; the rest
                    // within 2 s, so tailers (Filebeat, Vector...) see them.
                    dispatcher.flush();
                }
                if last_save.elapsed() >= Duration::from_secs(300) {
                    last_save = Instant::now();
                    if let Err(e) = engine.save_baseline() {
                        tracing::warn!("saving anomaly baseline: {e:#}");
                    }
                }
            }
            engine.flush(&mut out);
            for mut a in out.drain(..) {
                if let Some(e) = &mut enrich {
                    e(&mut a);
                }
                if engine.suppressed_once_named(&a) {
                    continue;
                }
                dispatcher.dispatch(a);
            }
            on_stats(&engine.snapshot());
            dispatcher.flush();
            if let Err(e) = engine.save_baseline() {
                tracing::warn!("saving anomaly baseline: {e:#}");
            }
            engine
        })
        .expect("spawn engine thread")
}

/// One enricher doing the work of all of `these` there are, in order.
pub fn enrichers<const N: usize>(these: [Option<Enricher>; N]) -> Option<Enricher> {
    let mut all: Vec<Enricher> = these.into_iter().flatten().collect();
    match all.len() {
        0 => None,
        1 => all.pop(),
        _ => Some(Box::new(move |a: &mut ids_core::Alert| {
            for e in &mut all {
                e(a);
            }
        })),
    }
}
