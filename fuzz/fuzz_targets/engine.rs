//! Everything after capture: frames and host log lines through the detection
//! engine with the shipped rules. Each record is: kind (1 byte), seconds since
//! the last record (1), length (2), data. Kinds 0-4 are frames of each link
//! type; 5 is a log line.
#![no_main]
use ids_core::config::DetectConfig;
use ids_core::HostEvent;
use ids_detect::rules::RuleSet;
use ids_detect::Engine;
use ids_net::LinkType;
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static RULES: LazyLock<(DetectConfig, RuleSet)> = LazyLock::new(|| {
    let cfg = DetectConfig::default();
    let mut rules = RuleSet::default();
    for (text, name) in [
        (include_str!("../../rules/network.yaml"), "network.yaml"),
        (include_str!("../../rules/host.yaml"), "host.yaml"),
    ] {
        rules.add_yaml(text, name, &cfg.vars).expect("shipped rules compile");
    }
    (cfg, rules)
});

fuzz_target!(|data: &[u8]| {
    let (cfg, rules) = &*RULES;
    let mut engine = Engine::new(cfg, rules.clone()).unwrap();
    let mut out = Vec::new();
    let mut rest = data;
    let mut t = 1_700_000_000i64;
    let mut logs = ids_host::logs::LogParser::default();
    while let [kind, dt, l1, l2, tail @ ..] = rest {
        let n = usize::from(u16::from_be_bytes([*l1, *l2])).min(tail.len());
        let (body, next) = tail.split_at(n);
        rest = next;
        t += i64::from(*dt);
        let ts = jiff::Timestamp::from_second(t).unwrap();
        let link = match kind % 6 {
            0 => LinkType::Ethernet,
            1 => LinkType::RawIp,
            2 => LinkType::Null,
            3 => LinkType::LinuxSll,
            4 => LinkType::LinuxSll2,
            _ => {
                let text = String::from_utf8_lossy(body);
                // A syslog line, or a systemd journal entry (JSON).
                let events = if kind & 0x20 == 0 { logs.events("auth", &text) } else { logs.journal_events(&text) };
                for mut ev in events {
                    // Packet time, not the wall clock, so runs are reproducible.
                    if let HostEvent::Auth { ts: t, .. } | HostEvent::LogLine { ts: t, .. } = &mut ev {
                        *t = ts;
                    }
                    engine.process_host_event(&ev, &mut out);
                }
                continue;
            }
        };
        if let Some(p) = ids_net::decode(link, ts, body, body.len() + usize::from(kind >> 6) * 64) {
            engine.process_packet(&p, &mut out);
        }
    }
    engine.flush(&mut out);
    let _ = engine.snapshot();
});
