//! Runs the synthetic attack capture through the full engine with the rules
//! shipped in `rules/` and checks that every scenario is detected — and that
//! benign traffic is not.

use ids_core::config::DetectConfig;
use ids_core::{Alert, Severity};
use ids_detect::{load_rules, Engine};
use ids_net::synth::{generate, SynthOptions};
use ids_net::{decode, AppLayer, LinkType, Packet, TcpFlags, Transport};
use std::collections::BTreeSet;
use std::path::PathBuf;

fn shipped_rules() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules")
}

fn run(opts: &SynthOptions) -> Vec<Alert> {
    let cfg = DetectConfig::default();
    let rules = load_rules(&[shipped_rules()], &cfg.vars).expect("shipped rules compile");
    let mut engine = Engine::new(&cfg, rules).unwrap();
    let (frames, _) = generate(opts);
    let mut out = Vec::new();
    for (t, data) in frames {
        let ts = ids_core::util::secs_to_ts(t);
        let pkt = decode(LinkType::Ethernet, ts, &data, data.len()).expect("synthetic frames decode");
        engine.process_packet(&pkt, &mut out);
    }
    engine.flush(&mut out);
    out
}

#[test]
fn every_attack_scenario_is_detected() {
    let alerts = run(&SynthOptions::default());
    let ids: BTreeSet<&str> = alerts.iter().map(|a| a.rule_id.as_str()).collect();
    let expected = [
        // beacon
        "BHV-BEACON",
        // port scan + stealth scans
        "BHV-PORTSCAN",
        "NET-1001",
        "NET-1002",
        "NET-1003",
        // ssh brute force
        "BHV-BRUTEFORCE",
        // web attacks
        "NET-1004",
        "NET-1010",
        "NET-1011",
        "NET-1012",
        "NET-1013",
        "NET-1014",
        "NET-1015",
        "NET-1016",
        // dns tunnel
        "BHV-DNS-SUSPICIOUS",
        "BHV-DNS-TUNNEL",
        // post-exploitation
        "NET-1050",
        "NET-1052",
        // syn flood
        "BHV-SYNFLOOD",
        // exfiltration (anomaly)
        "ANOM-BYTES-OUT",
    ];
    let missing: Vec<_> = expected.iter().filter(|id| !ids.contains(*id)).collect();
    assert!(missing.is_empty(), "missing detections: {missing:?}\nall: {ids:?}");

    // Spot-check attribution.
    let find = |id: &str| alerts.iter().find(|a| a.rule_id == id).unwrap();
    assert_eq!(find("BHV-BEACON").src_ip.unwrap().to_string(), "10.0.0.25");
    assert_eq!(find("BHV-PORTSCAN").src_ip.unwrap().to_string(), "10.0.0.66");
    assert_eq!(find("BHV-BRUTEFORCE").dst_port, Some(22));
    assert_eq!(find("ANOM-BYTES-OUT").src_ip.unwrap().to_string(), "10.0.0.27");
    assert_eq!(find("NET-1014").severity, Severity::Critical);

    // Alert volume stays reviewable: thresholds and cooldowns work.
    assert!(alerts.len() < 60, "too noisy: {} alerts", alerts.len());
}

#[test]
fn benign_traffic_raises_nothing() {
    let alerts = run(&SynthOptions { minutes: 90, attacks: false, ..Default::default() });
    assert!(alerts.is_empty(), "false positives: {:#?}", alerts.iter().map(|a| a.summary()).collect::<Vec<_>>());
}

/// Encrypted downloads contain every short byte sequence sooner or later, so
/// text patterns must not fire on binary data.
#[test]
fn shell_tokens_inside_encrypted_data_raise_nothing() {
    let cfg = DetectConfig::default();
    let mut engine = Engine::new(&cfg, load_rules(&[shipped_rules()], &cfg.vars).unwrap()).unwrap();
    let mut out = Vec::new();
    for (i, token) in [&b"|id "[..], b"`sh+", b";nc\n", b"$(id\t"].into_iter().enumerate() {
        let noise: Vec<u8> = (0..700u32).map(|n| (n * 167 + 13) as u8 | 0x80).collect();
        let pkt = Packet {
            ts: ids_core::util::secs_to_ts(1_700_000_000.0 + i as f64 * 120.0),
            src_ip: "203.0.113.10".parse().unwrap(),
            dst_ip: "192.168.1.20".parse().unwrap(),
            transport: Transport::Tcp,
            src_port: 443,
            dst_port: 50_000,
            tcp_flags: TcpFlags(TcpFlags::ACK),
            ttl: 60,
            wire_len: 1458,
            payload: [&noise[..], token, &noise[..]].concat(),
            payload_missing: 0,
            app: AppLayer::None,
        };
        engine.process_packet(&pkt, &mut out);
    }
    assert!(out.is_empty(), "false positives: {:#?}", out.iter().map(|a| a.summary()).collect::<Vec<_>>());
}
