//! Memory stays bounded: over a long run of ordinary traffic, and when a
//! flood creates new addresses faster than old ones expire.

use ids_core::config::DetectConfig;
use ids_core::Alert;
use ids_detect::{load_rules, Engine};
use ids_net::synth::{generate, SynthOptions};
use ids_net::{decode, AppLayer, LinkType, Packet, TcpFlags, Transport};
use std::net::IpAddr;

/// No table may hold more entries than this, however hostile the traffic.
fn limit(table: &str) -> usize {
    match table {
        "portscan" => 800_000, // probes, waiting checks and two cooldown tables
        "flows" => 220_001,    // max_flows plus the slack before early expiry
        "anomaly" => 220_000,  // peers of one busy host, hosts, cooldown
        "dns_tunnel" => 300_000,
        _ => 200_000,
    }
}

fn check(engine: &Engine) {
    for (table, n) in engine.snapshot().tracked {
        assert!(n <= limit(table), "{table} holds {n} entries");
    }
}

fn engine() -> Engine {
    let cfg = DetectConfig::default();
    let rules = concat!(env!("CARGO_MANIFEST_DIR"), "/../../rules").into();
    Engine::new(&cfg, load_rules(&[rules], &cfg.vars).unwrap()).unwrap()
}

const START: f64 = 1_767_225_600.0;

fn syn(src: IpAddr, dst: IpAddr, dst_port: u16, t: f64) -> Packet {
    Packet {
        ts: ids_core::util::secs_to_ts(START + t),
        src_ip: src,
        dst_ip: dst,
        transport: Transport::Tcp,
        src_port: 40_000,
        dst_port,
        tcp_flags: TcpFlags(TcpFlags::SYN),
        tcp_seq: 0,
        ttl: 64,
        wire_len: 60,
        payload: vec![],
        payload_missing: 0,
        app: AppLayer::None,
    }
}

/// A different address for every `i`.
fn scattered(i: u32) -> IpAddr {
    i.wrapping_mul(2_654_435_761).to_be_bytes().into()
}

/// Enough to overflow every table more than twice, and long enough on the
/// packets' own clock for cleanups to run.
const FLOOD: u32 = 250_000;
const PPS: f64 = 5_000.0;

/// Sends the flood, starting `start` seconds in.
fn flood(engine: &mut Engine, start: f64, packet: impl Fn(u32, f64) -> Packet) -> Vec<Alert> {
    let mut out = Vec::new();
    for i in 0..FLOOD {
        engine.process_packet(&packet(i, start + f64::from(i) / PPS), &mut out);
        if i % 5_000 == 0 {
            check(engine);
        }
    }
    check(engine);
    out
}

#[test]
fn spoofed_flood_is_bounded_and_hides_nothing() {
    // An infected host checks in once a minute. Between two check-ins,
    // spoofed sources hammer SSH: every one of them is more recent than the
    // beacon, which must be kept for having a history.
    let (bot, c2, victim) = ([10, 0, 0, 25].into(), [203, 0, 113, 9].into(), [10, 0, 0, 10].into());
    // A new connection, so a new source port, each time.
    let check_in = |n: u16| Packet { src_port: 50_000 + n, ..syn(bot, c2, 8443, f64::from(n) * 60.0) };
    let (mut engine, mut alerts) = (engine(), Vec::new());
    for n in 0..5 {
        engine.process_packet(&check_in(n), &mut alerts);
    }
    assert!(alerts.is_empty(), "too early to call it a beacon");
    alerts.extend(flood(&mut engine, 245.0, |i, t| syn(scattered(i), victim, 22, t)));
    assert!(engine.snapshot().tracked["beacon"] > 50_000, "the flood never filled the table");
    for n in 5..10 {
        engine.process_packet(&check_in(n), &mut alerts);
    }
    assert!(alerts.iter().any(|a| a.rule_id == "BHV-SYNFLOOD"));
    assert!(alerts.iter().any(|a| a.rule_id == "BHV-BEACON" && a.src_ip == Some(bot)), "the flood hid the beacon");
}

#[test]
fn half_finished_streams_are_bounded() {
    // Each new source sends part of a request, and a segment after a gap.
    let part = [b"GET /".to_vec(), vec![b'x'; 700]].concat();
    flood(&mut engine(), 0.0, |i, t| {
        let base = syn(scattered(i / 2), [10, 0, 0, 10].into(), 80, t);
        Packet { tcp_flags: TcpFlags(TcpFlags::ACK), tcp_seq: i % 2 * 2_000, payload: part.clone(), ..base }
    });
}

#[test]
fn sweeping_the_internet_is_bounded() {
    let alerts = flood(&mut engine(), 0.0, |i, t| syn([10, 0, 0, 66].into(), scattered(i), 445, t));
    assert!(alerts.iter().any(|a| a.rule_id == "BHV-HOSTSWEEP"));
}

#[test]
fn random_dns_names_are_bounded() {
    flood(&mut engine(), 0.0, |i, t| {
        let payload = ids_net::dns::build_query(1, &format!("www.d{i}.example"), 1);
        let app = AppLayer::Dns(ids_net::dns::parse(&payload).unwrap());
        let tcp = syn(scattered(i), [10, 0, 0, 53].into(), 53, t);
        Packet { transport: Transport::Udp, tcp_flags: TcpFlags(0), payload, app, ..tcp }
    });
}

/// A day of traffic (`make soak`): what is held at the end is what was held
/// after two hours.
#[test]
#[ignore = "slow without optimisation; run with `make soak`"]
fn a_day_of_traffic_does_not_accumulate() {
    let (mut engine, mut out) = (engine(), Vec::new());
    let mut early = None;
    let (frames, _) = generate(&SynthOptions { minutes: 1440, ..Default::default() });
    let start = frames[0].0;
    for (t, data) in frames {
        let pkt = decode(LinkType::Ethernet, ids_core::util::secs_to_ts(t), &data, data.len()).unwrap();
        engine.process_packet(&pkt, &mut out);
        if early.is_none() && t - start > 2.0 * 3600.0 {
            early = Some(engine.snapshot().tracked);
        }
    }
    let late = engine.snapshot().tracked;
    println!("after 2 h:  {:?}\nafter 24 h: {late:?}", early.as_ref().unwrap());
    for (table, before) in early.unwrap() {
        assert!(late[table] <= before * 2 + 200, "{table} grew from {before} to {}", late[table]);
    }
}
