//! Throughput of decoding, signature matching and the whole engine
//! (`make bench`). Criterion compares each run with the previous one on the
//! same machine and reports what changed.
//!
//! Rules are benchmarked at 40 and 400: the shipped network rules, repeated
//! under new ids, so the mix of cheap header checks and regexes is realistic.

use criterion::{criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion, Throughput};
use ids_core::config::DetectConfig;
use ids_detect::rules::PacketCtx;
use ids_detect::{Engine, RuleSet};
use ids_net::synth::{generate, SynthOptions};
use ids_net::{decode, AppLayer, LinkType, Packet, Transport};
use std::hint::black_box;
use std::time::Duration;

const RULE_COUNTS: [usize; 2] = [40, 400];

/// Exactly `n` network rules.
fn rules(n: usize) -> RuleSet {
    let yaml = include_str!("../../../rules/network.yaml");
    let vars = DetectConfig::default().vars;
    let mut set = RuleSet::default();
    for copy in 0.. {
        if set.net.len() >= n {
            break;
        }
        set.add_yaml(&yaml.replace("id: NET-", &format!("id: C{copy}-")), "bench", &vars).unwrap();
    }
    set.net.truncate(n);
    set
}

/// 40 minutes of ordinary traffic: no attacks, so no time goes on alerts.
fn frames() -> Vec<(f64, Vec<u8>)> {
    generate(&SynthOptions { attacks: false, ..Default::default() }).0
}

fn packets() -> Vec<Packet> {
    let decode = |(t, data): &(f64, Vec<u8>)| {
        decode(LinkType::Ethernet, ids_core::util::secs_to_ts(*t), data, data.len()).unwrap()
    };
    frames().iter().map(decode).collect()
}

fn bench_decode(c: &mut Criterion) {
    let frames = frames();
    let ts = jiff::Timestamp::UNIX_EPOCH;
    let mut g = c.benchmark_group("decode");
    g.throughput(Throughput::Elements(frames.len() as u64));
    g.bench_function("capture", |b| {
        b.iter(|| {
            for (_, data) in &frames {
                black_box(decode(LinkType::Ethernet, ts, data, data.len()));
            }
        })
    });
    g.finish();
}

/// One packet against every rule, by kind of packet.
fn bench_rules(c: &mut Criterion) {
    let all = packets();
    let first = |f: &dyn Fn(&Packet) -> bool| all.iter().find(|p| f(p)).expect("in the capture").clone();
    let syn = first(&|p| p.tcp_flags.is_syn());
    // Most real traffic: a full segment of encrypted data, which no parser
    // recognises, so every payload rule has to search it.
    let mut x = 0x1D5u64;
    let mut noise = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x as u8
    };
    let data = Packet {
        payload: (0..1400).map(|_| noise()).collect(),
        app: AppLayer::None,
        ..first(&|p| p.transport == Transport::Tcp && !p.tcp_flags.is_syn())
    };
    let kinds = [
        ("syn", syn),
        ("dns", first(&|p| p.dns().is_some_and(|d| !d.is_response))),
        ("http", first(&|p| p.http().is_some())),
        ("tls_hello", first(&|p| p.tls().is_some())),
        ("encrypted_1400b", data),
    ];
    let mut g = c.benchmark_group("rules");
    g.throughput(Throughput::Elements(1));
    for n in RULE_COUNTS {
        let set = rules(n);
        for (kind, pkt) in &kinds {
            g.bench_with_input(BenchmarkId::new(*kind, n), pkt, |b, pkt| {
                b.iter(|| {
                    let mut cx = PacketCtx::new(black_box(pkt));
                    set.net.iter().filter(|r| r.matches(&mut cx)).count()
                })
            });
        }
    }
    g.finish();
}

/// A bulk transfer that is not encrypted: every segment is full, and joins
/// the one before it. The worst case for following TCP streams.
fn plaintext_transfer() -> Vec<Packet> {
    let mut p = packets().into_iter().find(|p| p.transport == Transport::Tcp && !p.tcp_flags.is_syn()).unwrap();
    let line = b"2026-01-01 12:00:00 INFO request served path=/static/app.js status=200 bytes=18234\n";
    p.payload = line.iter().copied().cycle().take(1400).collect();
    p.wire_len = 1454;
    p.app = AppLayer::None;
    let segment = |i: u32| Packet { tcp_seq: i * 1400, ..p.clone() };
    (0..5_000).map(segment).collect()
}

/// Decoded packets through every detector, with no, 40 and 400 rules.
fn bench_engine(c: &mut Criterion) {
    let (packets, transfer) = (packets(), plaintext_transfer());
    let cfg = DetectConfig::default();
    let mut g = c.benchmark_group("engine");
    for (name, packets, n) in
        [("capture", &packets, 0), ("capture", &packets, 40), ("capture", &packets, 400), ("plaintext", &transfer, 40)]
    {
        let set = rules(n);
        g.throughput(Throughput::Elements(packets.len() as u64));
        g.bench_function(BenchmarkId::new(name, n), |b| {
            b.iter_batched(
                || Engine::new(&cfg, set.clone()).unwrap(),
                |mut engine| {
                    let mut out = Vec::new();
                    for p in packets {
                        engine.process_packet(p, &mut out);
                    }
                    assert!(out.is_empty(), "ordinary traffic raised alerts");
                    engine
                },
                BatchSize::LargeInput,
            )
        });
    }
    g.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default()
        .sample_size(20)
        // Runs of the same code differ by a few percent on a laptop in use.
        .noise_threshold(0.05)
        .warm_up_time(Duration::from_millis(500))
        .measurement_time(Duration::from_secs(2));
    targets = bench_decode, bench_rules, bench_engine
}
criterion_main!(benches);
