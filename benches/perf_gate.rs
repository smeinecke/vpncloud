// Performance regression gate. Measures key hot-path operations and
// compares against benches/perf_baseline.txt.
//
// Usage:
//   cargo run --release --bench perf_gate          # check vs baseline
//   PERF_UPDATE=1 cargo run --release --bench perf_gate   # rewrite baseline
//   PERF_TOLERANCE_PCT=80 ...                      # allowed regression %
//
// Exit code is 0 when all measurements are within tolerance of the
// baseline, 1 when any regressed beyond it.
#![allow(dead_code, unused_macros, unused_imports)]
#[macro_use]
extern crate serde;
#[macro_use]
extern crate log;

use smallvec::smallvec;
use ring::aead;

use std::env;
use std::fs;
use std::str::FromStr;
use std::time::{Duration, Instant};
use std::net::SocketAddr;
use std::collections::BTreeMap;
use std::path::Path;

include!(".code.rs");

pub use error::Error;
use util::{MockTimeSource, MsgBuffer};
use types::{Address, Range};
use table::ClaimTable;
use device::Type;
use config::Config;
use payload::{Packet, Frame, Protocol};
use crypto::core::{create_dummy_pair, EXTRA_LEN};
use tests::common::{TunSimulator, TapSimulator};

fn baseline_path() -> String {
    env::var("PERF_BASELINE")
        .unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/benches/perf_baseline.txt").to_string())
}
const SAMPLES: usize = 7;
const MIN_TIME: Duration = Duration::from_millis(100);

fn black_box<T>(v: T) -> T {
    std::hint::black_box(v)
}

/// Runs `f` for at least MIN_TIME and returns ns per iteration.
fn measure<F: FnMut()>(mut f: F) -> f64 {
    // calibrate iteration count
    let mut iters = 1usize;
    loop {
        let start = Instant::now();
        for _ in 0..iters {
            f();
        }
        if start.elapsed() >= MIN_TIME || iters > (1 << 30) {
            break;
        }
        iters *= 4;
    }
    // Take the minimum over SAMPLES, not the median: interference only ever
    // slows a measurement down, so the fastest sample is the one least
    // contaminated by noisy neighbors on shared CI runners. The median
    // cannot cope when a noise spike spans several samples - which is
    // exactly what happens to nanosecond-scale measurements like
    // table_lookup_cold on busy runners.
    let mut samples = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let start = Instant::now();
        for _ in 0..iters {
            f();
        }
        samples.push(start.elapsed().as_nanos() as f64 / iters as f64);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    samples[0]
}

fn bench_crypto(algo: &'static aead::Algorithm) -> f64 {
    let mut buffer = MsgBuffer::new(EXTRA_LEN);
    buffer.set_length(1400);
    let (mut sender, mut receiver) = create_dummy_pair(algo);
    measure(|| {
        sender.encrypt(&mut buffer).unwrap();
        receiver.decrypt(&mut buffer).unwrap();
        black_box(&mut buffer);
    })
}

fn bench_lookup_warm() -> f64 {
    let mut table = ClaimTable::<MockTimeSource>::new(60, 60);
    let addr = Address::from_str("1.2.3.4").unwrap();
    table.cache(addr, SocketAddr::from_str("1.2.3.4:3210").unwrap());
    measure(|| {
        black_box(table.lookup(addr));
    })
}

fn bench_lookup_cold() -> f64 {
    let mut table = ClaimTable::<MockTimeSource>::new(60, 60);
    let addr = Address::from_str("1.2.3.4").unwrap();
    table.set_claims(SocketAddr::from_str("1.2.3.4:3210").unwrap(), smallvec![Range::from_str("1.2.3.4/32").unwrap()]);
    measure(|| {
        table.clear_cache();
        black_box(table.lookup(addr));
    })
}

fn bench_parse_ipv4() -> f64 {
    let data = [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 168, 1, 1, 192, 168, 1, 2];
    measure(|| {
        black_box(Packet::parse(black_box(&data)).unwrap());
    })
}

fn bench_parse_frame() -> f64 {
    let data = [6, 5, 4, 3, 2, 1, 1, 2, 3, 4, 5, 6, 1, 2, 3, 4, 5, 6, 7, 8];
    measure(|| {
        black_box(Frame::parse(black_box(&data)).unwrap());
    })
}

fn bench_full_tun() -> f64 {
    log::set_max_level(log::LevelFilter::Error);
    let config1 = Config {
        device_type: Type::Tun,
        auto_claim: false,
        claims: vec!["1.1.1.1/32".to_string()],
        ..Config::default()
    };
    let config2 = Config {
        device_type: Type::Tun,
        auto_claim: false,
        claims: vec!["2.2.2.2/32".to_string()],
        ..Config::default()
    };
    let mut sim = TunSimulator::new();
    let node1 = sim.add_node(false, &config1);
    let node2 = sim.add_node(false, &config2);
    sim.connect(node1, node2);
    sim.simulate_all_messages();
    let mut payload = vec![0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2];
    payload.append(&mut vec![0; 1400]);
    measure(|| {
        sim.put_payload(node1, black_box(payload.clone()));
        sim.simulate_all_messages();
        black_box(sim.pop_payload(node2));
    })
}

// --- GSO fixtures: valid mergeable UDP datagrams and a TCP superframe ---

fn gso_sum16(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    for c in data.chunks_exact(2) {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    sum
}

fn gso_fold(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

fn gso_udp_packet(payload: &[u8]) -> Vec<u8> {
    let len = 28 + payload.len();
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[6] = 0x40; // DF
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[10, 0, 0, 1]);
    p[16..20].copy_from_slice(&[10, 0, 0, 2]);
    let mut hdr = p[..20].to_vec();
    hdr[10] = 0;
    hdr[11] = 0;
    let csum = !gso_fold(gso_sum16(&hdr));
    p[10..12].copy_from_slice(&csum.to_be_bytes());
    p[20..22].copy_from_slice(&1234u16.to_be_bytes());
    p[22..24].copy_from_slice(&4321u16.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[28..].copy_from_slice(payload);
    let sum = gso_sum16(&p[12..20]) + 17 + (8 + payload.len()) as u32 + gso_sum16(&p[20..]);
    let csum = !gso_fold(sum);
    p[26..28].copy_from_slice(&(if csum == 0 { 0xffff } else { csum }).to_be_bytes());
    p
}

fn gso_tcp_frame(segments: usize) -> (gso::GsoMeta, Vec<u8>) {
    let gso_size = 500usize;
    let frame_len = 40 + segments * gso_size;
    let mut f = vec![0u8; frame_len];
    f[0] = 0x45;
    f[2..4].copy_from_slice(&(frame_len as u16).to_be_bytes());
    f[6] = 0x40;
    f[8] = 64;
    f[9] = 6;
    f[12..16].copy_from_slice(&[10, 0, 0, 1]);
    f[16..20].copy_from_slice(&[10, 0, 0, 2]);
    f[20 + 12] = 0x50;
    f[20 + 13] = 0x18;
    let seed = gso_fold(gso_sum16(&f[12..20]) + 6 + (frame_len - 20) as u32);
    f[20 + 16..20 + 18].copy_from_slice(&seed.to_be_bytes());
    (gso::GsoMeta {
        flags: gso::VIRTIO_F_NEEDS_CSUM,
        gso_type: gso::GSO_TCPV4,
        hdr_len: 40,
        gso_size: gso_size as u16,
        csum_start: 20,
        csum_offset: 16,
    }, f)
}

/// Mixed drain through the aggregation hot path: mergeable UDP datagrams
/// plus one TCP superframe per device wakeup, forwarded to a capable peer.
fn bench_full_tun_gso() -> f64 {
    log::set_max_level(log::LevelFilter::Error);
    let config1 = Config {
        device_type: Type::Tun,
        auto_claim: false,
        claims: vec!["10.0.0.1/32".to_string()],
        ..Config::default()
    };
    let config2 = Config {
        device_type: Type::Tun,
        auto_claim: false,
        claims: vec!["10.0.0.2/32".to_string()],
        ..Config::default()
    };
    let mut sim = TunSimulator::new();
    let node1 = sim.add_node(false, &config1);
    let node2 = sim.add_node(false, &config2);
    sim.get_node(node1).device().set_offload(true);
    {
        let d = sim.get_node(node2).device();
        d.set_offload(true);
        d.set_inject(true);
    }
    sim.connect(node1, node2);
    sim.simulate_all_messages();
    let udp = gso_udp_packet(&[7u8; 400]);
    let (meta, frame) = gso_tcp_frame(2);
    measure(|| {
        {
            let d = sim.get_node(node1).device();
            for _ in 0..8 {
                d.put_inbound(black_box(udp.clone()));
            }
            d.put_inbound_gso(black_box(meta), black_box(frame.clone()));
        }
        sim.fire_device_event(node1);
        sim.simulate_all_messages();
        while sim.pop_outbound_frame(node2).is_some() {}
    })
}

fn bench_full_tap() -> f64 {
    log::set_max_level(log::LevelFilter::Error);
    let config = Config { device_type: Type::Tap, ..Config::default() };
    let mut sim = TapSimulator::new();
    let node1 = sim.add_node(false, &config);
    let node2 = sim.add_node(false, &config);
    sim.connect(node1, node2);
    sim.simulate_all_messages();
    let mut payload = vec![2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 2, 3, 4, 5];
    payload.append(&mut vec![0; 1400]);
    measure(|| {
        sim.put_payload(node1, black_box(payload.clone()));
        sim.simulate_all_messages();
        black_box(sim.pop_payload(node2));
    })
}

fn main() {
    let mut results: BTreeMap<String, f64> = BTreeMap::new();
    results.insert("crypto_aes128".to_string(), bench_crypto(&aead::AES_128_GCM));
    results.insert("crypto_aes256".to_string(), bench_crypto(&aead::AES_256_GCM));
    results.insert("crypto_chacha20".to_string(), bench_crypto(&aead::CHACHA20_POLY1305));
    results.insert("parse_ipv4".to_string(), bench_parse_ipv4());
    results.insert("parse_ethernet".to_string(), bench_parse_frame());
    results.insert("table_lookup_warm".to_string(), bench_lookup_warm());
    results.insert("table_lookup_cold".to_string(), bench_lookup_cold());
    results.insert("full_tun_router".to_string(), bench_full_tun());
    results.insert("full_tun_gso_drain".to_string(), bench_full_tun_gso());
    results.insert("full_tap_switch".to_string(), bench_full_tap());

    let update = env::var("PERF_UPDATE").is_ok();
    let tolerance: f64 = env::var("PERF_TOLERANCE_PCT").ok().and_then(|v| v.parse().ok()).unwrap_or(60.0);

    if update {
        let mut out = String::new();
        for (name, ns) in &results {
            out.push_str(&format!("{} {:.1}\n", name, ns));
        }
        fs::write(baseline_path(), &out).expect("cannot write baseline");
        println!("baseline updated:\n{}", out);
        return;
    }

    let baseline_text = match fs::read_to_string(baseline_path()) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("no baseline at {}: {}", baseline_path(), e);
            eprintln!("run with PERF_UPDATE=1 to create it");
            std::process::exit(2);
        }
    };
    let mut baseline = BTreeMap::new();
    for line in baseline_text.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(name), Some(val)) = (parts.next(), parts.next()) {
            if let Ok(v) = val.parse::<f64>() {
                baseline.insert(name.to_string(), v);
            }
        }
    }

    let mut failed = false;
    println!("{:>20} {:>12} {:>12} {:>8}", "benchmark", "base ns/op", "now ns/op", "change");
    for (name, now) in &results {
        match baseline.get(name) {
            Some(base) => {
                let change = (now - base) / base * 100.0;
                let mark = if change > tolerance { " REGRESSED" } else { "" };
                println!("{:>20} {:>12.1} {:>12.1} {:>+7.1}%{}", name, base, now, change, mark);
                if change > tolerance {
                    failed = true;
                }
            }
            None => println!("{:>20} {:>12} {:>12.1} (no baseline)", name, "-", now),
        }
    }
    if failed {
        eprintln!("\nPERF GATE FAILED: regression beyond {}%", tolerance);
        std::process::exit(1);
    }
    println!("\nperf gate passed (tolerance {}%)", tolerance);
}
