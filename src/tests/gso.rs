// VpnCloud - Peer-to-Peer VPN
// Copyright (C) 2015-2021  Dennis Schwerdel
// This software is licensed under GPL-3 or newer (see LICENSE.md)

//! Simulator tests for the negotiated DATA_GSO aggregation: feature
//! negotiation, aggregate forwarding to capable peers, splitting for legacy
//! peers and the userspace UDP merge.

use std::net::SocketAddr;

use super::common::*;
use crate::config::CryptoConfig;
use crate::gso::{GsoMeta, GSO_TCPV4, GSO_UDP_L4, VIRTIO_F_NEEDS_CSUM};
use crate::types::Mode;

fn tun_config(claim: &str) -> Config {
    Config {
        device_type: Type::Tun,
        auto_claim: false,
        claims: vec![claim.to_string()],
        ..Config::default()
    }
}

fn sum16(data: &[u8]) -> u32 {
    let mut sum: u32 = data.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]) as u32).sum();
    if data.len() % 2 == 1 {
        sum += (*data.last().unwrap() as u32) << 8;
    }
    sum
}

fn fold(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

fn fix_ip_checksum(hdr: &mut [u8]) {
    hdr[10] = 0;
    hdr[11] = 0;
    let csum = !fold(sum16(&hdr[..20]));
    hdr[10..12].copy_from_slice(&csum.to_be_bytes());
}

/// A completed IPv4 UDP datagram 10.0.0.1:1234 -> `dst`:4321 with DF set.
fn udp_packet(dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let len = 28 + payload.len();
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[6] = 0x40; // DF
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[10, 0, 0, 1]);
    p[16..20].copy_from_slice(&dst);
    fix_ip_checksum(&mut p[..20]);
    p[20..22].copy_from_slice(&1234u16.to_be_bytes());
    p[22..24].copy_from_slice(&4321u16.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[28..].copy_from_slice(payload);
    let sum = sum16(&p[12..20]) + 17 + (8 + payload.len()) as u32 + sum16(&p[20..]);
    let csum = !fold(sum);
    p[26..28].copy_from_slice(&(if csum == 0 { 0xffff } else { csum }).to_be_bytes());
    p
}

/// A TCPv4 superframe 10.0.0.1 -> `dst` of `segments` segments, as the
/// kernel would report it (NEEDS_CSUM with the pseudo-header seed).
fn tcp_gso_frame(segments: usize) -> (GsoMeta, Vec<u8>) {
    tcp_gso_frame_to([10, 0, 0, 2], segments)
}

fn tcp_gso_frame_to(dst: [u8; 4], segments: usize) -> (GsoMeta, Vec<u8>) {
    let gso_size = 500usize;
    let frame_len = 40 + gso_size * segments;
    let mut f = vec![0u8; frame_len];
    f[0] = 0x45;
    f[2..4].copy_from_slice(&(frame_len as u16).to_be_bytes());
    f[6] = 0x40; // DF
    f[8] = 64;
    f[9] = 6;
    f[12..16].copy_from_slice(&[10, 0, 0, 1]);
    f[16..20].copy_from_slice(&dst);
    fix_ip_checksum(&mut f[..20]);
    f[20 + 12] = 0x50; // TCP data offset 20
    let seed = fold(sum16(&f[12..20]) + 6 + (frame_len - 20) as u32);
    f[20 + 16..20 + 18].copy_from_slice(&seed.to_be_bytes());
    let meta = GsoMeta {
        flags: VIRTIO_F_NEEDS_CSUM,
        gso_type: GSO_TCPV4,
        hdr_len: 40,
        gso_size: gso_size as u16,
        csum_start: 20,
        csum_offset: 16,
    };
    (meta, f)
}

fn connect_pair(sim: &mut TunSimulator, offload1: bool, offload2: bool, inject2: bool) -> (SocketAddr, SocketAddr) {
    let node1 = sim.add_node(false, &tun_config("10.0.0.1/32"));
    let node2 = sim.add_node(false, &tun_config("10.0.0.2/32"));
    sim.get_node(node1).device().set_offload(offload1);
    {
        let d = sim.get_node(node2).device();
        d.set_offload(offload2);
        d.set_inject(inject2);
    }
    sim.connect(node1, node2);
    sim.simulate_all_messages();
    assert!(sim.is_connected(node1, node2));
    assert!(sim.is_connected(node2, node1));
    (node1, node2)
}

#[test]
fn gso_features_negotiated() {
    let mut sim = TunSimulator::new();
    let (node1, node2) = connect_pair(&mut sim, true, true, true);
    assert!(sim.get_node(node1).gso_ready(&node2));
    assert!(sim.get_node(node2).gso_ready(&node1));
}

#[test]
fn gso_not_ready_without_device_offload() {
    let mut sim = TunSimulator::new();
    // node1 does not advertise the feature bit without a capable device, so
    // neither direction can carry aggregates.
    let (node1, node2) = connect_pair(&mut sim, false, true, true);
    assert!(!sim.get_node(node1).gso_ready(&node2));
    assert!(!sim.get_node(node2).gso_ready(&node1));
}

#[test]
fn gso_disabled_by_config() {
    let mut sim = TunSimulator::new();
    let node1 = sim.add_node(false, &Config { data_gso: false, ..tun_config("10.0.0.1/32") });
    let node2 = sim.add_node(false, &tun_config("10.0.0.2/32"));
    sim.get_node(node1).device().set_offload(true);
    {
        let d = sim.get_node(node2).device();
        d.set_offload(true);
        d.set_inject(true);
    }
    sim.connect(node1, node2);
    sim.simulate_all_messages();
    // node1 opted out and advertises nothing; node2 knows it must not send
    assert!(!sim.get_node(node1).gso_ready(&node2));
    assert!(!sim.get_node(node2).gso_ready(&node1));
}

#[test]
fn gso_aggregate_forwarded_whole() {
    let mut sim = TunSimulator::new();
    let (node1, node2) = connect_pair(&mut sim, true, true, true);
    let (meta, frame) = tcp_gso_frame(3);
    sim.put_gso_frame(node1, meta, frame.clone());
    sim.simulate_all_messages();
    let (written_meta, written) = sim.pop_outbound_frame(node2).expect("aggregate delivered to node2");
    let written_meta = written_meta.expect("frame written with segmentation metadata");
    assert_eq!(written, frame);
    assert_eq!(written_meta.hdr_len, 40);
    assert_eq!(written_meta.gso_size, 500);
    assert_eq!(written_meta.gso_type, GSO_TCPV4);
}

#[test]
fn gso_aggregate_split_for_legacy_peer() {
    let mut sim = TunSimulator::new();
    // node2 does not support offload: its NodeInfo features mask stays empty
    // and node1 must split the aggregate into ordinary packets.
    let (node1, node2) = connect_pair(&mut sim, true, false, false);
    let (meta, frame) = tcp_gso_frame(3);
    sim.put_gso_frame(node1, meta, frame);
    sim.simulate_all_messages();
    for _ in 0..3 {
        let pkt = sim.pop_payload(node2).expect("segment delivered");
        assert_eq!(pkt.len(), 540);
        assert_eq!(pkt[0] >> 4, 4);
        assert_eq!(u16::from_be_bytes([pkt[2], pkt[3]]) as usize, 540);
        assert_eq!(&pkt[12..16], &[10, 0, 0, 1]);
        assert_eq!(&pkt[16..20], &[10, 0, 0, 2]);
    }
    assert_eq!(None, sim.pop_payload(node2));
}

#[test]
fn gso_aggregate_split_when_inject_unsupported() {
    let mut sim = TunSimulator::new();
    // The receiving device is offload-capable but rejects injected
    // aggregates: the aggregate is split and the segments written plainly.
    let (node1, node2) = connect_pair(&mut sim, true, true, false);
    let (meta, frame) = tcp_gso_frame(2);
    sim.put_gso_frame(node1, meta, frame);
    sim.simulate_all_messages();
    for _ in 0..2 {
        let pkt = sim.pop_payload(node2).expect("segment delivered");
        assert_eq!(pkt.len(), 540);
        assert_eq!(u16::from_be_bytes([pkt[2], pkt[3]]) as usize, 540);
    }
    assert_eq!(None, sim.pop_payload(node2));
}

#[test]
fn gso_udp_run_merged() {
    let mut sim = TunSimulator::new();
    let (node1, node2) = connect_pair(&mut sim, true, true, true);
    let p1 = udp_packet([10, 0, 0, 2], &[0x11; 500]);
    let p2 = udp_packet([10, 0, 0, 2], &[0x22; 500]);
    sim.put_payloads(node1, vec![p1, p2]);
    sim.simulate_all_messages();
    let (meta, frame) = sim.pop_outbound_frame(node2).expect("aggregate delivered to node2");
    let meta = meta.expect("merged frame written with UDP_L4 metadata");
    assert_eq!(meta.gso_type, GSO_UDP_L4);
    assert_eq!(meta.hdr_len, 28);
    assert_eq!(meta.gso_size, 500);
    assert_eq!(frame.len(), 28 + 500 + 500);
    assert_eq!(u16::from_be_bytes([frame[24], frame[25]]), 1008);
}

#[test]
fn gso_udp_run_split_for_legacy_peer() {
    let mut sim = TunSimulator::new();
    // Only ordinary packets exist: without a capable destination the run is
    // forwarded unmerged.
    let (node1, node2) = connect_pair(&mut sim, true, false, false);
    let p1 = udp_packet([10, 0, 0, 2], &[0x11; 500]);
    let p2 = udp_packet([10, 0, 0, 2], &[0x22; 500]);
    sim.put_payloads(node1, vec![p1.clone(), p2.clone()]);
    sim.simulate_all_messages();
    assert_eq!(Some(p1), sim.pop_payload(node2));
    assert_eq!(Some(p2), sim.pop_payload(node2));
}

#[test]
fn gso_udp_run_mixed_broadcast_partition() {
    // Three nodes: node2 and node3 are offload-capable, node4 is not.
    // An unclaimed destination broadcasts: capable peers get the aggregate,
    // the legacy peer gets the originals.
    let mut sim = TunSimulator::new();
    let node1 = sim.add_node(
        false,
        &Config { mode: Mode::Switch, ..tun_config("10.0.0.1/32") },
    );
    let node2 = sim.add_node(false, &tun_config("10.0.0.5/32"));
    let node3 = sim.add_node(false, &tun_config("10.0.0.6/32"));
    sim.get_node(node1).device().set_offload(true);
    {
        let d = sim.get_node(node2).device();
        d.set_offload(true);
        d.set_inject(true);
    }
    {
        let d = sim.get_node(node3).device();
        d.set_offload(true);
        d.set_inject(true);
    }
    let node4 = sim.add_node(false, &tun_config("10.0.0.7/32"));
    sim.connect(node1, node2);
    sim.connect(node1, node3);
    sim.connect(node1, node4);
    sim.simulate_all_messages();
    assert!(sim.is_connected(node1, node4));

    // Unclaimed destination 10.0.0.9 -> broadcast to all three peers.
    let p1 = udp_packet([10, 0, 0, 9], &[0x11; 500]);
    let p2 = udp_packet([10, 0, 0, 9], &[0x22; 500]);
    sim.put_payloads(node1, vec![p1, p2]);
    sim.simulate_all_messages();
    // node2 and node3 receive the merged aggregate
    for node in [node2, node3] {
        let (meta, frame) = sim.pop_outbound_frame(node).expect("aggregate delivered");
        assert_eq!(meta.expect("UDP_L4 metadata").gso_type, GSO_UDP_L4);
        assert_eq!(frame.len(), 1028);
    }
    // node4 receives the two original datagrams
    for _ in 0..2 {
        let pkt = sim.pop_payload(node4).expect("original datagram delivered");
        assert_eq!(pkt.len(), 528);
        assert_eq!(&pkt[16..20], &[10, 0, 0, 9]);
    }
    assert_eq!(None, sim.pop_payload(node4));
}

#[test]
fn gso_unsolicited_aggregate_dropped() {
    let mut sim = TunSimulator::new();
    let (node1, node2) = connect_pair(&mut sim, true, true, true);
    // The receiver loses its local capability after negotiation; incoming
    // aggregates must be rejected instead of injected.
    sim.get_node(node2).socket().set_gso_capable(false);
    let (meta, frame) = tcp_gso_frame(2);
    sim.put_gso_frame(node1, meta, frame);
    sim.simulate_all_messages();
    assert_eq!(None, sim.pop_outbound_frame(node2));
    assert_eq!(None, sim.pop_payload(node2));
}

#[test]
fn gso_plain_session_gets_no_aggregates() {
    // Sessions without an encrypted core never carry aggregates even when
    // both ends would be capable: the feature bit is only honored on an
    // established encrypted session.
    let crypto = CryptoConfig { algorithms: vec!["plain".to_string()], ..CryptoConfig::default() };
    let mut sim = TunSimulator::new();
    let config1 = Config { crypto: crypto.clone(), ..tun_config("10.0.0.1/32") };
    let config2 = Config { crypto, ..tun_config("10.0.0.2/32") };
    let node1 = sim.add_node(false, &config1);
    let node2 = sim.add_node(false, &config2);
    sim.get_node(node1).device().set_offload(true);
    sim.get_node(node2).device().set_offload(true);
    sim.connect(node1, node2);
    sim.simulate_all_messages();
    assert!(sim.is_connected(node1, node2));
    assert!(!sim.get_node(node1).gso_ready(&node2));

    let (meta, frame) = tcp_gso_frame(2);
    sim.put_gso_frame(node1, meta, frame);
    sim.simulate_all_messages();
    // The aggregate was split and delivered as ordinary packets.
    for _ in 0..2 {
        assert_eq!(Some(540), sim.pop_payload(node2).map(|p| p.len()));
    }
}
#[test]
fn gso_frame_after_plain_packets_in_one_drain() {
    // Regression: the superframe is read into the next free run slot; after
    // the preceding plain packets are flushed the slot index resets to zero,
    // so forwarding must reference the slot the frame was actually read into.
    let mut sim = TunSimulator::new();
    let (node1, node2) = connect_pair(&mut sim, true, true, true);
    let p1 = udp_packet([10, 0, 0, 2], &[0x11; 100]);
    let p2 = udp_packet([10, 0, 0, 2], &[0x22; 100]);
    let (meta, frame) = tcp_gso_frame(2);
    {
        let d = sim.get_node(node1).device();
        d.put_inbound(p1);
        d.put_inbound(p2);
        d.put_inbound_gso(meta, frame.clone());
    }
    sim.fire_device_event(node1);
    sim.simulate_all_messages();
    // The plain run merges into one UDP_L4 aggregate, delivered first.
    let (m, f) = sim.pop_outbound_frame(node2).expect("merged aggregate");
    assert_eq!(m.expect("UDP_L4 metadata").gso_type, GSO_UDP_L4);
    assert_eq!(f.len(), 228);
    // The superframe must be forwarded intact, not the overwritten first
    // plain packet.
    let (m, f) = sim.pop_outbound_frame(node2).expect("tcp aggregate");
    assert_eq!(m.expect("TCPV4 metadata").gso_type, GSO_TCPV4);
    assert_eq!(f, frame);
}

#[test]
fn gso_broadcast_single_capable_peer_plus_legacy() {
    // Regression: a broadcast with exactly one capable peer uses the
    // in-place send only when no legacy peer still needs the bare frame.
    // Otherwise the prepended wire metadata corrupts the split input.
    let mut sim = TunSimulator::new();
    let node1 = sim.add_node(
        false,
        &Config { mode: Mode::Switch, ..tun_config("10.0.0.1/32") },
    );
    let node2 = sim.add_node(false, &tun_config("10.0.0.5/32"));
    sim.get_node(node1).device().set_offload(true);
    {
        let d = sim.get_node(node2).device();
        d.set_offload(true);
        d.set_inject(true);
    }
    let node3 = sim.add_node(false, &tun_config("10.0.0.7/32"));
    sim.connect(node1, node2);
    sim.connect(node1, node3);
    sim.simulate_all_messages();
    assert!(sim.is_connected(node1, node3));
    assert!(sim.get_node(node1).gso_ready(&node2));
    assert!(!sim.get_node(node1).gso_ready(&node3));

    // Unclaimed destination -> broadcast: node2 capable, node3 legacy.
    let (meta, frame) = tcp_gso_frame_to([10, 0, 0, 9], 2);
    sim.put_gso_frame(node1, meta, frame.clone());
    sim.simulate_all_messages();
    // node2 receives the whole aggregate intact.
    let (m, f) = sim.pop_outbound_frame(node2).expect("aggregate delivered");
    assert_eq!(m.expect("TCPV4 metadata").gso_type, GSO_TCPV4);
    assert_eq!(f, frame);
    // node3 receives two correct segments (540 bytes each: 40 hdr + 500 payload).
    for i in 0..2 {
        let pkt = sim.pop_payload(node3).unwrap_or_else(|| panic!("segment {} delivered", i));
        assert_eq!(pkt.len(), 540);
        assert_eq!(pkt[0] >> 4, 4);
        assert_eq!(&pkt[16..20], &[10, 0, 0, 9]);
    }
    assert_eq!(None, sim.pop_payload(node3));
}
