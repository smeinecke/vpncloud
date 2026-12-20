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

/// `udp_packet` with a custom destination port; the checksum is recomputed
/// so the datagram stays valid.
fn udp_packet_port(dst: [u8; 4], dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut seg = udp_packet(dst, payload);
    seg[22..24].copy_from_slice(&dport.to_be_bytes());
    seg[26] = 0;
    seg[27] = 0;
    let ulen = seg.len() - 20;
    let sum = sum16(&seg[12..20]) + 17 + ulen as u32 + sum16(&seg[20..]);
    let csum = !fold(sum);
    seg[26..28].copy_from_slice(&(if csum == 0 { 0xffff } else { csum }).to_be_bytes());
    seg
}

/// A TCPv4 superframe 10.0.0.1 -> `dst` of `segments` segments, as the
/// kernel would report it (NEEDS_CSUM with the pseudo-header seed).
fn tcp_gso_frame(segments: usize) -> (GsoMeta, Vec<u8>) {
    tcp_gso_frame_to([10, 0, 0, 2], segments)
}

fn tcp_gso_frame_to(dst: [u8; 4], segments: usize) -> (GsoMeta, Vec<u8>) {
    let gso_size = 500usize;
    let frame_len = 40 + gso_size * segments;
    // position-dependent payload so segment content can be verified exactly
    let mut f: Vec<u8> = (0..frame_len).map(|i| (i % 251) as u8).collect();
    f[0] = 0x45;
    f[2..4].copy_from_slice(&(frame_len as u16).to_be_bytes());
    f[4] = 0;
    f[5] = 0; // IP id 0
    f[6] = 0x40; // DF
    f[7] = 0;
    f[8] = 64;
    f[9] = 6;
    f[12..16].copy_from_slice(&[10, 0, 0, 1]);
    f[16..20].copy_from_slice(&dst);
    fix_ip_checksum(&mut f[..20]);
    f[20..22].copy_from_slice(&1234u16.to_be_bytes()); // src port
    f[22..24].copy_from_slice(&4321u16.to_be_bytes()); // dst port
    f[24..28].copy_from_slice(&4000u32.to_be_bytes()); // seq
    f[28..32].copy_from_slice(&0u32.to_be_bytes()); // ack
    f[20 + 12] = 0x50; // TCP data offset 20
    f[20 + 13] = 0x18; // PSH+ACK flags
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

/// Validates the full TCP checksum of a completed segment.
fn tcp_checksum_valid(pkt: &[u8]) -> bool {
    let transport_len = pkt.len() - 20;
    let sum = sum16(&pkt[12..20]) + 6 + transport_len as u32 + sum16(&pkt[20..]);
    fold(sum) == 0xffff
}

/// Validates the IPv4 header checksum.
fn ip_checksum_valid(pkt: &[u8]) -> bool {
    fold(sum16(&pkt[..20])) == 0xffff
}

#[test]
fn gso_aggregate_split_when_inject_unsupported() {
    let mut sim = TunSimulator::new();
    // The receiving device is offload-capable but rejects injected
    // aggregates: the aggregate is split and the segments written plainly.
    // The segments must be byte-correct kernel-style TCP segments, not just
    // the right length.
    let (node1, node2) = connect_pair(&mut sim, true, true, false);
    let (meta, frame) = tcp_gso_frame(2);
    sim.put_gso_frame(node1, meta, frame.clone());
    sim.simulate_all_messages();
    for i in 0..2u32 {
        let pkt = sim.pop_payload(node2).expect("segment delivered");
        assert_eq!(pkt.len(), 540, "segment {} length", i);
        assert_eq!(u16::from_be_bytes([pkt[2], pkt[3]]) as usize, 540);
        // sequential IP ids, valid header checksum
        assert_eq!(u16::from_be_bytes([pkt[4], pkt[5]]), i as u16);
        assert!(ip_checksum_valid(&pkt), "segment {} ip checksum", i);
        // advancing TCP sequence numbers, valid full checksum
        assert_eq!(u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]), 4000 + i * 500);
        assert!(tcp_checksum_valid(&pkt), "segment {} tcp checksum", i);
        // PSH only on the final segment
        let flags = pkt[20 + 13];
        if i == 0 {
            assert_eq!(flags & 0x08, 0, "PSH must be cleared on non-final segments");
        } else {
            assert_eq!(flags & 0x08, 0x08, "PSH kept on the final segment");
        }
        // exact payload content at the right offset
        let start = 40 + i as usize * 500;
        assert_eq!(&pkt[40..], &frame[start..start + 500], "segment {} payload", i);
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

/// A UDP datagram as the kernel reports it with NEEDS_CSUM: the checksum
/// field holds the folded, uncomplemented pseudo-header seed instead of a
/// completed checksum. Frame is otherwise identical to `udp_packet`.
fn udp_packet_seed(dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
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
    let seed = fold(sum16(&p[12..20]) + 17 + (8 + payload.len()) as u32);
    p[26..28].copy_from_slice(&seed.to_be_bytes());
    p
}

/// Verifies the UDP checksum of a completed datagram.
fn udp_checksum_valid(pkt: &[u8]) -> bool {
    let sum = sum16(&pkt[12..20]) + 17 + sum16(&pkt[20..]) + u16::from_be_bytes([pkt[24], pkt[25]]) as u32;
    fold(sum) == 0xffff
}

#[test]
fn gso_udp_partial_seeds_merge_and_complete() {
    // Kernel-style NEEDS_CSUM datagrams: the merge must accept the valid
    // pseudo-header seeds and the legacy peer must receive the originals
    // with correctly completed checksums.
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

    let p1 = udp_packet_seed([10, 0, 0, 9], &[0x11; 500]);
    let p2 = udp_packet_seed([10, 0, 0, 9], &[0x22; 500]);
    {
        let d = sim.get_node(node1).device();
        d.put_inbound_partial(p1, (20, 6));
        d.put_inbound_partial(p2, (20, 6));
    }
    sim.fire_device_event(node1);
    sim.simulate_all_messages();
    // node2 receives the merged aggregate.
    let (meta, frame) = sim.pop_outbound_frame(node2).expect("aggregate delivered");
    assert_eq!(meta.expect("UDP_L4 metadata").gso_type, GSO_UDP_L4);
    assert_eq!(frame.len(), 1028);
    // node3 receives the originals with completed, valid checksums.
    for i in 0..2 {
        let pkt = sim.pop_payload(node3).unwrap_or_else(|| panic!("datagram {} delivered", i));
        assert_eq!(pkt.len(), 528);
        assert!(udp_checksum_valid(&pkt), "checksum completed correctly");
    }
}

#[test]
fn gso_udp_bad_seed_not_merged() {
    // A forged partial seed must not merge: the datagrams travel unmerged.
    let mut sim = TunSimulator::new();
    let (node1, node2) = connect_pair(&mut sim, true, true, true);
    let mut p1 = udp_packet_seed([10, 0, 0, 2], &[0x11; 500]);
    p1[26] ^= 0xff; // corrupt the seed
    let p2 = udp_packet_seed([10, 0, 0, 2], &[0x22; 500]);
    {
        let d = sim.get_node(node1).device();
        d.put_inbound_partial(p1, (20, 6));
        d.put_inbound_partial(p2, (20, 6));
    }
    sim.fire_device_event(node1);
    sim.simulate_all_messages();
    // No aggregate: two ordinary datagrams arrive without metadata.
    for _ in 0..2 {
        let (meta, frame) = sim.pop_outbound_frame(node2).expect("datagram delivered");
        assert_eq!(None, meta);
        assert_eq!(528, frame.len());
    }
    assert_eq!(None, sim.pop_outbound_frame(node2));
}

#[test]
fn gso_interleaved_drain_preserves_order() {
    // Plain packets, superframes and mergeable runs interleaved in one
    // device drain must leave in exact read order: each superframe flushes
    // the plain run collected so far.
    let mut sim = TunSimulator::new();
    let (node1, node2) = connect_pair(&mut sim, true, true, true);
    let p1 = udp_packet([10, 0, 0, 2], &[0x01; 100]);
    let (m1, g1) = tcp_gso_frame(2);
    let p2 = udp_packet([10, 0, 0, 2], &[0x02; 400]);
    let p3 = udp_packet([10, 0, 0, 2], &[0x03; 400]);
    let (m2, g2) = tcp_gso_frame(3);
    let p4 = udp_packet([10, 0, 0, 2], &[0x04; 100]);
    {
        let d = sim.get_node(node1).device();
        d.put_inbound(p1.clone());
        d.put_inbound_gso(m1, g1.clone());
        d.put_inbound(p2.clone());
        d.put_inbound(p3.clone());
        d.put_inbound_gso(m2, g2.clone());
        d.put_inbound(p4.clone());
    }
    sim.fire_device_event(node1);
    sim.simulate_all_messages();

    // 1. p1 as an ordinary packet
    let (meta, frame) = sim.pop_outbound_frame(node2).expect("p1");
    assert_eq!(None, meta);
    assert_eq!(frame, p1);
    // 2. first superframe whole
    let (meta, frame) = sim.pop_outbound_frame(node2).expect("g1");
    assert_eq!(GSO_TCPV4, meta.expect("tcp meta").gso_type);
    assert_eq!(frame, g1);
    // 3. p2+p3 merged into one UDP_L4 aggregate
    let (meta, frame) = sim.pop_outbound_frame(node2).expect("merged p2+p3");
    let meta = meta.expect("udp meta");
    assert_eq!(GSO_UDP_L4, meta.gso_type);
    assert_eq!(frame.len(), 28 + 400 + 400);
    // 4. second superframe whole
    let (meta, frame) = sim.pop_outbound_frame(node2).expect("g2");
    assert_eq!(GSO_TCPV4, meta.expect("tcp meta").gso_type);
    assert_eq!(frame, g2);
    // 5. p4 as an ordinary packet
    let (meta, frame) = sim.pop_outbound_frame(node2).expect("p4");
    assert_eq!(None, meta);
    assert_eq!(frame, p4);
    assert_eq!(None, sim.pop_outbound_frame(node2));
}

/// A UDP datagram with explicit ports, otherwise like `udp_packet`.
fn udp_packet_ports(dst: [u8; 4], payload: &[u8], sport: u16, dport: u16) -> Vec<u8> {
    let mut p = udp_packet(dst, payload);
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[26] = 0;
    p[27] = 0;
    let sum = sum16(&p[12..20]) + 17 + (8 + payload.len()) as u32 + sum16(&p[20..]);
    let csum = !fold(sum);
    p[26..28].copy_from_slice(&(if csum == 0 { 0xffff } else { csum }).to_be_bytes());
    p
}

fn xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

/// Randomized interleavings of plain packets and superframes must produce
/// exactly the output a simple reference model predicts: greedy same-flow
/// merging inside each plain run, superframes as hard ordering barriers.
#[test]
fn gso_random_drain_matches_reference_model() {
    let mut rng = 0x9e3779b97f4a7c15u64;
    for round in 0..120 {
        let mut sim = TunSimulator::new();
        let (node1, node2) = connect_pair(&mut sim, true, true, true);
        // A UDP input is either a completed datagram or the same datagram as
        // the kernel reports it with NEEDS_CSUM - the seed in the checksum
        // field plus the virtio checksum coordinates. Outputs must be
        // identical either way, so the reference model only tracks the
        // completed bytes.
        enum Item {
            Udp(u8, Vec<u8>, Option<Vec<u8>>),
            Gso(GsoMeta, Vec<u8>),
        }
        let nitems = 1 + (xorshift(&mut rng) % 10) as usize;
        let mut items = Vec::new();
        for k in 0..nitems {
            let partial = xorshift(&mut rng) % 2 == 0;
            match xorshift(&mut rng) % 5 {
                0 | 1 => {
                    let payload = vec![(k % 250) as u8; 400];
                    let seed = partial.then(|| udp_packet_seed([10, 0, 0, 2], &payload));
                    items.push(Item::Udp(0, udp_packet([10, 0, 0, 2], &payload), seed));
                }
                2 | 3 => {
                    let payload = vec![(k % 250) as u8; 400];
                    // Ports are not part of the pseudo-header seed, so patching
                    // them into the seed frame needs no checksum fixup.
                    let seed = partial.then(|| {
                        let mut p = udp_packet_seed([10, 0, 0, 2], &payload);
                        p[20..22].copy_from_slice(&5555u16.to_be_bytes());
                        p[22..24].copy_from_slice(&6666u16.to_be_bytes());
                        p
                    });
                    items.push(Item::Udp(1, udp_packet_ports([10, 0, 0, 2], &payload, 5555, 6666), seed));
                }
                _ => {
                    let (meta, frame) = tcp_gso_frame(2);
                    items.push(Item::Gso(meta, frame));
                }
            }
        }
        // Reference model: superframes flush the plain run; within a run
        // maximal same-flow groups of two or more merge into one aggregate.
        enum Expect {
            Plain(Vec<u8>),
            UdpAgg(Vec<u8>, usize),
            TcpAgg(Vec<u8>),
        }
        let mut expected: Vec<Expect> = Vec::new();
        let mut idx = 0;
        while idx < items.len() {
            match &items[idx] {
                Item::Gso(_, frame) => {
                    expected.push(Expect::TcpAgg(frame.clone()));
                    idx += 1;
                }
                Item::Udp(flow, pkt, _) => {
                    let flow = *flow;
                    let mut j = idx;
                    let mut merged_payload: Vec<u8> = Vec::new();
                    while j < items.len() {
                        if let Item::Udp(f, pkt, _) = &items[j] {
                            if *f == flow {
                                merged_payload.extend_from_slice(&pkt[28..]);
                                j += 1;
                                continue;
                            }
                        }
                        break;
                    }
                    if j - idx >= 2 {
                        expected.push(Expect::UdpAgg(merged_payload, j - idx));
                    } else {
                        expected.push(Expect::Plain(pkt.clone()));
                    }
                    idx = j;
                }
            }
        }
        // feed everything into one drain
        {
            let d = sim.get_node(node1).device();
            for item in &items {
                match item {
                    Item::Udp(_, pkt, None) => d.put_inbound(pkt.clone()),
                    Item::Udp(_, _, Some(seed)) => d.put_inbound_partial(seed.clone(), (20, 6)),
                    Item::Gso(meta, frame) => d.put_inbound_gso(*meta, frame.clone()),
                }
            }
        }
        sim.fire_device_event(node1);
        sim.simulate_all_messages();
        for (n, exp) in expected.iter().enumerate() {
            let got = sim.pop_outbound_frame(node2).unwrap_or_else(|| panic!("round {} output {}", round, n));
            match exp {
                Expect::Plain(pkt) => {
                    assert_eq!(None, got.0, "round {} output {} must be plain", round, n);
                    assert_eq!(&got.1, pkt, "round {} output {} content", round, n);
                }
                Expect::UdpAgg(payload, count) => {
                    let meta = got.0.unwrap_or_else(|| panic!("round {} output {} must carry metadata", round, n));
                    assert_eq!(GSO_UDP_L4, meta.gso_type, "round {} output {}", round, n);
                    assert_eq!(got.1.len(), 28 + payload.len(), "round {} output {} len for {} segments", round, n, count);
                    assert_eq!(&got.1[28..], &payload[..], "round {} output {} payload", round, n);
                }
                Expect::TcpAgg(frame) => {
                    let meta = got.0.unwrap_or_else(|| panic!("round {} output {} must carry metadata", round, n));
                    assert_eq!(GSO_TCPV4, meta.gso_type, "round {} output {}", round, n);
                    assert_eq!(&got.1, frame, "round {} output {} frame", round, n);
                }
            }
        }
        assert_eq!(None, sim.pop_outbound_frame(node2), "round {} extra output", round);
    }
}

/// The packet-path counters must track what actually happened in a mixed
/// drain: merges counted once per scan, whole forwards and injections at
/// the write, and plausible size accounting.
#[test]
fn gso_path_counters_reflect_drain_activity() {
    let mut sim = TunSimulator::new();
    let (node1, node2) = connect_pair(&mut sim, true, true, true);
    {
        let d = sim.get_node(node1).device();
        for payload in [&b"aaaa"[..], &b"bbbb"[..]] {
            d.put_inbound(udp_packet([10, 0, 0, 2], payload));
        }
        let (meta, frame) = tcp_gso_frame(2);
        d.put_inbound_gso(meta, frame);
    }
    sim.fire_device_event(node1);
    sim.simulate_all_messages();
    let sender = sim.get_node(node1).path_counters();
    assert_eq!(1, sender.merge_scans, "one merge scan at the run head");
    assert_eq!(1, sender.merge_spans, "the two same-flow datagrams merge");
    assert_eq!(2, sender.merge_members);
    assert_eq!(1, sender.gso_fwd_whole, "superframe forwarded whole");
    assert_eq!(3, sender.dev_read_frames, "two plain frames and one superframe");
    assert!(sender.dev_read_size_buckets[0] > 0 || sender.dev_read_size_buckets[1] > 0, "small frames bucketed");
    assert!(sender.send_datagrams >= 2, "merged aggregate and superframe datagrams staged");
    while sim.pop_outbound_frame(node2).is_some() {}
    let receiver = sim.get_node(node2).path_counters();
    assert!(receiver.gso_rx_aggregates >= 1, "receiver accepted the superframe aggregate");
    assert!(receiver.inject_whole + receiver.inject_split >= 1, "aggregate delivered at the write");
    assert!(receiver.dev_write_frames >= 2, "merged datagram and aggregate written to the device");
}

#[test]
fn split_segments_drain_past_iteration_cap() {
    // A device-level split produces segments that exist only in userspace;
    // level-triggered epoll cannot wake for them, so they must all drain
    // within the same device event even when they outnumber the iteration
    // cap. 100 segments against a cap of 64.
    let mut sim = TunSimulator::new();
    let (node1, node2) = connect_pair(&mut sim, true, true, true);
    // Distinct destination ports keep the segments out of the userspace
    // merge so each must drain individually.
    let segments: Vec<Vec<u8>> = (0u16..100).map(|i| udp_packet_port([10, 0, 0, 2], 4000 + i, &i.to_be_bytes())).collect();
    sim.get_node(node1).device().put_inbound_split(segments.clone());
    sim.fire_device_event(node1);
    sim.simulate_all_messages();
    for (i, seg) in segments.iter().enumerate() {
        let written = sim.pop_payload(node2).unwrap_or_else(|| panic!("segment {} missing", i));
        assert_eq!(&written, seg, "segment {} corrupted or reordered", i);
    }
    assert!(sim.pop_payload(node2).is_none(), "extra frame delivered");
}

#[test]
fn udpseg_eligibility_counts_same_peer_runs() {
    // Same-length plain DATA datagrams to one peer form UDP_SEGMENT-eligible
    // runs; a length change or an isolated datagram does not qualify. The
    // ports differ so the userspace merge cannot aggregate them first.
    let mut sim = TunSimulator::new();
    let (node1, node2) = connect_pair(&mut sim, true, true, true);
    // Calibrate the post-encryption wire size of one 100-byte datagram with
    // a single-datagram event: the counters measure staged ciphertext.
    sim.get_node(node1).device().put_inbound(udp_packet_port([10, 0, 0, 2], 5000, &[7u8; 100]));
    sim.fire_device_event(node1);
    sim.simulate_all_messages();
    let wire100 = sim.get_node(node1).path_counters().udpseg_data_bytes;
    assert!(wire100 > 128, "the datagram is on the wire at all");
    let before = sim.get_node(node1).path_counters().udpseg_data_datagrams;
    {
        let d = sim.get_node(node1).device();
        let mut port = 5000u16;
        // run of three 100-byte datagrams
        for _ in 0..3 {
            port += 1;
            d.put_inbound(udp_packet_port([10, 0, 0, 2], port, &[7u8; 100]));
        }
        // isolated 60-byte datagram
        port += 1;
        d.put_inbound(udp_packet_port([10, 0, 0, 2], port, &[7u8; 60]));
        // run of two 100-byte datagrams
        for _ in 0..2 {
            port += 1;
            d.put_inbound(udp_packet_port([10, 0, 0, 2], port, &[7u8; 100]));
        }
    }
    sim.fire_device_event(node1);
    sim.simulate_all_messages();
    let sender = sim.get_node(node1).path_counters();
    assert_eq!(before + 6, sender.udpseg_data_datagrams, "all six datagrams counted");
    assert_eq!(5, sender.udpseg_eligible_datagrams, "the isolated one does not qualify");
    assert_eq!(1, sender.udpseg_run_lengths[1], "one run of exactly 3");
    assert_eq!(1, sender.udpseg_run_lengths[0], "one run of exactly 2");
    assert_eq!(0, sender.udpseg_run_lengths[2]);
    assert_eq!(5 * wire100, sender.udpseg_eligible_bytes, "eligible bytes cover both runs");
    while sim.pop_outbound_frame(node2).is_some() {}
}

#[test]
fn udpseg_combining_preserves_wire_order() {
    // Runs mixed with isolated datagrams must reach the receiver in exact
    // original order even though the runs travel as combined segmented
    // sends: UDP_SEGMENT is receiver-transparent, so the mock socket's
    // expansion is what a peer kernel would observe.
    let mut sim = TunSimulator::new();
    let (node1, node2) = connect_pair(&mut sim, true, true, true);
    // Sequence: run of three 100-byte, one isolated 60-byte, run of two
    // 100-byte, one isolated 100-byte that joins nothing because a 60-byte
    // datagram precedes it... keep it simpler: tag every datagram with a
    // sequence byte and verify the receiver sees 0,1,2,3,4,5 in order.
    {
        let d = sim.get_node(node1).device();
        // port, payload size, sequence tag; payload byte at offset 0 is the tag
        for (i, (port, size)) in [(5001u16, 100usize), (5002, 100), (5003, 100), (5004, 60), (5005, 100), (5006, 100)].iter().enumerate() {
            let payload = vec![i as u8; *size];
            d.put_inbound(udp_packet_port([10, 0, 0, 2], *port, &payload));
        }
    }
    sim.fire_device_event(node1);
    sim.simulate_all_messages();
    let mut order = vec![];
    while let Some((meta, frame)) = sim.pop_outbound_frame(node2) {
        assert!(meta.is_none(), "small datagrams are not segmented at the device");
        // UDP payload starts after IPv4 header (20 bytes) + UDP header (8)
        order.push(frame[28]);
    }
    assert_eq!(order, vec![0, 1, 2, 3, 4, 5], "exact original order at the receiver");
    // the combining counters prove the runs actually took the offloaded path
    let sender = sim.get_node(node1).path_counters();
    assert_eq!(2, sender.udpseg_gso_sends, "two runs combined");
    assert_eq!(5, sender.udpseg_gso_segments, "five datagrams carried in them");
}
