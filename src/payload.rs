// VpnCloud - Peer-to-Peer VPN
// Copyright (C) 2015-2021  Dennis Schwerdel
// This software is licensed under GPL-3 or newer (see LICENSE.md)

use crate::{
    error::Error,
    gso::{GsoMeta, GSO_UDP_L4, VIRTIO_F_NEEDS_CSUM},
    types::Address,
};

pub trait Protocol: Sized {
    fn parse(_: &[u8]) -> Result<(Address, Address), Error>;
}

/// An ethernet frame dissector
///
/// This dissector is able to extract the source and destination addresses of ethernet frames.
///
/// If the ethernet frame contains a VLAN tag, both addresses will be prefixed with that tag,
/// resulting in 8-byte addresses. Additional nested tags will be ignored.
pub struct Frame;

impl Protocol for Frame {
    /// Parses an ethernet frame and extracts the source and destination addresses
    ///
    /// # Errors
    /// This method will fail when the given data is not a valid ethernet frame.
    fn parse(data: &[u8]) -> Result<(Address, Address), Error> {
        // HOT PATH
        if data.len() < 14 {
            return Err(Error::Parse("Frame is too short"));
        }
        let mut src = [0; 16];
        let mut dst = [0; 16];
        dst[..6].copy_from_slice(&data[..6]);
        src[..6].copy_from_slice(&data[6..12]);
        let proto = [data[12], data[13]];
        if proto == [0x81, 0x00] {
            if data.len() < 16 {
                return Err(Error::Parse("Vlan frame is too short"));
            }
            src.copy_within(..6, 2);
            dst.copy_within(..6, 2);
            src[..2].copy_from_slice(&data[14..16]);
            src[0] &= 0x0f; // restrict vlan id to 12 bits
            dst[..2].copy_from_slice(&src[..2]);
            if src[..2] == [0, 0] {
                // treat vlan id 0x000 as untagged
                src.copy_within(2..8, 0);
                dst.copy_within(2..8, 0);
                return Ok((Address { data: src, len: 6 }, Address { data: dst, len: 6 }));
            }
            Ok((Address { data: src, len: 8 }, Address { data: dst, len: 8 }))
        } else {
            Ok((Address { data: src, len: 6 }, Address { data: dst, len: 6 }))
        }
    }
}

#[test]
fn decode_frame_without_vlan() {
    let data = [6, 5, 4, 3, 2, 1, 1, 2, 3, 4, 5, 6, 1, 2, 3, 4, 5, 6, 7, 8];
    let (src, dst) = Frame::parse(&data).unwrap();
    assert_eq!(src, Address { data: [1, 2, 3, 4, 5, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], len: 6 });
    assert_eq!(dst, Address { data: [6, 5, 4, 3, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], len: 6 });
}

#[test]
fn decode_frame_with_vlan() {
    let data = [6, 5, 4, 3, 2, 1, 1, 2, 3, 4, 5, 6, 0x81, 0, 4, 210, 1, 2, 3, 4, 5, 6, 7, 8];
    let (src, dst) = Frame::parse(&data).unwrap();
    assert_eq!(src, Address { data: [4, 210, 1, 2, 3, 4, 5, 6, 0, 0, 0, 0, 0, 0, 0, 0], len: 8 });
    assert_eq!(dst, Address { data: [4, 210, 6, 5, 4, 3, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0], len: 8 });
}

#[test]
fn decode_frame_with_vlan_id_zero() {
    let data = [6, 5, 4, 3, 2, 1, 1, 2, 3, 4, 5, 6, 0x81, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
    let (src, dst) = Frame::parse(&data).unwrap();
    assert_eq!(src, Address { data: [1, 2, 3, 4, 5, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], len: 6 });
    assert_eq!(dst, Address { data: [6, 5, 4, 3, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], len: 6 });
    // priority-tagged frame (PCP/DEI bits set, vlan id 0) is also untagged
    let data = [6, 5, 4, 3, 2, 1, 1, 2, 3, 4, 5, 6, 0x81, 0, 0xe0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
    let (src, dst) = Frame::parse(&data).unwrap();
    assert_eq!(src, Address { data: [1, 2, 3, 4, 5, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], len: 6 });
    assert_eq!(dst, Address { data: [6, 5, 4, 3, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], len: 6 });
}

#[test]
fn decode_invalid_frame() {
    assert!(Frame::parse(&[6, 5, 4, 3, 2, 1, 1, 2, 3, 4, 5, 6, 1, 2, 3, 4, 5, 6, 7, 8]).is_ok());
    // truncated frame
    assert!(Frame::parse(&[]).is_err());
    // truncated vlan frame
    assert!(Frame::parse(&[6, 5, 4, 3, 2, 1, 1, 2, 3, 4, 5, 6, 0x81, 0x00]).is_err());
}

/// An IP packet dissector
///
/// This dissector is able to extract the source and destination ip addresses of ipv4 packets and
/// ipv6 packets.
#[allow(dead_code)]
pub struct Packet;

impl Protocol for Packet {
    /// Parses an ip packet and extracts the source and destination addresses
    ///
    /// # Errors
    /// This method will fail when the given data is not a valid ipv4 and ipv6 packet.
    fn parse(data: &[u8]) -> Result<(Address, Address), Error> {
        // HOT PATH
        if data.is_empty() {
            return Err(Error::Parse("Empty header"));
        }
        let version = data[0] >> 4;
        match version {
            4 => {
                if data.len() < 20 {
                    return Err(Error::Parse("Truncated IPv4 header"));
                }
                let src = Address::read_from_fixed(&data[12..], 4)?;
                let dst = Address::read_from_fixed(&data[16..], 4)?;
                Ok((src, dst))
            }
            6 => {
                if data.len() < 40 {
                    return Err(Error::Parse("Truncated IPv6 header"));
                }
                let src = Address::read_from_fixed(&data[8..], 16)?;
                let dst = Address::read_from_fixed(&data[24..], 16)?;
                Ok((src, dst))
            }
            _ => Err(Error::Parse(
                "Invalid IP protocol version (check that every node uses the same device type: tun vs tap)",
            )),
        }
    }
}

#[test]
fn decode_ipv4_packet() {
    let data = [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 168, 1, 1, 192, 168, 1, 2];
    let (src, dst) = Packet::parse(&data).unwrap();
    assert_eq!(src, Address { data: [192, 168, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], len: 4 });
    assert_eq!(dst, Address { data: [192, 168, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], len: 4 });
}

#[test]
fn decode_ipv6_packet() {
    let data = [
        0x60, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6, 0, 9, 8, 7, 6, 5, 4, 3, 2, 1, 6, 5,
        4, 3, 2, 1,
    ];
    let (src, dst) = Packet::parse(&data).unwrap();
    assert_eq!(src, Address { data: [1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6], len: 16 });
    assert_eq!(dst, Address { data: [0, 9, 8, 7, 6, 5, 4, 3, 2, 1, 6, 5, 4, 3, 2, 1], len: 16 });
}

#[test]
fn decode_invalid_packet() {
    assert!(Packet::parse(&[0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 168, 1, 1, 192, 168, 1, 2]).is_ok());
    assert!(Packet::parse(&[
        0x60, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6, 0, 9, 8, 7, 6, 5, 4, 3, 2, 1, 6, 5,
        4, 3, 2, 1
    ])
    .is_ok());
    // no data
    assert_eq!(Packet::parse(&[]).unwrap_err().to_string(), "Parse error: Empty header");
    // wrong version gets the tun/tap mismatch hint (#34)
    let err = Packet::parse(&[0x20]).unwrap_err().to_string();
    assert!(err.contains("tun vs tap"), "missing hint in: {}", err);
    // truncated ipv4
    assert!(Packet::parse(&[0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 168, 1, 1, 192, 168, 1]).is_err());
    // truncated ipv6
    assert!(Packet::parse(&[
        0x60, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6, 0, 9, 8, 7, 6, 5, 4, 3, 2, 1, 6, 5,
        4, 3, 2
    ])
    .is_err());
}

/// Recomputes the IPv4 header checksum and zeroed L4 checksums in `pkt`.
///
/// Used for packets produced by virtio-net GSO splits, which may carry
/// offloaded (zero) checksum fields. UDP checksum 0 is a legal "disabled"
/// marker and is left alone. Idempotent on valid packets.
pub fn fix_ipv4_checksums(pkt: &mut [u8]) {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return;
    }
    if pkt[10] == 0 && pkt[11] == 0 {
        let ip_sum = internet_checksum(&pkt[..ihl]);
        pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    }
    match pkt[9] {
        1 if pkt.len() >= ihl + 4 && pkt[ihl + 2] == 0 && pkt[ihl + 3] == 0 => fix_icmp_checksum(&mut pkt[ihl..]),
        6 if pkt.len() >= ihl + 18 && pkt[ihl + 16] == 0 && pkt[ihl + 17] == 0 => fix_transport_checksum(pkt, ihl, 16),
        _ => {}
    }
}

fn fix_icmp_checksum(icmp: &mut [u8]) {
    if icmp.len() < 8 {
        return;
    }
    icmp[2] = 0;
    icmp[3] = 0;
    let sum = internet_checksum(icmp);
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
}

fn fix_transport_checksum(pkt: &mut [u8], ihl: usize, check_off: usize) {
    if pkt.len() < ihl + check_off + 2 {
        return;
    }
    pkt[ihl + check_off] = 0;
    pkt[ihl + check_off + 1] = 0;
    let l4_len = pkt.len() - ihl;
    let mut sum = 0u32;
    sum += u16::from_be_bytes([pkt[12], pkt[13]]) as u32;
    sum += u16::from_be_bytes([pkt[14], pkt[15]]) as u32;
    sum += u16::from_be_bytes([pkt[16], pkt[17]]) as u32;
    sum += u16::from_be_bytes([pkt[18], pkt[19]]) as u32;
    sum += pkt[9] as u32;
    sum += l4_len as u32;
    let check = {
        let mut s = sum;
        let l4 = &pkt[ihl..];
        let mut i = 0;
        while i + 1 < l4.len() {
            s += u16::from_be_bytes([l4[i], l4[i + 1]]) as u32;
            i += 2;
        }
        if i < l4.len() {
            s += (l4[i] as u32) << 8;
        }
        fold_checksum(s)
    };
    pkt[ihl + check_off..ihl + check_off + 2].copy_from_slice(&check.to_be_bytes());
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    fold_checksum(sum)
}

fn fold_checksum(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !sum as u16
}

#[test]
fn ipv4_header_checksum_is_recomputed() {
    // Minimal IPv4 header (20 bytes) + ICMP echo (8 bytes)
    let mut pkt = [
        0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 10, 0, 0, 2, 10, 0, 0, 1, 0x08, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x02
    ];
    fix_ipv4_checksums(&mut pkt);
    assert_ne!(&pkt[10..12], &[0, 0]);
    let saved = [pkt[10], pkt[11]];
    pkt[10] = 0;
    pkt[11] = 0;
    assert_eq!(internet_checksum(&pkt[..20]).to_be_bytes(), saved);
    pkt[10..12].copy_from_slice(&saved);
    assert_ne!(&pkt[22..24], &[0, 0]);
    let once = pkt;
    fix_ipv4_checksums(&mut pkt);
    assert_eq!(pkt, once, "checksum fix must be idempotent on valid packets");
}

/// Completes a partial checksum on a packet that carries the
/// `VIRTIO_NET_HDR_F_NEEDS_CSUM` flag (CHECKSUM_PARTIAL).
///
/// `csum_start`/`csum_offset` come from the virtio-net header: the field at
/// `csum_start + csum_offset` holds a partial sum that is folded into the
/// checksum computed over `data[csum_start..]`.
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
pub fn fix_partial_checksum(data: &mut [u8], csum_start: u16, csum_offset: u16) {
    let csum_at = csum_start as usize + csum_offset as usize;
    if csum_start as usize >= data.len() || csum_at + 2 > data.len() {
        return;
    }
    let initial = u16::from_be_bytes([data[csum_at], data[csum_at + 1]]);
    data[csum_at] = 0;
    data[csum_at + 1] = 0;
    let mut sum = initial as u32;
    let payload = &data[csum_start as usize..];
    let mut i = 0;
    while i + 1 < payload.len() {
        sum += u16::from_be_bytes([payload[i], payload[i + 1]]) as u32;
        i += 2;
    }
    if i < payload.len() {
        sum += (payload[i] as u32) << 8;
    }
    let mut check = fold_checksum(sum);
    // UDP has no representation for a computed checksum of zero; transmit the
    // all-ones equivalent. TCP and disabled (zero field) checksums are
    // unchanged.
    let is_udp = match data.first().map(|b| b >> 4) {
        Some(4) => csum_start == 20 && data[9] == 17,
        Some(6) => csum_start == 40 && data[6] == 17,
        _ => false,
    };
    if is_udp && check == 0 {
        check = 0xffff;
    }
    data[csum_at..csum_at + 2].copy_from_slice(&check.to_be_bytes());
}

fn read_u16(data: &[u8]) -> u16 {
    u16::from_be_bytes([data[0], data[1]])
}

/// Folds a 32-bit checksum accumulator to 16 bits without complementing.
fn fold_sum(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

fn sum16(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += read_u16(c) as u32;
    }
    let rem = chunks.remainder();
    if let Some(&b) = rem.first() {
        sum += (b as u32) << 8;
    }
    sum
}

/// Folds the pseudo-header of `pkt` (IPv4/IPv6 + UDP at offset `iph`) plus the
/// transport bytes into the value a finished or seeded UDP checksum field
/// must contain.
fn udp_pseudo_and_transport(pkt: &[u8], iph: usize) -> u32 {
    let is_v6 = pkt[0] >> 4 == 6;
    let (src, dst) = if is_v6 { (&pkt[8..24], &pkt[24..40]) } else { (&pkt[12..16], &pkt[16..20]) };
    let mut sum = sum16(src) + sum16(dst);
    sum += 17; // IPPROTO_UDP
    sum += (pkt.len() - iph) as u32;
    sum + sum16(&pkt[iph..])
}

/// Returns `(header_end, payload_len)` for a mergeable UDP datagram, or `None`
/// when the packet is not a simple unfragmented IPv4/IPv6 UDP datagram with
/// consistent lengths and a non-empty payload.
pub(crate) fn udp_segment(pkt: &[u8]) -> Option<(usize, usize)> {
    match pkt.first().map(|b| b >> 4)? {
        4 => {
            // no options, UDP, not fragmented, consistent lengths
            if pkt.len() < 28 || pkt[0] & 0x0f != 5 || pkt[9] != 17 {
                return None;
            }
            if pkt[6] & 0x3f != 0 || pkt[7] != 0 {
                return None;
            }
            if read_u16(&pkt[2..4]) as usize != pkt.len() || read_u16(&pkt[24..26]) as usize != pkt.len() - 20 {
                return None;
            }
            if pkt.len() <= 28 {
                return None;
            }
            Some((28, pkt.len() - 28))
        }
        6 => {
            if pkt.len() < 48 || pkt[6] != 17 {
                return None;
            }
            if read_u16(&pkt[4..6]) as usize + 40 != pkt.len() || read_u16(&pkt[44..46]) as usize != pkt.len() - 40 {
                return None;
            }
            if pkt.len() <= 48 {
                return None;
            }
            Some((48, pkt.len() - 48))
        }
        _ => None,
    }
}

/// Whether `a` and `b` belong to one UDP flow and can be merged. Both are
/// outputs of `udp_segment` (headers end at `hdr`).
fn udp_same_flow(a: &[u8], b: &[u8], hdr: usize) -> bool {
    if hdr == 48 {
        // IPv6: version+traffic class, flow label, hop limit, addresses, ports
        a[0] == b[0]
            && a[1] >> 4 == b[1] >> 4
            && a[1] & 0x0f == b[1] & 0x0f
            && a[2..4] == b[2..4]
            && a[7] == b[7]
            && a[8..44] == b[8..44]
    } else {
        // IPv4: DSCP/ECN, flags (DF), TTL, addresses, ports
        a[1] == b[1] && a[6] >> 5 == b[6] >> 5 && a[8] == b[8] && a[12..24] == b[12..24]
    }
}

/// Whether the checksum of a mergeable UDP packet is usable: a packet that
/// still carries a `NEEDS_CSUM` partial seed must hold the pseudo-header sum
/// of its own datagram; a completed checksum must verify. Disabled checksums
/// (zero field) are excluded.
fn udp_checksum_ok(pkt: &[u8], iph: usize, partial: Option<(u16, u16)>) -> bool {
    let field = read_u16(&pkt[iph + 6..]);
    if let Some((csum_start, csum_offset)) = partial {
        if csum_start as usize != iph || csum_offset != 6 {
            return false;
        }
        // the seed is the folded pseudo-header sum of this datagram
        let mut sum = 0u32;
        let is_v6 = pkt[0] >> 4 == 6;
        let (src, dst) = if is_v6 { (&pkt[8..24], &pkt[24..40]) } else { (&pkt[12..16], &pkt[16..20]) };
        sum += sum16(src) + sum16(dst) + 17 + (pkt.len() - iph) as u32;
        return field == fold_sum(sum);
    }
    field != 0 && fold_sum(udp_pseudo_and_transport(pkt, iph)) == 0xffff
}

/// How many leading packets form one UDP GSO aggregate, or 0 when fewer than
/// two match. `max_len` is the largest inner IP packet of the aggregate.
///
/// The first packet's payload length becomes `gso_size`: every merged datagram
/// must have a payload at most that long, and a shorter one can only be the
/// tail of the train, matching the kernel rule that a short segment ends
/// segmentation. All members must share the flow (endpoints, DSCP/ECN, IPv4
/// flags, IPv6 traffic class, flow label and TTL/hop-limit) and carry a valid
/// partial seed or completed checksum; disabled checksums are excluded. For
/// IPv4 without DF the IDs must be consecutive so the kernel's sequential IDs
/// on split match the originals. `partials` mirrors `pkts` with the
/// `NEEDS_CSUM` offsets reported by the device (`None` for completed
/// checksums).
pub fn udp_gso_span(pkts: &[&[u8]], partials: &[Option<(u16, u16)>], max_len: usize) -> usize {
    debug_assert_eq!(pkts.len(), partials.len());
    if pkts.len() < 2 || max_len < 28 {
        return 0;
    }
    let Some((hdr, payload)) = udp_segment(pkts[0]) else { return 0 };
    if payload == 0 || payload > u16::MAX as usize {
        return 0;
    }
    let iph = hdr - 8;
    let is_v4 = pkts[0][0] >> 4 == 4;
    let df = is_v4 && pkts[0][6] & 0x40 != 0;
    if !udp_checksum_ok(pkts[0], iph, partials[0]) {
        return 0;
    }
    let mut total = pkts[0].len();
    let mut n = 1usize;
    let mut short = false;
    let mut prev_id = if is_v4 { read_u16(&pkts[0][4..6]) } else { 0 };
    for (pkt, partial) in pkts.iter().zip(partials.iter()).skip(1) {
        let Some((hdr2, payload2)) = udp_segment(pkt) else { break };
        if hdr2 != hdr || !udp_same_flow(pkts[0], pkt, hdr) || short || payload2 > payload {
            break;
        }
        let add = pkt.len() - hdr;
        if add != payload2 || total + add > max_len || n >= crate::gso::GSO_SPLIT_BUFS {
            break;
        }
        if is_v4 && !df {
            let id = read_u16(&pkt[4..6]);
            if id != prev_id.wrapping_add(1) {
                break;
            }
            prev_id = id;
        }
        if !udp_checksum_ok(pkt, iph, *partial) {
            break;
        }
        if payload2 < payload {
            short = true;
        }
        total += add;
        n += 1;
    }
    if n >= 2 {
        n
    } else {
        0
    }
}

/// Rewrites `pkt` as one UDP_L4 aggregate and returns the metadata for it.
///
/// `pkt` holds the first packet with full headers followed by the appended
/// payloads of the other datagrams. `hdr` is the IP+UDP header length and
/// `gso_size` is one segment's UDP payload. The checksum field receives the
/// folded pseudo-header sum with no final inversion - the `CHECKSUM_PARTIAL`
/// value the kernel combines with each segment.
pub fn seal_udp_gso(pkt: &mut [u8], hdr: usize, gso_size: usize) -> Option<GsoMeta> {
    if hdr < 28 || gso_size == 0 || gso_size > u16::MAX as usize || pkt.len() < hdr + gso_size || pkt.len() > 65535 {
        return None;
    }
    let iph = hdr - 8;
    let udp_len = pkt.len() - iph;
    if udp_len > u16::MAX as usize {
        return None;
    }
    let v6 = match pkt[0] >> 4 {
        4 => false,
        6 => true,
        _ => return None,
    };
    pkt[iph + 4..iph + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    let pseudo = if v6 {
        if iph != 40 {
            return None;
        }
        pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        let mut sum = sum16(&pkt[8..24]) + sum16(&pkt[24..40]);
        sum += 17 + udp_len as u32;
        fold_sum(sum)
    } else {
        if iph != 20 || pkt.len() > u16::MAX as usize {
            return None;
        }
        let total = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[10] = 0;
        pkt[11] = 0;
        let ip_sum = internet_checksum(&pkt[..iph]);
        pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        let mut sum = sum16(&pkt[12..16]) + sum16(&pkt[16..20]);
        sum += 17 + udp_len as u32;
        fold_sum(sum)
    };
    pkt[iph + 6..iph + 8].copy_from_slice(&pseudo.to_be_bytes());
    Some(GsoMeta {
        flags: VIRTIO_F_NEEDS_CSUM,
        gso_type: GSO_UDP_L4,
        hdr_len: hdr as u16,
        gso_size: gso_size as u16,
        csum_start: iph as u16,
        csum_offset: 6,
    })
}

#[cfg(test)]
mod gso_tests {
    use super::*;

    fn sum16t(data: &[u8]) -> u32 {
        let mut sum: u32 = data.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]) as u32).sum();
        if data.len() % 2 == 1 {
            sum += (*data.last().unwrap() as u32) << 8;
        }
        sum
    }

    /// A completed IPv4 UDP datagram 10.0.0.1:1234 -> `dst`:4321.
    fn udp_pkt(dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        udp_pkt_id(dst, payload, 0)
    }

    fn udp_pkt_id(dst: [u8; 4], payload: &[u8], id: u16) -> Vec<u8> {
        let len = 28 + payload.len();
        let mut p = vec![0u8; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p[4..6].copy_from_slice(&id.to_be_bytes());
        p[6] = 0x40; // DF
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&dst);
        fix_ipv4_checksums(&mut p);
        p[20..22].copy_from_slice(&1234u16.to_be_bytes());
        p[22..24].copy_from_slice(&4321u16.to_be_bytes());
        p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p[28..].copy_from_slice(payload);
        let sum = sum16t(&p[12..20]) + 17 + (8 + payload.len()) as u32 + sum16t(&p[20..]);
        let csum = !fold_sum(sum);
        p[26..28].copy_from_slice(&(if csum == 0 { 0xffff } else { csum }).to_be_bytes());
        p
    }

    #[test]
    fn udp_gso_span_accepts_same_flow() {
        let p1 = udp_pkt([10, 0, 0, 2], &[0x11; 500]);
        let p2 = udp_pkt([10, 0, 0, 2], &[0x22; 500]);
        let none = [None, None];
        assert_eq!(2, udp_gso_span(&[&p1, &p2], &none, 16000));
    }

    #[test]
    fn udp_gso_span_rejects() {
        let p1 = udp_pkt([10, 0, 0, 2], &[0x11; 500]);
        let p2 = udp_pkt([10, 0, 0, 3], &[0x22; 500]); // different destination
        let tcp = {
            let mut t = udp_pkt([10, 0, 0, 2], &[0x22; 500]);
            t[9] = 6;
            t
        };
        let bad_csum = {
            let mut t = udp_pkt([10, 0, 0, 2], &[0x22; 500]);
            t[26] ^= 0xff;
            t
        };
        let none = [None, None];
        // fewer than two mergeable packets leave nothing to aggregate
        assert_eq!(0, udp_gso_span(&[&p1, &p2], &none, 16000));
        assert_eq!(0, udp_gso_span(&[&p1, &tcp], &none, 16000));
        assert_eq!(0, udp_gso_span(&[&p1, &bad_csum], &none, 16000));
        // a lone packet never aggregates
        assert_eq!(0, udp_gso_span(&[&p1], &[None], 16000));
        // the aggregate must fit the cap
        assert_eq!(0, udp_gso_span(&[&p1, &p1.clone()], &none, 700));
    }

    #[test]
    fn udp_gso_span_short_tail_only_at_end() {
        let p1 = udp_pkt([10, 0, 0, 2], &[0x11; 500]);
        let short = udp_pkt([10, 0, 0, 2], &[0x22; 300]);
        // a shorter datagram may close the train
        assert_eq!(2, udp_gso_span(&[&p1, &short], &[None, None], 16000));
        // but a full datagram after a short one does not join
        let p3 = udp_pkt([10, 0, 0, 2], &[0x33; 500]);
        assert_eq!(2, udp_gso_span(&[&p1, &short, &p3], &[None, None, None], 16000));
        // and a longer datagram breaks the train
        let long = udp_pkt([10, 0, 0, 2], &[0x44; 600]);
        assert_eq!(0, udp_gso_span(&[&short, &long], &[None, None], 16000));
    }

    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    #[test]
    fn udp_merge_seal_split_roundtrip() {
        // sequential IP IDs, as the kernel assigns to segments on split
        let p1 = udp_pkt_id([10, 0, 0, 2], &[0x11; 500], 0);
        let p2 = udp_pkt_id([10, 0, 0, 2], &[0x22; 400], 1);
        let mut agg = p1.clone();
        agg.extend_from_slice(&p2[28..]);
        let meta = seal_udp_gso(&mut agg, 28, 500).expect("seal");
        assert_eq!(meta.gso_type, crate::gso::GSO_UDP_L4);
        assert_eq!(meta.hdr_len, 28);
        assert_eq!(meta.gso_size, 500);
        let checked = crate::gso::check_frame(&meta, &agg, true).expect("wire frame validates");
        let mut scratch = crate::gso::SplitScratch::new();
        let n = scratch.split(checked, &mut agg).expect("split");
        assert_eq!(n, 2);
        assert_eq!(scratch.segment(0), &p1[..]);
        assert_eq!(scratch.segment(1), &p2[..]);
    }
}

#[cfg(test)]
mod partial_seed_tests {
    use super::*;

    fn sum16t(data: &[u8]) -> u32 {
        let mut sum: u32 = data.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]) as u32).sum();
        if data.len() % 2 == 1 {
            sum += (*data.last().unwrap() as u32) << 8;
        }
        sum
    }

    /// A UDP datagram carrying a NEEDS_CSUM pseudo-header seed, as the kernel
    /// reports it, plus the same datagram with the completed checksum.
    fn seeded_and_completed(payload: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let len = 28 + payload.len();
        let mut p = vec![0u8; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p[6] = 0x40;
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        fix_ipv4_checksums(&mut p);
        p[20..22].copy_from_slice(&1234u16.to_be_bytes());
        p[22..24].copy_from_slice(&4321u16.to_be_bytes());
        p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p[28..].copy_from_slice(payload);
        let seed = fold_sum(sum16t(&p[12..20]) + 17 + (8 + payload.len()) as u32);
        let mut seeded = p.clone();
        seeded[26..28].copy_from_slice(&seed.to_be_bytes());
        let sum = sum16t(&p[12..20]) + 17 + (8 + payload.len()) as u32 + sum16t(&p[20..]);
        let csum = !fold_sum(sum);
        p[26..28].copy_from_slice(&(if csum == 0 { 0xffff } else { csum }).to_be_bytes());
        (seeded, p)
    }

    #[test]
    fn fix_partial_checksum_reconstructs_completed() {
        let (seeded, completed) = seeded_and_completed(&[0x42; 500]);
        let mut fixed = seeded.clone();
        fix_partial_checksum(&mut fixed, 20, 6);
        assert_eq!(completed, fixed);
    }

    #[test]
    fn udp_gso_span_validates_partial_seeds() {
        let (s1, _) = seeded_and_completed(&[0x11; 500]);
        let (s2, _) = seeded_and_completed(&[0x22; 500]);
        let partials = [Some((20u16, 6u16)), Some((20u16, 6u16))];
        assert_eq!(2, udp_gso_span(&[&s1, &s2], &partials, 16000));
        // a corrupted seed must not merge
        let mut bad = s1.clone();
        bad[26] ^= 0xff;
        assert_eq!(0, udp_gso_span(&[&bad, &s2], &partials, 16000));
        // checksum offsets that do not describe UDP must not merge
        let wrong_off = [Some((20u16, 6u16)), Some((0u16, 6u16))];
        assert_eq!(0, udp_gso_span(&[&s1, &s2], &wrong_off, 16000));
    }
}
