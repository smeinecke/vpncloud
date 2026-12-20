// VpnCloud - Peer-to-Peer VPN
// Copyright (C) 2015-2021  Dennis Schwerdel
// This software is licensed under GPL-3 or newer (see LICENSE.md)

// Virtio GSO metadata carried inside an encrypted `DATA_GSO` message.
//
// A Linux TUN with offload hands us one large TCP/UDP aggregate instead of
// MTU-sized packets. Forwarding that aggregate as a single AEAD message keeps
// the inner bytes unmodified and lets the peer write it back with the same
// virtio header so the kernel segments it. The 10-byte prefix matches the
// little-endian `virtio_net_hdr` fields (no `num_buffers`).

use crate::error::Error;

/// Length of the metadata prefix in front of the inner IP packet.
pub const GSO_META_LEN: usize = 10;

pub const VIRTIO_F_NEEDS_CSUM: u8 = 1;
pub const GSO_TCPV4: u8 = 1;
pub const GSO_TCPV6: u8 = 4;
pub const GSO_UDP_L4: u8 = 5;
pub const GSO_ECN: u8 = 0x80;

/// Largest complete inner IP packet, including its headers, carried in one
/// aggregate. Applies to kernel superframes and merged UDP runs alike.
pub const GSO_MAX_INNER: usize = 16_000;

/// Maximum segments a single aggregate is split into.
pub const GSO_SPLIT_BUFS: usize = 128;
/// Size of each split scratch buffer. Segments larger than this (jumbo GRO)
/// cause the whole aggregate to be dropped.
pub const GSO_SPLIT_BUF_SIZE: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GsoMeta {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
}

impl GsoMeta {
    /// Encodes the 10-byte wire prefix into `dst`.
    pub fn write(self, dst: &mut [u8]) {
        debug_assert!(dst.len() >= GSO_META_LEN);
        dst[0] = self.flags;
        dst[1] = self.gso_type;
        dst[2..4].copy_from_slice(&self.hdr_len.to_le_bytes());
        dst[4..6].copy_from_slice(&self.gso_size.to_le_bytes());
        dst[6..8].copy_from_slice(&self.csum_start.to_le_bytes());
        dst[8..10].copy_from_slice(&self.csum_offset.to_le_bytes());
    }

    /// Decodes the 10-byte wire prefix from `src`.
    pub fn read(src: &[u8]) -> Option<Self> {
        if src.len() < GSO_META_LEN {
            return None;
        }
        Some(Self {
            flags: src[0],
            gso_type: src[1],
            hdr_len: u16::from_le_bytes([src[2], src[3]]),
            gso_size: u16::from_le_bytes([src[4], src[5]]),
            csum_start: u16::from_le_bytes([src[6], src[7]]),
            csum_offset: u16::from_le_bytes([src[8], src[9]]),
        })
    }

    /// TCP/UDP segmentation offload (the ECN bit may be set on top of the type).
    pub fn segmented(self) -> bool {
        let kind = self.gso_type & !GSO_ECN;
        matches!(kind, GSO_TCPV4 | GSO_TCPV6 | GSO_UDP_L4) && self.gso_size > 0
    }

    /// Logical segment count of a frame under this metadata.
    pub fn segments(self, frame_len: usize) -> usize {
        let payload = frame_len.saturating_sub(self.hdr_len as usize);
        if self.gso_size == 0 || payload == 0 {
            return 0;
        }
        payload.div_ceil(self.gso_size as usize)
    }

    /// Bytes the segments would occupy as ordinary packets:
    /// `frame_len + (segments - 1) * hdr_len`.
    pub fn expanded_len(self, frame_len: usize) -> usize {
        let nseg = self.segments(frame_len);
        if nseg == 0 {
            return frame_len;
        }
        frame_len + (nseg - 1) * self.hdr_len as usize
    }

    /// Converts to the kernel's `virtio_net_hdr` codec for device writes.
    /// The kernel header is exactly the 10 wire bytes in native byte order;
    /// on little-endian hosts the layouts coincide.
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    pub fn encode_virtio(self, dst: &mut [u8]) {
        debug_assert!(dst.len() >= tun_rs::VIRTIO_NET_HDR_LEN);
        self.write(dst);
        dst[GSO_META_LEN..tun_rs::VIRTIO_NET_HDR_LEN].fill(0);
    }

    /// Converts the kernel's `virtio_net_hdr` codec into wire metadata.
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    pub fn from_virtio(hdr: tun_rs::VirtioNetHdr) -> Self {
        Self {
            flags: hdr.flags,
            gso_type: hdr.gso_type,
            hdr_len: hdr.hdr_len,
            gso_size: hdr.gso_size,
            csum_start: hdr.csum_start,
            csum_offset: hdr.csum_offset,
        }
    }
}

fn read_u16(data: &[u8]) -> u16 {
    u16::from_be_bytes([data[0], data[1]])
}

/// Folds a 32-bit checksum accumulator into 16 bits without complementing.
fn fold_sum(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// The folded, uncomplemented pseudo-header sum a `NEEDS_CSUM` aggregate must
/// carry in its checksum field.
fn pseudo_seed(frame: &[u8], is_v6: bool, proto: u8, transport_len: usize) -> u16 {
    let mut sum = 0u32;
    let (src, dst) = if is_v6 { (&frame[8..24], &frame[24..40]) } else { (&frame[12..16], &frame[16..20]) };
    for chunk in src.chunks_exact(2).chain(dst.chunks_exact(2)) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    sum += proto as u32;
    sum += transport_len as u32;
    fold_sum(sum)
}

/// Validates the metadata of a segmented aggregate against the wire subset
/// and returns it with a canonical `hdr_len` derived from the packet.
///
/// The accepted subset is unfragmented IPv4 without options and IPv6 with a
/// direct TCP or UDP next header, matching gso types TCPv4, TCPv6 and UDP_L4.
/// The checksum field must hold the pseudo-header seed. `hdr_len` reported by
/// a local kernel can include first-segment data; wire input must already
/// carry the canonical value.
pub fn check_frame(meta: &GsoMeta, frame: &[u8], wire: bool) -> Result<GsoMeta, Error> {
    if meta.flags != VIRTIO_F_NEEDS_CSUM {
        return Err(Error::Message("GSO frame without NEEDS_CSUM"));
    }
    if meta.gso_size == 0 {
        return Err(Error::Message("GSO frame with zero segment size"));
    }
    let ecn = meta.gso_type & GSO_ECN != 0;
    let base = meta.gso_type & !GSO_ECN;
    if frame.len() < 20 || frame.len() > GSO_MAX_INNER {
        return Err(Error::Message("GSO frame length out of range"));
    }
    let (is_v6, iph, proto_at) = match frame[0] >> 4 {
        4 => {
            let ihl = (frame[0] & 0x0f) as usize * 4;
            if ihl != 20 {
                return Err(Error::Message("GSO frame with IPv4 options"));
            }
            // Reserved flag, MF and fragment offset must be clear
            if frame[6] & 0x3f != 0 || frame[7] != 0 {
                return Err(Error::Message("GSO frame with IPv4 fragmentation"));
            }
            if read_u16(&frame[2..]) as usize != frame.len() {
                return Err(Error::Message("GSO frame with wrong IPv4 length"));
            }
            (false, 20usize, 9usize)
        }
        6 => {
            if frame.len() < 40 {
                return Err(Error::Message("Truncated GSO IPv6 frame"));
            }
            if read_u16(&frame[4..]) as usize + 40 != frame.len() {
                return Err(Error::Message("GSO frame with wrong IPv6 length"));
            }
            (true, 40usize, 6usize)
        }
        _ => return Err(Error::Message("GSO frame with invalid IP version")),
    };
    let proto = frame[proto_at];
    let (expected_csum_offset, transport_is_tcp) = match (base, proto, is_v6) {
        (GSO_TCPV4, 6, false) | (GSO_TCPV6, 6, true) => (16u16, true),
        (GSO_UDP_L4, 17, _) if !ecn => (6u16, false),
        _ => return Err(Error::Message("GSO type does not match packet")),
    };
    if meta.csum_start as usize != iph {
        return Err(Error::Message("GSO checksum start does not match IP header"));
    }
    if meta.csum_offset != expected_csum_offset {
        return Err(Error::Message("GSO checksum offset does not match protocol"));
    }
    let csum_at = iph + meta.csum_offset as usize;
    if csum_at + 2 > frame.len() {
        return Err(Error::Message("GSO checksum field out of bounds"));
    }
    let transport_hdr_len = if transport_is_tcp {
        if frame.len() < iph + 20 {
            return Err(Error::Message("Truncated GSO TCP header"));
        }
        let doff = (frame[iph + 12] >> 4) as usize * 4;
        if !(20..=60).contains(&doff) {
            return Err(Error::Message("GSO frame with invalid TCP data offset"));
        }
        doff
    } else {
        if read_u16(&frame[iph + 4..]) as usize != frame.len() - iph {
            return Err(Error::Message("GSO frame with wrong UDP length"));
        }
        8
    };
    let canonical = (iph + transport_hdr_len) as u16;
    if wire && meta.hdr_len != canonical {
        return Err(Error::Message("GSO wire frame with non-canonical hdr_len"));
    }
    let payload_len = frame.len() - canonical as usize;
    if payload_len <= meta.gso_size as usize {
        return Err(Error::Message("GSO frame holds fewer than two segments"));
    }
    if payload_len.div_ceil(meta.gso_size as usize) > GSO_SPLIT_BUFS {
        return Err(Error::Message("GSO frame exceeds segment limit"));
    }
    if canonical as usize + meta.gso_size as usize > GSO_SPLIT_BUF_SIZE {
        return Err(Error::Message("GSO segment exceeds scratch capacity"));
    }
    let transport_len = frame.len() - iph;
    if read_u16(&frame[csum_at..]) != pseudo_seed(frame, is_v6, proto, transport_len) {
        return Err(Error::Message("GSO frame with invalid checksum seed"));
    }
    Ok(GsoMeta { hdr_len: canonical, ..*meta })
}

/// Bounded scratch for splitting aggregates into ordinary packets, shared by
/// the device fallback paths.
pub struct SplitScratch {
    batch: Vec<Vec<u8>>,
    sizes: Vec<usize>,
}

impl SplitScratch {
    pub fn new() -> Self {
        Self { batch: Vec::new(), sizes: Vec::new() }
    }

    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    pub fn split(&mut self, meta: GsoMeta, frame: &mut [u8]) -> Result<usize, Error> {
        if self.batch.is_empty() {
            self.batch = vec![vec![0u8; GSO_SPLIT_BUF_SIZE]; GSO_SPLIT_BUFS];
            self.sizes = vec![0usize; GSO_SPLIT_BUFS];
        }
        let hdr = tun_rs::VirtioNetHdr {
            flags: meta.flags,
            gso_type: meta.gso_type,
            hdr_len: meta.hdr_len,
            gso_size: meta.gso_size,
            csum_start: meta.csum_start,
            csum_offset: meta.csum_offset,
        };
        let count = tun_rs::DeviceImpl::handle_virtio_read(hdr, frame, &mut self.batch, &mut self.sizes, 0)
            .map_err(|e| Error::DeviceIo("Failed to split GSO aggregate", e))?;
        for i in 0..count {
            crate::payload::fix_ipv4_checksums(&mut self.batch[i][..self.sizes[i]]);
        }
        Ok(count)
    }

    #[cfg(not(all(target_os = "linux", not(target_env = "ohos"))))]
    pub fn split(&mut self, _meta: GsoMeta, _frame: &mut [u8]) -> Result<usize, Error> {
        Err(Error::Device("GSO splitting not supported"))
    }

    /// Iterates the first `count` segments produced by `split`.
    pub fn segments(&self, count: usize) -> impl Iterator<Item = &[u8]> {
        self.batch.iter().zip(self.sizes.iter()).take(count).map(|(buf, size)| &buf[..*size])
    }

    /// Segment `i` produced by `split`.
    pub fn segment(&self, i: usize) -> &[u8] {
        &self.batch[i][..self.sizes[i]]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_v4_frame(gso_size: u16, segments: usize) -> (GsoMeta, Vec<u8>) {
        // IPv4 + TCP header, segments full of 0xaa
        let frame_len = 40 + gso_size as usize * segments;
        let mut frame = vec![0xaau8; frame_len];
        frame[0] = 0x45;
        frame[2..4].copy_from_slice(&(frame_len as u16).to_be_bytes());
        frame[6] = 0x40; // DF
        frame[7] = 0;
        frame[8] = 64;
        frame[9] = 6;
        frame[12..16].copy_from_slice(&[10, 0, 0, 1]);
        frame[16..20].copy_from_slice(&[10, 0, 0, 2]);
        frame[20 + 12] = 0x50; // TCP data offset 20
        let seed = pseudo_seed(&frame, false, 6, frame_len - 20);
        frame[20 + 16..20 + 18].copy_from_slice(&seed.to_be_bytes());
        let meta = GsoMeta {
            flags: VIRTIO_F_NEEDS_CSUM,
            gso_type: GSO_TCPV4,
            hdr_len: 40,
            gso_size,
            csum_start: 20,
            csum_offset: 16,
        };
        (meta, frame)
    }

    #[test]
    fn wire_codec_roundtrip() {
        let meta = GsoMeta {
            flags: VIRTIO_F_NEEDS_CSUM,
            gso_type: GSO_TCPV4 | GSO_ECN,
            hdr_len: 0x28,
            gso_size: 0x05b4,
            csum_start: 0x14,
            csum_offset: 0x10,
        };
        let mut buf = [0u8; GSO_META_LEN];
        meta.write(&mut buf);
        assert_eq!(buf, [1, 0x81, 0x28, 0x00, 0xb4, 0x05, 0x14, 0x00, 0x10, 0x00]);
        assert_eq!(GsoMeta::read(&buf), Some(meta));
        assert!(GsoMeta::read(&buf[..9]).is_none());
    }

    #[test]
    fn check_frame_accepts_valid_tcp_v4() {
        let (meta, frame) = tcp_v4_frame(500, 3);
        let checked = check_frame(&meta, &frame, true).unwrap();
        assert_eq!(checked.hdr_len, 40);
        assert_eq!(checked.segments(frame.len()), 3);
        // ECN is allowed on TCP
        let (mut meta, frame) = tcp_v4_frame(500, 3);
        meta.gso_type |= GSO_ECN;
        assert!(check_frame(&meta, &frame, true).is_ok());
    }

    #[test]
    fn check_frame_normalizes_kernel_hdr_len() {
        let (mut meta, frame) = tcp_v4_frame(500, 3);
        meta.hdr_len = 40 + 500; // kernel may report first-segment length
        assert!(check_frame(&meta, &frame, true).is_err());
        let checked = check_frame(&meta, &frame, false).unwrap();
        assert_eq!(checked.hdr_len, 40);
    }

    #[test]
    fn check_frame_rejects_bad_input() {
        let (meta, frame) = tcp_v4_frame(500, 3);
        // flags must be exactly NEEDS_CSUM
        assert!(check_frame(&GsoMeta { flags: 0, ..meta }, &frame, false).is_err());
        // wrong protocol in packet
        let mut udp_typed = frame.clone();
        udp_typed[9] = 17;
        assert!(check_frame(&meta, &udp_typed, false).is_err());
        // single segment is not an aggregate
        assert!(check_frame(&meta, &frame[..40 + 300], false).is_err());
        // zero gso_size
        assert!(check_frame(&GsoMeta { gso_size: 0, ..meta }, &frame, false).is_err());
        // bad checksum seed
        let mut bad_seed = frame.clone();
        bad_seed[36] ^= 0xff;
        assert!(check_frame(&meta, &bad_seed, false).is_err());
        // too many segments
        let (big_meta, _) = tcp_v4_frame(120, 0);
        let (_, big_frame) = tcp_v4_frame(120, 129);
        assert!(check_frame(&big_meta, &big_frame, false).is_err());
        // ECN on UDP is invalid
        let mut ecn_udp = GsoMeta { gso_type: GSO_UDP_L4 | GSO_ECN, csum_offset: 6, ..meta };
        ecn_udp.csum_offset = 6;
        assert!(check_frame(&ecn_udp, &frame, false).is_err());
        // oversized frame
        let (meta, frame) = tcp_v4_frame(1500, 11);
        assert!(frame.len() > GSO_MAX_INNER);
        assert!(check_frame(&meta, &frame, false).is_err());
    }

    #[test]
    fn check_frame_rejection_matrix() {
        let (meta, frame) = tcp_v4_frame(500, 3);
        // IPv4 options are rejected
        let mut opts = frame.clone();
        opts[0] = 0x46;
        assert!(check_frame(&meta, &opts, false).is_err());
        // fragmented frames are rejected: MF set, then nonzero offset
        let mut mf = frame.clone();
        mf[6] = 0x20;
        assert!(check_frame(&meta, &mf, false).is_err());
        let mut fragoff = frame.clone();
        fragoff[7] = 8;
        assert!(check_frame(&meta, &fragoff, false).is_err());
        // wrong IPv4 total length
        let mut badlen = frame.clone();
        badlen[3] ^= 1;
        assert!(check_frame(&meta, &badlen, false).is_err());
        // truncated below the smallest IP header
        assert!(check_frame(&meta, &frame[..19], false).is_err());
        // invalid IP version
        let mut badver = frame.clone();
        badver[0] = 0x55;
        assert!(check_frame(&meta, &badver, false).is_err());
        // wrong checksum start/offset
        assert!(check_frame(&GsoMeta { csum_start: 0, ..meta }, &frame, false).is_err());
        assert!(check_frame(&GsoMeta { csum_offset: 0, ..meta }, &frame, false).is_err());
        // TCP data offset out of range
        let mut baddoff = frame.clone();
        baddoff[20 + 12] = 0x10;
        assert!(check_frame(&meta, &baddoff, false).is_err());
        // a single segment never forms an aggregate
        let (meta1, frame1) = tcp_v4_frame(500, 1);
        assert!(check_frame(&meta1, &frame1, false).is_err());
        // over the segment count cap
        let (meta_n, frame_n) = tcp_v4_frame(100, GSO_SPLIT_BUFS + 1);
        assert!(check_frame(&meta_n, &frame_n, false).is_err());
    }

    #[test]
    fn check_frame_mutated_never_panics() {
        let (meta, frame) = tcp_v4_frame(500, 3);
        let mut wire = vec![];
        wire.extend_from_slice(&{
            let mut b = [0u8; GSO_META_LEN];
            meta.write(&mut b);
            b
        });
        wire.extend_from_slice(&frame);
        // every truncation
        for len in 0..=wire.len().min(300) {
            if let Some(m) = GsoMeta::read(&wire[..len]) {
                let _ = check_frame(&m, &wire[GSO_META_LEN..len], true);
                let _ = check_frame(&m, &wire[GSO_META_LEN..len], false);
            }
        }
        // every single-byte flip in the first 64 bytes
        for pos in 0..64 {
            for bit in 0..8 {
                let mut mutated = wire.clone();
                mutated[pos] ^= 1 << bit;
                let m = GsoMeta::read(&mutated).unwrap();
                let _ = check_frame(&m, &mutated[GSO_META_LEN..], true);
                let _ = check_frame(&m, &mutated[GSO_META_LEN..], false);
            }
        }
    }
}
