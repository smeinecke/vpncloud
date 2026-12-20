// VpnCloud - Peer-to-Peer VPN
// Copyright (C) 2015-2021  Dennis Schwerdel
// This software is licensed under GPL-3 or newer (see LICENSE.md)

use std::{
    collections::HashMap,
    io::{self, Write},
    net::SocketAddr,
    ops::AddAssign,
};

use super::{
    cloud::{Hash, STATS_INTERVAL},
    types::Address,
    util::{addr_nice, Bytes},
};

#[derive(Default)]
pub struct TrafficEntry {
    pub out_bytes_total: u64,
    pub out_packets_total: usize,
    pub out_bytes: u64,
    pub out_packets: usize,
    pub in_bytes_total: u64,
    pub in_packets_total: usize,
    pub in_bytes: u64,
    pub in_packets: usize,
    pub idle_periods: usize,
}

impl AddAssign<&TrafficEntry> for TrafficEntry {
    fn add_assign(&mut self, other: &TrafficEntry) {
        self.out_bytes_total += other.out_bytes_total;
        self.out_packets_total += other.out_packets_total;
        self.out_bytes += other.out_bytes;
        self.out_packets += other.out_packets;
        self.in_bytes_total += other.in_bytes_total;
        self.in_packets_total += other.in_packets_total;
        self.in_bytes += other.in_bytes;
        self.in_packets += other.in_packets;
    }
}

impl TrafficEntry {
    #[inline]
    fn count_out(&mut self, bytes: usize) {
        self.out_packets += 1;
        self.out_bytes += bytes as u64;
    }

    #[inline]
    fn count_in(&mut self, bytes: usize) {
        self.in_packets += 1;
        self.in_bytes += bytes as u64;
    }

    /// Counts the `packets` logical packets of one aggregated frame.
    #[inline]
    fn count_out_n(&mut self, bytes: usize, packets: usize) {
        self.out_packets += packets;
        self.out_bytes += bytes as u64;
    }

    #[inline]
    fn count_in_n(&mut self, bytes: usize, packets: usize) {
        self.in_packets += packets;
        self.in_bytes += bytes as u64;
    }

    fn period(&mut self) {
        self.out_bytes_total += self.out_bytes;
        self.out_packets_total += self.out_packets;
        self.in_bytes_total += self.in_bytes;
        self.in_packets_total += self.in_packets;
        if self.in_packets == 0 && self.out_packets == 0 {
            self.idle_periods += 1;
        } else {
            self.idle_periods = 0;
        }
        self.out_packets = 0;
        self.in_packets = 0;
        self.out_bytes = 0;
        self.in_bytes = 0;
    }
}

/// Cumulative packet-path counters for measurement-driven optimization.
///
/// Unlike the per-period traffic entries these never roll over, so a
/// measurement harness can diff two samples. Kernel tail drops below the
/// tun queue are invisible to userspace; `dev_write_errors` only covers
/// errors the write syscall reports.
#[derive(Default)]
pub struct PathCounters {
    /// Read calls on the device that returned at least one frame.
    pub dev_read_calls: u64,
    /// Frames obtained from the device, plain and segmented.
    pub dev_read_frames: u64,
    /// Logical segments carried in frames read from the device.
    pub dev_read_segments: u64,
    /// Inner frame sizes read from the device: up to 64, 512, 1500, 4500,
    /// 9000 bytes and anything beyond.
    pub dev_read_size_buckets: [u64; 6],
    /// Runs of the UDP merge scan over a plain batch.
    pub merge_scans: u64,
    /// Scans that formed a span of at least two datagrams.
    pub merge_spans: u64,
    /// Datagrams carried in merged spans.
    pub merge_members: u64,
    /// Socket receive batch calls that returned at least one datagram.
    pub sock_recv_calls: u64,
    /// Datagrams obtained in batched socket receives.
    pub sock_recv_datagrams: u64,
    /// Staged flush sizes: 1, 2-4, 5-8 and 9 or more datagrams.
    pub send_flush_size_buckets: [u64; 4],
    /// Datagrams handed to the socket in batched flushes.
    pub send_datagrams: u64,
    /// Flushes the socket only partly accepted.
    pub send_short: u64,
    /// Plain DATA datagrams staged, the denominator of the eligibility
    /// fraction.
    pub udpseg_data_datagrams: u64,
    /// Bytes carried in plain DATA datagrams.
    pub udpseg_data_bytes: u64,
    /// Plain DATA datagrams in same-peer equal-length runs of at least two,
    /// the bytes of which UDP_SEGMENT grouping could coalesce.
    pub udpseg_eligible_datagrams: u64,
    /// Bytes carried in eligible datagrams.
    pub udpseg_eligible_bytes: u64,
    /// Run lengths observed: exactly 2, 3, 4, 5 to 8, and 9 or more.
    pub udpseg_run_lengths: [u64; 5],
    /// Combined segmented sends submitted to the socket.
    pub udpseg_gso_sends: u64,
    /// Datagrams carried in combined segmented sends.
    pub udpseg_gso_segments: u64,
    /// Superframes forwarded whole to at least one capable peer.
    pub gso_fwd_whole: u64,
    /// Superframes software-split because at least one destination is legacy.
    pub gso_fwd_split: u64,
    /// Ordinary packets forwarded out of split superframes.
    pub gso_fwd_split_segments: u64,
    /// Aggregates accepted from peers.
    pub gso_rx_aggregates: u64,
    /// Logical segments carried in accepted aggregates.
    pub gso_rx_segments: u64,
    /// Aggregates injected into the device in one write.
    pub inject_whole: u64,
    /// Aggregates delivered through the software split fallback.
    pub inject_split: u64,
    /// Aggregates dropped because the software split failed.
    pub inject_dropped: u64,
    /// Frames written to the device, including split segments.
    pub dev_write_frames: u64,
    /// Device writes the kernel reported as failed.
    pub dev_write_errors: u64,
}

impl PathCounters {
    #[inline]
    pub fn count_dev_read(&mut self, frame_len: usize) {
        // HOT PATH
        self.dev_read_frames += 1;
        let bucket = match frame_len {
            0..=64 => 0,
            65..=512 => 1,
            513..=1500 => 2,
            1501..=4500 => 3,
            4501..=9000 => 4,
            _ => 5,
        };
        self.dev_read_size_buckets[bucket] += 1;
    }

    #[inline]
    pub fn count_send_flush(&mut self, datagrams: usize) {
        self.send_datagrams += datagrams as u64;
        let bucket = match datagrams {
            0 => return,
            1 => 0,
            2..=4 => 1,
            5..=8 => 2,
            _ => 3,
        };
        self.send_flush_size_buckets[bucket] += 1;
    }

    /// Counts one maximal run of consecutive same-peer equal-length plain
    /// DATA datagrams; runs below two are not UDP_SEGMENT material.
    #[inline]
    pub fn count_udpseg_run(&mut self, run_len: usize, len: u64) {
        self.udpseg_data_datagrams += run_len as u64;
        self.udpseg_data_bytes += run_len as u64 * len;
        if run_len < 2 {
            return;
        }
        self.udpseg_eligible_datagrams += run_len as u64;
        self.udpseg_eligible_bytes += run_len as u64 * len;
        let bucket = match run_len {
            2 => 0,
            3 => 1,
            4 => 2,
            5..=8 => 3,
            _ => 4,
        };
        self.udpseg_run_lengths[bucket] += 1;
    }
}

#[derive(Default)]
pub struct TrafficStats {
    peers: HashMap<SocketAddr, TrafficEntry, Hash>,
    payload: HashMap<(Address, Address), TrafficEntry, Hash>,
    pub dropped: TrafficEntry,
    pub path: PathCounters,
}

impl TrafficStats {
    #[inline]
    pub fn count_out_traffic(&mut self, peer: SocketAddr, bytes: usize) {
        // HOT PATH
        self.peers.entry(peer).or_default().count_out(bytes);
    }

    #[inline]
    pub fn count_in_traffic(&mut self, peer: SocketAddr, bytes: usize) {
        // HOT PATH
        self.peers.entry(peer).or_default().count_in(bytes);
    }

    #[inline]
    pub fn count_out_payload(&mut self, remote: Address, local: Address, bytes: usize) {
        // HOT PATH
        self.payload.entry((remote, local)).or_default().count_out(bytes);
    }

    #[inline]
    pub fn count_in_payload(&mut self, remote: Address, local: Address, bytes: usize) {
        // HOT PATH
        self.payload.entry((remote, local)).or_default().count_in(bytes);
    }

    /// Counts one aggregated frame of `packets` logical packets occupying
    /// `bytes` on the inner network.
    #[inline]
    pub fn count_out_payload_n(&mut self, remote: Address, local: Address, bytes: usize, packets: usize) {
        self.payload.entry((remote, local)).or_default().count_out_n(bytes, packets);
    }

    #[inline]
    pub fn count_in_payload_n(&mut self, remote: Address, local: Address, bytes: usize, packets: usize) {
        self.payload.entry((remote, local)).or_default().count_in_n(bytes, packets);
    }

    pub fn count_invalid_protocol(&mut self, bytes: usize) {
        self.dropped.count_in(bytes)
    }

    pub fn count_dropped_payload(&mut self, bytes: usize) {
        self.dropped.count_out(bytes)
    }

    pub fn period(&mut self, cleanup_idle: Option<usize>) {
        for entry in self.peers.values_mut() {
            entry.period();
        }
        for entry in self.payload.values_mut() {
            entry.period();
        }
        self.dropped.period();
        if let Some(periods) = cleanup_idle {
            self.peers.retain(|_, entry| entry.idle_periods < periods);
            self.payload.retain(|_, entry| entry.idle_periods < periods);
        }
    }

    pub fn get_peer_traffic(&self) -> impl Iterator<Item = (&SocketAddr, &TrafficEntry)> {
        self.peers.iter()
    }

    pub fn get_payload_traffic(&self) -> impl Iterator<Item = (&(Address, Address), &TrafficEntry)> {
        self.payload.iter()
    }

    pub fn total_peer_traffic(&self) -> TrafficEntry {
        let mut total = TrafficEntry::default();
        for e in self.peers.values() {
            total += e
        }
        total
    }

    pub fn total_payload_traffic(&self) -> TrafficEntry {
        let mut total = TrafficEntry::default();
        for e in self.payload.values() {
            total += e
        }
        total
    }

    #[inline]
    pub fn write_out<W: Write>(&self, out: &mut W) -> Result<(), io::Error> {
        writeln!(out, "peer_traffic:")?;
        let mut peers: Vec<_> = self.get_peer_traffic().collect();
        peers.sort_unstable_by_key(|(_, data)| (data.out_bytes + data.in_bytes));
        for (addr, data) in peers.iter().rev() {
            writeln!(
                out,
                "  - peer: \"{}\"\n    in: {{ display: \"{}/s\", bytes: {}, packets: {} }}\n    out: {{ display: \"{}/s\", bytes: {}, packets: {} }}",
                addr_nice(**addr),
                Bytes(data.in_bytes / STATS_INTERVAL as u64),
                data.in_bytes,
                data.in_packets,
                Bytes(data.out_bytes / STATS_INTERVAL as u64),
                data.out_bytes,
                data.out_packets
            )?;
        }
        writeln!(out)?;
        writeln!(out, "payload_traffic:")?;
        let mut payload: Vec<_> = self.get_payload_traffic().collect();
        payload.sort_unstable_by_key(|(_, data)| (data.out_bytes + data.in_bytes));
        for ((remote, local), data) in payload.iter().rev() {
            writeln!(
                out,
                "  - addrs: [\"{}\", \"{}\"]\n    in: {{ display: \"{}/s\", bytes: {}, packets: {} }}\n    out: {{ display: \"{}/s\", bytes: {}, packets: {} }}",
                remote,
                local,
                Bytes(data.in_bytes / STATS_INTERVAL as u64),
                data.in_bytes,
                data.in_packets,
                Bytes(data.out_bytes / STATS_INTERVAL as u64),
                data.out_bytes,
                data.out_packets
            )?;
        }
        writeln!(out)?;
        writeln!(
            out,
            "invalid_protocol_traffic: {{ display: \"{}/s\", bytes: {}, packets: {} }}",
            Bytes(self.dropped.in_bytes / STATS_INTERVAL as u64),
            self.dropped.in_bytes,
            self.dropped.in_packets
        )?;
        writeln!(
            out,
            "dropped_payload_traffic: {{ display: \"{}/s\", bytes: {}, packets: {} }}",
            Bytes(self.dropped.out_bytes / STATS_INTERVAL as u64),
            self.dropped.out_bytes,
            self.dropped.out_packets
        )?;
        let p = &self.path;
        writeln!(out)?;
        writeln!(out, "path_counters:")?;
        writeln!(out, "  dev_read: {{ calls: {}, frames: {}, segments: {} }}", p.dev_read_calls, p.dev_read_frames, p.dev_read_segments)?;
        writeln!(
            out,
            "  dev_read_size_buckets: {{ le64: {}, le512: {}, le1500: {}, le4500: {}, le9000: {}, gt9000: {} }}",
            p.dev_read_size_buckets[0],
            p.dev_read_size_buckets[1],
            p.dev_read_size_buckets[2],
            p.dev_read_size_buckets[3],
            p.dev_read_size_buckets[4],
            p.dev_read_size_buckets[5]
        )?;
        writeln!(out, "  merge: {{ scans: {}, spans: {}, members: {} }}", p.merge_scans, p.merge_spans, p.merge_members)?;
        writeln!(
            out,
            "  send_flush_size_buckets: {{ one: {}, two_to_four: {}, five_to_eight: {}, nine_plus: {} }}",
            p.send_flush_size_buckets[0], p.send_flush_size_buckets[1], p.send_flush_size_buckets[2], p.send_flush_size_buckets[3]
        )?;
        writeln!(out, "  sock_recv: {{ calls: {}, datagrams: {} }}", p.sock_recv_calls, p.sock_recv_datagrams)?;
        writeln!(out, "  send: {{ datagrams: {}, short: {} }}", p.send_datagrams, p.send_short)?;
        writeln!(
            out,
            "  udpseg: {{ data_datagrams: {}, data_bytes: {}, eligible_datagrams: {}, eligible_bytes: {}, runs: {{ len2: {}, len3: {}, len4: {}, len5to8: {}, len9plus: {} }}, gso_sends: {}, gso_segments: {} }}",
            p.udpseg_data_datagrams,
            p.udpseg_data_bytes,
            p.udpseg_eligible_datagrams,
            p.udpseg_eligible_bytes,
            p.udpseg_run_lengths[0],
            p.udpseg_run_lengths[1],
            p.udpseg_run_lengths[2],
            p.udpseg_run_lengths[3],
            p.udpseg_run_lengths[4],
            p.udpseg_gso_sends,
            p.udpseg_gso_segments
        )?;
        writeln!(
            out,
            "  gso_forward: {{ whole: {}, split: {}, split_segments: {} }}",
            p.gso_fwd_whole, p.gso_fwd_split, p.gso_fwd_split_segments
        )?;
        writeln!(out, "  gso_receive: {{ aggregates: {}, segments: {} }}", p.gso_rx_aggregates, p.gso_rx_segments)?;
        writeln!(out, "  inject: {{ whole: {}, split: {}, dropped: {} }}", p.inject_whole, p.inject_split, p.inject_dropped)?;
        writeln!(out, "  dev_write: {{ frames: {}, errors: {} }}", p.dev_write_frames, p.dev_write_errors)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Address;
    use std::str::FromStr;

    fn peer(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn address(s: &str) -> Address {
        Address::from_str(s).unwrap()
    }

    #[test]
    fn counts_and_rolls_over_periods() {
        let mut stats = TrafficStats::default();
        let p = peer("1.2.3.4:5");
        stats.count_out_traffic(p, 100);
        stats.count_out_traffic(p, 50);
        stats.count_in_traffic(p, 200);
        stats.period(None);
        let entry = stats.get_peer_traffic().next().unwrap().1;
        // Current period cleared, totals kept
        assert_eq!(0, entry.out_bytes);
        assert_eq!(150, entry.out_bytes_total);
        assert_eq!(2, entry.out_packets_total);
        assert_eq!(200, entry.in_bytes_total);
        assert_eq!(1, entry.in_packets_total);
    }

    #[test]
    fn idle_periods_tracked() {
        let mut stats = TrafficStats::default();
        let p = peer("1.2.3.4:5");
        stats.count_out_traffic(p, 100);
        stats.period(None);
        // No traffic -> idle
        stats.period(None);
        stats.period(None);
        assert_eq!(2, stats.get_peer_traffic().next().unwrap().1.idle_periods);
        // Activity resets the idle count
        stats.count_in_traffic(p, 10);
        stats.period(None);
        assert_eq!(0, stats.get_peer_traffic().next().unwrap().1.idle_periods);
    }

    #[test]
    fn cleanup_idle_evicts() {
        let mut stats = TrafficStats::default();
        let p1 = peer("1.2.3.4:5");
        let p2 = peer("1.2.3.4:6");
        stats.count_out_traffic(p1, 1);
        stats.count_out_traffic(p2, 1);
        stats.period(Some(1));
        stats.period(Some(1));
        // Both idle for 1 period -> evicted
        assert_eq!(0, stats.get_peer_traffic().count());
        // An active entry survives eviction sweeps
        stats.count_out_traffic(p1, 1);
        stats.period(Some(1));
        stats.count_out_traffic(p1, 1);
        stats.period(Some(1));
        assert_eq!(1, stats.get_peer_traffic().count());
    }

    #[test]
    fn payload_and_dropped_counted() {
        let mut stats = TrafficStats::default();
        let (a, b) = (address("10.0.0.1"), address("10.0.0.2"));
        stats.count_out_payload(a, b, 10);
        stats.count_in_payload(a, b, 20);
        stats.count_invalid_protocol(5);
        stats.count_dropped_payload(7);
        let total = stats.total_payload_traffic();
        assert_eq!(10, total.out_bytes);
        assert_eq!(20, total.in_bytes);
        assert_eq!(1, stats.get_payload_traffic().count());
        let mut out = Vec::new();
        stats.write_out(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("peer_traffic:"));
        assert!(text.contains("payload_traffic:"));
        assert!(text.contains("invalid_protocol_traffic:"));
        assert!(text.contains("dropped_payload_traffic:"));
    }
}
