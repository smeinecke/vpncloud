// VpnCloud - Peer-to-Peer VPN
// Copyright (C) 2015-2021  Dennis Schwerdel
// This software is licensed under GPL-3 or newer (see LICENSE.md)

use std::{
    collections::{HashMap, VecDeque},
    io::{self, ErrorKind},
    net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket},
    os::unix::io::{AsRawFd, RawFd},
    sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
};

use super::util::{MockTimeSource, MsgBuffer, Time, TimeSource};
use crate::{config::DEFAULT_PORT, port_forwarding::PortForwarding};

pub fn mapped_addr(addr: SocketAddr) -> SocketAddr {
    // HOT PATH
    match addr {
        SocketAddr::V4(addr4) => SocketAddr::new(IpAddr::V6(addr4.ip().to_ipv6_mapped()), addr4.port()),
        _ => addr,
    }
}

/// Returns true for loopback addresses: all of 127.0.0.0/8, ::1, and
/// their IPv4-mapped IPv6 forms.
pub fn is_loopback_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().map(|v4| v4.is_loopback()).unwrap_or(false)
        }
    }
}

/// Sets SO_RCVBUF and SO_SNDBUF on a UDP socket. Returns the effective
/// sizes as reported by the kernel - the kernel doubles the requested
/// value internally and clamps to net.core.rmem_max/wmem_max, so the
/// effective values can differ from the request.
pub fn set_udp_buffer_size(socket: &UdpSocket, size: usize) -> io::Result<(usize, usize)> {
    let val = size.min(libc::c_int::MAX as usize) as libc::c_int;
    for opt in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
        if unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                opt,
                &val as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    let mut out = [0usize; 2];
    for (i, opt) in [libc::SO_RCVBUF, libc::SO_SNDBUF].iter().enumerate() {
        let mut val: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                *opt,
                &mut val as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        out[i] = val.max(0) as usize;
    }
    Ok((out[0], out[1]))
}

pub fn get_ip() -> io::Result<IpAddr> {
    // Prefer IPv4, but fall back for IPv6-only hosts (#309/#33).
    // The UDP connect trick needs no answer from the target, only a route.
    if let Ok(s) = UdpSocket::bind("0.0.0.0:0") {
        if s.connect("8.8.8.8:53").is_ok() {
            if let Ok(addr) = s.local_addr() {
                return Ok(addr.ip());
            }
        }
    }
    let s = UdpSocket::bind("[::]:0")?;
    s.connect("[2001:4860:4860::8888]:53")?;
    Ok(s.local_addr()?.ip())
}

pub trait Socket: AsRawFd + Sized {
    fn listen(addr: &str) -> Result<Self, io::Error>;
    fn receive(&mut self, buffer: &mut MsgBuffer) -> Result<SocketAddr, io::Error>;
    /// Receives up to `buffers.len()` datagrams in one call and returns the
    /// number of datagrams received. The source address of datagram `i` is
    /// stored in `addrs[i]`. The default implementation receives a single
    /// datagram; implementations can override it to batch syscalls.
    fn receive_batch(&mut self, buffers: &mut [MsgBuffer], addrs: &mut [SocketAddr]) -> Result<usize, io::Error> {
        if buffers.is_empty() || addrs.is_empty() {
            return Ok(0);
        }
        addrs[0] = self.receive(&mut buffers[0])?;
        Ok(1)
    }
    /// Sends up to `count` datagrams in one call, where datagram `i` consists
    /// of `messages[i]` addressed to `addrs[i]`, and returns the number of
    /// datagrams sent. The default implementation sends them one by one;
    /// implementations can override it to batch syscalls.
    fn send_batch(&mut self, messages: &[&[u8]], addrs: &[SocketAddr]) -> Result<usize, io::Error> {
        let count = messages.len().min(addrs.len());
        let mut sent = 0;
        for i in 0..count {
            match self.send(messages[i], addrs[i]) {
                Ok(written) if written == messages[i].len() => sent += 1,
                Ok(_) => return Err(io::Error::new(ErrorKind::Other, "Sent out truncated packet")),
                Err(e) => {
                    if sent > 0 {
                        return Ok(sent);
                    }
                    return Err(e);
                }
            }
        }
        Ok(sent)
    }
    /// Sends `segments` to `addr` as consecutive wire datagrams, preferring
    /// a single UDP_SEGMENT-offloaded send where the platform supports it.
    /// The segments must all have the same length. Returns the number of
    /// segments sent; the wire result is identical either way, so callers
    /// only need the count for accounting. The default implementation sends
    /// the segments one by one.
    fn send_segmented(&mut self, segments: &[&[u8]], addr: SocketAddr) -> Result<usize, io::Error> {
        let mut sent = 0;
        for seg in segments {
            match self.send(seg, addr) {
                Ok(written) if written == seg.len() => sent += 1,
                Ok(_) => return Err(io::Error::new(ErrorKind::Other, "Sent out truncated packet")),
                Err(e) => {
                    if sent > 0 {
                        return Ok(sent);
                    }
                    return Err(e);
                }
            }
        }
        Ok(sent)
    }
    fn send(&mut self, data: &[u8], addr: SocketAddr) -> Result<usize, io::Error>;
    fn address(&self) -> Result<SocketAddr, io::Error>;
    fn create_port_forwarding(&self) -> Option<PortForwarding>;
    /// Whether this socket is a direct UDP socket whose datagrams can carry
    /// aggregated payloads; other transports decline by default.
    fn supports_data_gso(&self) -> bool {
        false
    }
    /// Allows IP-level fragmentation of oversized datagrams so aggregates can
    /// leave even though they exceed the path MTU. Called once during setup
    /// when aggregation is possible; failures disable the feature.
    fn enable_fragmentation(&mut self) -> Result<(), io::Error> {
        Ok(())
    }
    /// Returns the latched terminal error of a connection-oriented socket, if
    /// the underlay connection has permanently failed. Datagram sockets always
    /// return `None`: their errors are per-operation and transient.
    fn fatal_error(&self) -> Option<&io::Error> {
        None
    }
}

pub fn parse_listen(addr: &str, default_port: u16) -> SocketAddr {
    if let Some(addr) = addr.strip_prefix("*:") {
        let port = try_fail!(addr.parse::<u16>(), "Invalid port: {}");
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
    } else if let Ok(addr) = addr.parse::<SocketAddr>() {
        addr
    } else if let Ok(port) = addr.parse::<u16>() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
    } else {
        // Accept bare and bracketed IP addresses without port, e.g. "::1"
        // and "[::1]", both of which fail to parse as socket addresses
        let bare = addr.strip_prefix('[').and_then(|a| a.strip_suffix(']')).unwrap_or(addr);
        let ip = try_fail!(bare.parse::<IpAddr>(), "Invalid addr: {}");
        SocketAddr::new(ip, default_port)
    }
}

/// Converts a libc socket address to a `SocketAddr`.
///
/// Safety: the memory must contain a valid socket address of family
/// AF_INET or AF_INET6 as written by the kernel.
#[cfg(target_os = "linux")]
unsafe fn sockaddr_to_socket_addr(addr: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match addr.ss_family as libc::c_int {
        libc::AF_INET6 => {
            let a = &*(addr as *const libc::sockaddr_storage as *const libc::sockaddr_in6);
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(a.sin6_addr.s6_addr)), u16::from_be(a.sin6_port)))
        }
        libc::AF_INET => {
            let a = &*(addr as *const libc::sockaddr_storage as *const libc::sockaddr_in);
            Some(SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr))), u16::from_be(a.sin_port)))
        }
        _ => None,
    }
}

/// Encodes a `SocketAddr` as a libc IPv6 socket address.
///
/// The daemon always binds IPv6 sockets; IPv4 peers are represented as
/// IPv4-mapped IPv6 addresses.
#[cfg(target_os = "linux")]
fn socket_addr_to_sockaddr(addr: SocketAddr) -> libc::sockaddr_in6 {
    let ip = match addr.ip() {
        IpAddr::V4(ip4) => ip4.to_ipv6_mapped(),
        IpAddr::V6(ip6) => ip6,
    };
    libc::sockaddr_in6 {
        sin6_family: libc::AF_INET6 as libc::sa_family_t,
        sin6_port: addr.port().to_be(),
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr { s6_addr: ip.octets() },
        sin6_scope_id: 0,
    }
}

/// Process-wide cache of kernel UDP_SEGMENT support: tri-state unknown,
/// supported, unsupported. Support is a kernel property identical for all
/// sockets, so a global is correct even across rebinds.
#[cfg(target_os = "linux")]
static UDPSEG_SUPPORT: AtomicU8 = AtomicU8::new(0);

#[cfg(target_os = "linux")]
fn udpseg_unsupported() -> bool {
    UDPSEG_SUPPORT.load(Ordering::SeqCst) == 2
}

#[cfg(target_os = "linux")]
fn mark_udpseg_unsupported() {
    UDPSEG_SUPPORT.store(2, Ordering::SeqCst);
}

/// Smallest segment size a combined send has failed on with EMSGSIZE. The
/// kernel rejects UDP_SEGMENT datagrams whose segments would themselves
/// need fragmentation (gso_size plus headers over the path MTU), so
/// oversized runs cannot use the offload at all and skip straight to plain
/// sends once one failure has been seen. The cache is process-wide and
/// therefore pessimistic for peers with larger path MTUs, which only costs
/// the optimization, never correctness.
#[cfg(target_os = "linux")]
static UDPSEG_MIN_FAILED_SEGLEN: AtomicUsize = AtomicUsize::new(usize::MAX);

#[cfg(target_os = "linux")]
fn udpseg_size_doomed(seg_len: usize) -> bool {
    seg_len >= UDPSEG_MIN_FAILED_SEGLEN.load(Ordering::SeqCst)
}

#[cfg(target_os = "linux")]
fn mark_udpseg_size_failed(seg_len: usize) {
    UDPSEG_MIN_FAILED_SEGLEN.fetch_min(seg_len, Ordering::SeqCst);
}

/// Sends one UDP datagram carrying `segments` concatenated, tagged with
/// the UDP_SEGMENT control message so the kernel splits it into one wire
/// datagram per segment. All segments must have the same length and the
/// total must not exceed what the kernel accepts for one datagram.
#[cfg(target_os = "linux")]
fn send_udpseg(fd: RawFd, segments: &[&[u8]], addr: SocketAddr) -> Result<(), io::Error> {
    // UDP_SEGMENT is a stable kernel ABI constant (since 4.18) that the
    // libc crate does not expose for gnu targets.
    const UDP_SEGMENT: libc::c_int = 103;
    debug_assert!(segments.len() >= 2);
    let seg_len = segments[0].len() as u16;
    debug_assert!(segments.iter().all(|s| s.len() == seg_len as usize));
    debug_assert!(segments.len() <= 128);
    let mut name = socket_addr_to_sockaddr(addr);
    let mut iovecs: [libc::iovec; 128] = unsafe { std::mem::zeroed() };
    for (i, seg) in segments.iter().enumerate() {
        iovecs[i] = libc::iovec { iov_base: seg.as_ptr() as *mut libc::c_void, iov_len: seg.len() };
    }
    // usize storage so the cmsghdr writes are properly aligned; 64 bytes
    // comfortably cover the header plus the u16 payload.
    let mut control = [0usize; 8];
    let control_len = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u16>() as _) } as usize;
    debug_assert!(control_len <= std::mem::size_of_val(&control));
    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_name = &mut name as *mut libc::sockaddr_in6 as *mut libc::c_void;
    hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    hdr.msg_iov = iovecs.as_mut_ptr();
    hdr.msg_iovlen = segments.len();
    hdr.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    hdr.msg_controllen = control_len;
    // Safety: the control buffer is large enough for one cmsg header plus
    // the u16 payload per CMSG_SPACE, and the header/data pointers stay
    // within it. The iovecs point at the caller's segments which outlive
    // the syscall.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&hdr);
        (*cmsg).cmsg_level = libc::SOL_UDP;
        (*cmsg).cmsg_type = UDP_SEGMENT;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u16>() as _) as usize;
        std::ptr::write(libc::CMSG_DATA(cmsg) as *mut u16, seg_len);
    }
    let ret = loop {
        let ret = unsafe { libc::sendmsg(fd, &hdr, 0) };
        if ret >= 0 {
            break ret as usize;
        }
        let err = io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            return Err(err);
        }
    };
    let total: usize = segments.iter().map(|s| s.len()).sum();
    if ret != total {
        return Err(io::Error::new(ErrorKind::Other, "Sent out truncated packet"));
    }
    UDPSEG_SUPPORT.store(1, Ordering::SeqCst);
    Ok(())
}

impl Socket for UdpSocket {
    fn listen(addr: &str) -> Result<Self, io::Error> {
        let addr = mapped_addr(parse_listen(addr, DEFAULT_PORT));
        UdpSocket::bind(addr)
    }

    fn receive(&mut self, buffer: &mut MsgBuffer) -> Result<SocketAddr, io::Error> {
        buffer.clear();
        let (size, addr) = self.recv_from(buffer.buffer())?;
        buffer.set_length(size);
        Ok(addr)
    }

    #[cfg(target_os = "linux")]
    fn receive_batch(&mut self, buffers: &mut [MsgBuffer], addrs: &mut [SocketAddr]) -> Result<usize, io::Error> {
        const MAX_BATCH: usize = 32;
        let count = buffers.len().min(addrs.len()).min(MAX_BATCH);
        if count == 0 {
            return Ok(0);
        }
        // Safety: all raw parts are confined to this function. The iovec
        // array outlives the syscall, the msghdr entries point at stable
        // stack memory, and each iovec points at a distinct buffer that
        // outlives the syscall.
        let mut iovecs: [libc::iovec; MAX_BATCH] = unsafe { std::mem::zeroed() };
        let mut msgs: [libc::mmsghdr; MAX_BATCH] = unsafe { std::mem::zeroed() };
        let mut names: [libc::sockaddr_storage; MAX_BATCH] = unsafe { std::mem::zeroed() };
        for i in 0..count {
            let buf = unsafe { &mut *buffers.as_mut_ptr().add(i) };
            buf.clear();
            let data = buf.buffer();
            iovecs[i] = libc::iovec { iov_base: data.as_mut_ptr() as *mut libc::c_void, iov_len: data.len() };
            msgs[i].msg_hdr.msg_name = &mut names[i] as *mut libc::sockaddr_storage as *mut libc::c_void;
            msgs[i].msg_hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msgs[i].msg_hdr.msg_iov = &mut iovecs[i] as *mut libc::iovec;
            msgs[i].msg_hdr.msg_iovlen = 1;
        }
        // MSG_WAITFORONE blocks only until the first datagram is available,
        // additional datagrams are returned without blocking as available.
        let ret = loop {
            let ret = unsafe {
                libc::recvmmsg(self.as_raw_fd(), msgs.as_mut_ptr(), count as _, libc::MSG_WAITFORONE as _, std::ptr::null_mut())
            };
            if ret >= 0 {
                break ret as usize;
            }
            let err = io::Error::last_os_error();
            if err.kind() != ErrorKind::Interrupted {
                return Err(err);
            }
        };
        for i in 0..ret {
            let buf = unsafe { &mut *buffers.as_mut_ptr().add(i) };
            // Clamp to what fits the buffer: the kernel may report the
            // untruncated datagram length for oversized datagrams
            let len = (msgs[i].msg_len as usize).min(iovecs[i].iov_len);
            buf.set_length(len);
            addrs[i] = unsafe { sockaddr_to_socket_addr(&names[i]) }
                .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "Unsupported address family"))?;
        }
        Ok(ret)
    }

    #[cfg(target_os = "linux")]
    fn send_batch(&mut self, messages: &[&[u8]], addrs: &[SocketAddr]) -> Result<usize, io::Error> {
        const MAX_BATCH: usize = 32;
        let count = messages.len().min(addrs.len()).min(MAX_BATCH);
        if count == 0 {
            return Ok(0);
        }
        // Safety: same invariants as in receive_batch; all memory outlives
        // the syscall and the msghdr entries point at stable stack memory.
        let mut iovecs: [libc::iovec; MAX_BATCH] = unsafe { std::mem::zeroed() };
        let mut msgs: [libc::mmsghdr; MAX_BATCH] = unsafe { std::mem::zeroed() };
        let mut names: [libc::sockaddr_in6; MAX_BATCH] = unsafe { std::mem::zeroed() };
        for i in 0..count {
            names[i] = socket_addr_to_sockaddr(addrs[i]);
            iovecs[i] = libc::iovec { iov_base: messages[i].as_ptr() as *mut libc::c_void, iov_len: messages[i].len() };
            msgs[i].msg_hdr.msg_name = &mut names[i] as *mut libc::sockaddr_in6 as *mut libc::c_void;
            msgs[i].msg_hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
            msgs[i].msg_hdr.msg_iov = &mut iovecs[i] as *mut libc::iovec;
            msgs[i].msg_hdr.msg_iovlen = 1;
        }
        let ret = loop {
            let ret = unsafe { libc::sendmmsg(self.as_raw_fd(), msgs.as_mut_ptr(), count as _, 0) };
            if ret >= 0 {
                break ret as usize;
            }
            let err = io::Error::last_os_error();
            if err.kind() != ErrorKind::Interrupted {
                return Err(err);
            }
        };
        Ok(ret)
    }

    /// Combines equal-length segments into as few UDP_SEGMENT-offloaded
    /// sends as possible. Each send covers at most `UDPSEG_MAX_TOTAL` bytes
    /// because the kernel rejects larger datagrams with EMSGSIZE even when
    /// they would be segmented before hitting the wire. Kernels without
    /// UDP_SEGMENT support (pre-4.18) answer with EINVAL or ENOPROTOOPT; the
    /// first such error disables the offload process-wide (it is a kernel
    /// property) and the segments go out as plain datagrams.
    #[cfg(target_os = "linux")]
    fn send_segmented(&mut self, segments: &[&[u8]], addr: SocketAddr) -> Result<usize, io::Error> {
        const UDPSEG_MAX_TOTAL: usize = 65507;
        if segments.is_empty() {
            return Ok(0);
        }
        let seg_len = segments[0].len();
        let mut sent = 0;
        while sent < segments.len() {
            if udpseg_unsupported() || udpseg_size_doomed(seg_len) {
                break;
            }
            let mut total = 0;
            let mut n = 0;
            while sent + n < segments.len() && total + seg_len <= UDPSEG_MAX_TOTAL && n < 128 {
                total += seg_len;
                n += 1;
            }
            if n < 2 {
                break;
            }
            match send_udpseg(self.as_raw_fd(), &segments[sent..sent + n], addr) {
                Ok(()) => sent += n,
                Err(e) => {
                    if matches!(e.raw_os_error(), Some(libc::EINVAL) | Some(libc::ENOPROTOOPT)) {
                        mark_udpseg_unsupported();
                        warn!("UDP_SEGMENT not supported by this kernel, using plain sends: {}", e);
                        break;
                    }
                    if e.raw_os_error() == Some(libc::EMSGSIZE) {
                        // Segments needing fragmentation cannot use the
                        // offload; the remainder leaves as plain datagrams,
                        // which fragment as they always did.
                        mark_udpseg_size_failed(seg_len);
                        break;
                    }
                    if sent > 0 {
                        return Ok(sent);
                    }
                    return Err(e);
                }
            }
        }
        if sent == segments.len() {
            return Ok(sent);
        }
        // Plain sends for the remainder: kernels without the offload and
        // leftover chunks of a single segment both land here.
        while sent < segments.len() {
            match self.send(segments[sent], addr) {
                Ok(written) if written == segments[sent].len() => sent += 1,
                Ok(_) => return Err(io::Error::new(ErrorKind::Other, "Sent out truncated packet")),
                Err(e) => {
                    if sent > 0 {
                        return Ok(sent);
                    }
                    return Err(e);
                }
            }
        }
        Ok(sent)
    }

    fn send(&mut self, data: &[u8], addr: SocketAddr) -> Result<usize, io::Error> {
        self.send_to(data, addr)
    }

    fn address(&self) -> Result<SocketAddr, io::Error> {
        let mut addr = self.local_addr()?;
        if addr.ip().is_unspecified() {
            addr.set_ip(get_ip()?);
        }
        Ok(addr)
    }

    fn create_port_forwarding(&self) -> Option<PortForwarding> {
        PortForwarding::new(self.address().ok()?.port())
    }

    fn supports_data_gso(&self) -> bool {
        true
    }

    /// Sets IP_MTU_DISCOVER and IPV6_MTU_DISCOVER to "don't PMTUD" so a
    /// datagram larger than the path MTU leaves as fragments instead of
    /// failing with EMSGSIZE. Both options are set because the daemon socket
    /// is a mapped IPv6 socket serving both families; previous values are
    /// restored when the second option fails.
    fn enable_fragmentation(&mut self) -> Result<(), io::Error> {
        set_ip_mtu_discover_dont(self.as_raw_fd())
    }
}

#[cfg(target_os = "linux")]
fn set_ip_mtu_discover_dont(fd: RawFd) -> io::Result<()> {
    const V4: (libc::c_int, libc::c_int) = (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER);
    const V6: (libc::c_int, libc::c_int) = (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER);
    // The applicable option depends on the socket family: IPv4 sockets reject
    // IPV6_MTU_DISCOVER with ENOTSUP, so setting both unconditionally would
    // silently disable data GSO on every explicit IPv4 bind. Dual-stack IPv6
    // sockets emit IPv4 for v4-mapped peers and accept both options.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut salen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    if unsafe { libc::getsockname(fd, &mut storage as *mut _ as *mut libc::sockaddr, &mut salen) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let opts: &[(libc::c_int, libc::c_int)] =
        if storage.ss_family as libc::c_int == libc::AF_INET { &[V4] } else { &[V6, V4] };
    let mut prev = [0 as libc::c_int; 2];
    for (i, (level, name)) in opts.iter().enumerate() {
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd,
                *level,
                *name,
                &mut prev[i] as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    let dont = libc::IP_PMTUDISC_DONT as libc::c_int;
    for (i, (level, name)) in opts.iter().enumerate() {
        if unsafe {
            libc::setsockopt(
                fd,
                *level,
                *name,
                &dont as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        } != 0
        {
            let err = io::Error::last_os_error();
            for (level, name, val) in opts[..i].iter().zip(prev.iter()).map(|((l, n), v)| (*l, *n, *v)) {
                unsafe {
                    libc::setsockopt(
                        fd,
                        level,
                        name,
                        &val as *const libc::c_int as *const libc::c_void,
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    )
                };
            }
            return Err(err);
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn set_ip_mtu_discover_dont(_fd: RawFd) -> io::Result<()> {
    Ok(())
}

thread_local! {
    static MOCK_SOCKET_NAT: AtomicBool = AtomicBool::new(false);
}

pub struct MockSocket {
    nat: bool,
    nat_peers: HashMap<SocketAddr, Time>,
    address: SocketAddr,
    outbound: VecDeque<(SocketAddr, Vec<u8>)>,
    inbound: VecDeque<(SocketAddr, Vec<u8>)>,
    gso_capable: bool,
}

impl MockSocket {
    pub fn new(address: SocketAddr) -> Self {
        Self {
            nat: Self::get_nat(),
            nat_peers: HashMap::new(),
            address,
            outbound: VecDeque::with_capacity(10),
            inbound: VecDeque::with_capacity(10),
            gso_capable: true,
        }
    }

    /// Whether the socket reports itself as a GSO-capable UDP transport.
    pub fn set_gso_capable(&mut self, capable: bool) {
        self.gso_capable = capable;
    }

    pub fn set_nat(nat: bool) {
        MOCK_SOCKET_NAT.with(|t| t.store(nat, Ordering::SeqCst))
    }

    /// Changes the socket's local address, simulating a roaming or renumbered
    /// host interface.
    pub fn set_address(&mut self, address: SocketAddr) {
        self.address = address;
    }

    pub fn get_nat() -> bool {
        MOCK_SOCKET_NAT.with(|t| t.load(Ordering::SeqCst))
    }

    pub fn put_inbound(&mut self, from: SocketAddr, data: Vec<u8>) -> bool {
        if !self.nat {
            self.inbound.push_back((from, data));
            return true;
        }
        if let Some(timeout) = self.nat_peers.get(&from) {
            if *timeout >= MockTimeSource::now() {
                self.inbound.push_back((from, data));
                return true;
            }
        }
        warn!("Sender {:?} is filtered out by NAT", from);
        false
    }

    pub fn pop_outbound(&mut self) -> Option<(SocketAddr, Vec<u8>)> {
        self.outbound.pop_front()
    }
}

impl AsRawFd for MockSocket {
    fn as_raw_fd(&self) -> RawFd {
        unimplemented!()
    }
}

impl Socket for MockSocket {
    fn listen(addr: &str) -> Result<Self, io::Error> {
        Ok(Self::new(mapped_addr(parse_listen(addr, DEFAULT_PORT))))
    }

    fn receive(&mut self, buffer: &mut MsgBuffer) -> Result<SocketAddr, io::Error> {
        if let Some((addr, data)) = self.inbound.pop_front() {
            buffer.clear();
            // Truncate like a real kernel socket instead of exceeding the buffer
            let size = data.len().min(buffer.buffer().len());
            buffer.set_length(size);
            buffer.message_mut().copy_from_slice(&data[..size]);
            Ok(addr)
        } else {
            Err(io::Error::new(ErrorKind::Other, "nothing in queue"))
        }
    }

    fn receive_batch(&mut self, buffers: &mut [MsgBuffer], addrs: &mut [SocketAddr]) -> Result<usize, io::Error> {
        let count = buffers.len().min(addrs.len());
        let mut received = 0;
        for i in 0..count {
            match self.receive(&mut buffers[i]) {
                Ok(addr) => {
                    addrs[i] = addr;
                    received += 1;
                }
                Err(_) => break,
            }
        }
        if received == 0 {
            return Err(io::Error::new(ErrorKind::Other, "nothing in queue"));
        }
        Ok(received)
    }

    fn send(&mut self, data: &[u8], addr: SocketAddr) -> Result<usize, io::Error> {
        self.outbound.push_back((addr, data.into()));
        if self.nat {
            self.nat_peers.insert(addr, MockTimeSource::now() + 300);
        }
        Ok(data.len())
    }

    fn address(&self) -> Result<SocketAddr, io::Error> {
        Ok(self.address)
    }

    fn create_port_forwarding(&self) -> Option<PortForwarding> {
        None
    }

    fn supports_data_gso(&self) -> bool {
        self.gso_capable
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_listen_variants() {
        assert_eq!("[::]:3210".parse::<SocketAddr>().unwrap(), parse_listen("3210", 80));
        assert_eq!("[::]:3210".parse::<SocketAddr>().unwrap(), parse_listen("*:3210", 80));
        assert_eq!("1.2.3.4:3210".parse::<SocketAddr>().unwrap(), parse_listen("1.2.3.4:3210", 80));
        assert_eq!("1.2.3.4:80".parse::<SocketAddr>().unwrap(), parse_listen("1.2.3.4", 80));
        assert_eq!("[::1]:3210".parse::<SocketAddr>().unwrap(), parse_listen("[::1]:3210", 80));
        // Bare and bracketed IPv6 addresses without port must not abort
        assert_eq!("[::1]:80".parse::<SocketAddr>().unwrap(), parse_listen("::1", 80));
        assert_eq!("[::1]:80".parse::<SocketAddr>().unwrap(), parse_listen("[::1]", 80));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn receive_batch_udp() {
        use crate::util::MsgBuffer;
        let receiver = std::net::UdpSocket::bind("[::1]:0").unwrap();
        let addr = receiver.local_addr().unwrap();
        let sender = std::net::UdpSocket::bind("[::1]:0").unwrap();
        let sender_addr = sender.local_addr().unwrap();
        // Send more datagrams than the batch size plus some exactly fitting
        for payload in [&b"aaaa"[..], &b"bb"[..], &b"cccccc"[..]] {
            sender.send_to(payload, addr).unwrap();
        }
        let mut receiver = receiver;
        let mut buffers: Vec<MsgBuffer> = (0..4).map(|_| MsgBuffer::new(0)).collect();
        let mut addrs = [SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0); 4];
        let count = Socket::receive_batch(&mut receiver, &mut buffers, &mut addrs).unwrap();
        assert_eq!(count, 3);
        assert_eq!(buffers[0].message(), b"aaaa");
        assert_eq!(buffers[1].message(), b"bb");
        assert_eq!(buffers[2].message(), b"cccccc");
        for i in 0..3 {
            assert_eq!(addrs[i].port(), sender_addr.port());
        }
        // A batch smaller than the queue returns only what fits
        sender.send_to(b"x1", addr).unwrap();
        sender.send_to(b"x2", addr).unwrap();
        let mut small: Vec<MsgBuffer> = (0..1).map(|_| MsgBuffer::new(0)).collect();
        let mut small_addrs = [SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0); 1];
        let count = Socket::receive_batch(&mut receiver, &mut small, &mut small_addrs).unwrap();
        assert_eq!(count, 1);
        assert_eq!(small[0].message(), b"x1");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn send_batch_udp() {
        let receiver = std::net::UdpSocket::bind("[::1]:0").unwrap();
        let recv_addr = receiver.local_addr().unwrap();
        // A wildcard-bound dual-stack socket can also reach IPv4-mapped peers,
        // a socket bound to ::1 specifically cannot
        let mut sender = std::net::UdpSocket::bind("[::]:0").unwrap();
        let messages: Vec<&[u8]> = vec![b"one", b"two22", b"three3333"];
        let addrs = [recv_addr, recv_addr, recv_addr];
        let sent = Socket::send_batch(&mut sender, &messages, &addrs).unwrap();
        assert_eq!(sent, 3);
        receiver.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        let mut buf = [0u8; 64];
        let mut got = vec![];
        for _ in 0..3 {
            let (len, _) = receiver.recv_from(&mut buf).unwrap();
            got.push(buf[..len].to_vec());
        }
        assert!(got.contains(&b"one".to_vec()));
        assert!(got.contains(&b"two22".to_vec()));
        assert!(got.contains(&b"three3333".to_vec()));
        // IPv4-mapped targets must work as well
        let receiver4 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let recv4 = receiver4.local_addr().unwrap();
        let mapped = crate::net::mapped_addr(recv4);
        let sent = Socket::send_batch(&mut sender, &[b"v4test"], &[mapped]).unwrap();
        assert_eq!(sent, 1);
        receiver4.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        let (len, _) = receiver4.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"v4test");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn send_segmented_udp() {
        // Real-kernel verification of the UDP_SEGMENT control message: the
        // receiver must observe the individual segments as ordinary
        // datagrams, byte-exact and in order. Loopback performs software
        // segmentation, so no special hardware is needed.
        let receiver = std::net::UdpSocket::bind("[::1]:0").unwrap();
        let recv_addr = receiver.local_addr().unwrap();
        receiver.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        let mut sender = std::net::UdpSocket::bind("[::]:0").unwrap();
        let segs: Vec<Vec<u8>> = (0..5).map(|i| vec![i as u8; 1400]).collect();
        let refs: Vec<&[u8]> = segs.iter().map(|s| s as &[u8]).collect();
        let sent = Socket::send_segmented(&mut sender, &refs, recv_addr).unwrap();
        assert_eq!(sent, 5);
        let mut buf = [0u8; 2048];
        for i in 0..5 {
            let (len, _) = receiver.recv_from(&mut buf).unwrap();
            assert_eq!(len, 1400);
            assert_eq!(&buf[..len], &segs[i][..], "segment {} byte-exact and in order", i);
        }
        // Chunking: 50 segments of 1400 bytes exceed the 65507 byte
        // single-datagram ceiling, so the implementation must split them
        // into multiple offloaded sends without losing or corrupting any.
        let segs: Vec<Vec<u8>> = (0..50).map(|i| vec![i as u8; 1400]).collect();
        let refs: Vec<&[u8]> = segs.iter().map(|s| s as &[u8]).collect();
        let sent = Socket::send_segmented(&mut sender, &refs, recv_addr).unwrap();
        assert_eq!(sent, 50);
        for i in 0..50 {
            let (len, _) = receiver.recv_from(&mut buf).unwrap();
            assert_eq!(len, 1400);
            assert_eq!(&buf[..len], &segs[i][..], "chunked segment {} intact", i);
        }
        // A single segment falls back to a plain send transparently.
        let one: Vec<&[u8]> = vec![b"single"];
        let sent = Socket::send_segmented(&mut sender, &one, recv_addr).unwrap();
        assert_eq!(sent, 1);
        let (len, _) = receiver.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"single");
    }

    #[test]
    fn loopback_detection() {
        for ip in ["127.0.0.1", "127.0.0.2", "127.255.255.255", "::1", "::ffff:127.0.0.1"] {
            assert!(is_loopback_ip(&ip.parse().unwrap()), "{} should be loopback", ip);
        }
        for ip in ["192.168.0.1", "8.8.8.8", "fd00::1", "::ffff:192.168.0.1", "::"] {
            assert!(!is_loopback_ip(&ip.parse().unwrap()), "{} should not be loopback", ip);
        }
    }

    /// Prints the detected address so namespace runs can check the IPv4
    /// preference, IPv6-only fallback and no-route error cases.
    #[test]
    fn get_ip_probe() {
        match get_ip() {
            Ok(ip) => {
                println!("get_ip -> {}", ip);
                assert!(!ip.is_unspecified());
            }
            Err(e) => println!("get_ip failed: {}", e),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mtu_discover_setup_matches_socket_family() {
        use std::os::unix::io::AsRawFd;
        // IPv4 sockets reject IPV6_MTU_DISCOVER; the setup must apply only the
        // applicable family or data GSO would silently disable on IPv4 binds.
        let v4 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        set_ip_mtu_discover_dont(v4.as_raw_fd()).expect("ipv4 socket setup");
        let v6 = std::net::UdpSocket::bind("[::1]:0").unwrap();
        set_ip_mtu_discover_dont(v6.as_raw_fd()).expect("ipv6 socket setup");
        // The option must actually be in effect, not just accepted.
        let mut val: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    v4.as_raw_fd(),
                    libc::IPPROTO_IP,
                    libc::IP_MTU_DISCOVER,
                    &mut val as *mut libc::c_int as *mut libc::c_void,
                    &mut len,
                )
            },
            0
        );
        assert_eq!(libc::IP_PMTUDISC_DONT as libc::c_int, val);
    }
}

#[cfg(feature = "bench")]
mod bench {
    use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
    use test::Bencher;

    #[bench]
    fn udp_send(b: &mut Bencher) {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let data = [0; 1400];
        let addr = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 1);
        b.iter(|| sock.send_to(&data, &addr).unwrap());
        b.bytes = 1400;
    }
}
