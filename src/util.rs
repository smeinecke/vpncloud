// VpnCloud - Peer-to-Peer VPN
// Copyright (C) 2015-2021  Dennis Schwerdel
// This software is licensed under GPL-3 or newer (see LICENSE.md)

use std::process::Command;
use std::{
    ffi::CString,
    fmt,
    fs::{File, OpenOptions},
    io::{self, Seek, SeekFrom, Write},
    net::{Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket},
    os::unix::io::{AsRawFd, RawFd},
    path::Path,
    sync::atomic::{AtomicIsize, Ordering},
};

use crate::error::Error;

#[cfg(not(target_os = "linux"))]
use time;

use signal::{trap::Trap, Signal};
use smallvec::SmallVec;
use std::time::Instant;

pub type Duration = u32;
pub type Time = i64;

#[derive(Clone)]
pub struct MsgBuffer {
    space_before: usize,
    buffer: [u8; 65535],
    start: usize,
    end: usize,
}

impl MsgBuffer {
    pub fn new(space_before: usize) -> Self {
        Self { buffer: [0; 65535], space_before, start: space_before, end: space_before }
    }

    pub fn get_start(&self) -> usize {
        self.start
    }

    pub fn set_start(&mut self, start: usize) {
        self.start = start
    }

    pub fn prepend_byte(&mut self, byte: u8) {
        self.start -= 1;
        self.buffer[self.start] = byte
    }

    /// Prepends `n` zero bytes to the message. Returns false without changes
    /// when the space before the message is insufficient.
    pub fn prepend_zero(&mut self, n: usize) -> bool {
        if self.start < n {
            return false;
        }
        self.start -= n;
        self.buffer[self.start..self.start + n].fill(0);
        true
    }

    /// Drops the first `n` bytes of the message. Returns false without
    /// changes when the message is shorter.
    pub fn skip(&mut self, n: usize) -> bool {
        if self.len() < n {
            return false;
        }
        self.start += n;
        true
    }

    pub fn take_prefix(&mut self) -> u8 {
        let byte = self.buffer[self.start];
        self.start += 1;
        byte
    }

    pub fn buffer(&mut self) -> &mut [u8] {
        &mut self.buffer[self.start..]
    }

    pub fn message(&self) -> &[u8] {
        &self.buffer[self.start..self.end]
    }

    pub fn take(&mut self) -> Option<&[u8]> {
        if self.start != self.end {
            let end = self.end;
            self.end = self.start;
            Some(&self.buffer[self.start..end])
        } else {
            None
        }
    }

    pub fn message_mut(&mut self) -> &mut [u8] {
        &mut self.buffer[self.start..self.end]
    }

    pub fn set_length(&mut self, length: usize) {
        self.end = self.start + length
    }

    pub fn clone_from(&mut self, other: &[u8]) {
        self.set_length(other.len());
        self.message_mut().clone_from_slice(other);
    }

    pub fn len(&self) -> usize {
        self.end - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    pub fn clear(&mut self) {
        self.set_start(self.space_before);
        self.set_length(0)
    }
}

const HEX_CHARS: &[u8] = b"0123456789abcdef";

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        s.push(HEX_CHARS[(byte >> 4) as usize] as char);
        s.push(HEX_CHARS[(byte & 0xf) as usize] as char);
    }
    s
}

pub fn addr_nice(addr: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6addr) = addr {
        if let Some(ip) = v6addr.ip().to_ipv4() {
            return (ip, addr.port()).into();
        }
    }
    addr
}

pub struct Encoder;

impl Encoder {
    #[inline]
    pub fn read_u16(data: &[u8]) -> u16 {
        (u16::from(data[0]) << 8) | u16::from(data[1])
    }

    #[inline]
    pub fn write_u16(val: u16, data: &mut [u8]) {
        data[0] = ((val >> 8) & 0xff) as u8;
        data[1] = (val & 0xff) as u8;
    }

    #[inline]
    pub fn read_u32(data: &[u8]) -> u32 {
        (u32::from(data[0]) << 24) | (u32::from(data[1]) << 16) | (u32::from(data[2]) << 8) | u32::from(data[3])
    }

    #[inline]
    pub fn write_u32(val: u32, data: &mut [u8]) {
        data[0] = ((val >> 24) & 0xff) as u8;
        data[1] = ((val >> 16) & 0xff) as u8;
        data[2] = ((val >> 8) & 0xff) as u8;
        data[3] = (val & 0xff) as u8;
    }

    #[inline]
    pub fn read_u64(data: &[u8]) -> u64 {
        (u64::from(data[0]) << 56)
            | (u64::from(data[1]) << 48)
            | (u64::from(data[2]) << 40)
            | (u64::from(data[3]) << 32)
            | (u64::from(data[4]) << 24)
            | (u64::from(data[5]) << 16)
            | (u64::from(data[6]) << 8)
            | u64::from(data[7])
    }

    #[inline]
    pub fn write_u64(val: u64, data: &mut [u8]) {
        data[0] = ((val >> 56) & 0xff) as u8;
        data[1] = ((val >> 48) & 0xff) as u8;
        data[2] = ((val >> 40) & 0xff) as u8;
        data[3] = ((val >> 32) & 0xff) as u8;
        data[4] = ((val >> 24) & 0xff) as u8;
        data[5] = ((val >> 16) & 0xff) as u8;
        data[6] = ((val >> 8) & 0xff) as u8;
        data[7] = (val & 0xff) as u8;
    }
}

macro_rules! fail {
    ($format:expr) => ( {
        use std::process;
        error!($format);
        log::logger().flush();
        process::exit(-1);
    } );
    ($format:expr, $( $arg:expr ),+) => ( {
        use std::process;
        error!($format, $( $arg ),+ );
        log::logger().flush();
        process::exit(-1);
    } );
}

macro_rules! try_fail {
    ($val:expr, $format:expr) => ( {
        match $val {
            Ok(val) => val,
            Err(err) => fail!($format, err)
        }
    } );
    ($val:expr, $format:expr, $( $arg:expr ),+) => ( {
        match $val {
            Ok(val) => val,
            Err(err) => fail!($format, $( $arg ),+, err)
        }
    } );
}

/// The daemon child's end of the readiness pipe. `notify()` releases the
/// original parent process to exit successfully. If the child dies or exits
/// before notifying, the parent observes EOF and exits nonzero instead, so
/// startup failures are visible to the caller (and to systemd).
pub struct DaemonNotify {
    fd: RawFd,
}

impl DaemonNotify {
    pub fn notify(mut self) {
        unsafe {
            let byte = 1u8;
            libc::write(self.fd, &byte as *const u8 as *const libc::c_void, 1);
            libc::close(self.fd);
        }
        self.fd = -1;
    }
}

impl Drop for DaemonNotify {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { libc::close(self.fd) };
        }
    }
}

/// Detaches the process: forks, calls setsid in the child, changes the
/// working directory to `/` and redirects stdio to `/dev/null` - the same
/// contract as `libc::daemon(0, 0)` plus a readiness pipe. The original
/// parent blocks until the child calls `DaemonNotify::notify` and then exits
/// zero, so service managers using `Type=forking` only continue once the
/// daemon initialized (and wrote its pid file). If the child dies before
/// notifying, the parent exits nonzero.
pub fn unix_daemonize() -> io::Result<DaemonNotify> {
    let mut pipe = [0i32; 2];
    if unsafe { libc::pipe(pipe.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // CLOEXEC both ends so hook scripts never inherit (and hold) them
    for fd in pipe {
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    match unsafe { libc::fork() } {
        -1 => {
            unsafe {
                libc::close(pipe[0]);
                libc::close(pipe[1]);
            }
            Err(io::Error::last_os_error())
        }
        0 => {
            // Daemon child
            unsafe { libc::close(pipe[0]) };
            if unsafe { libc::setsid() } == -1 {
                std::process::exit(1);
            }
            if unsafe { libc::chdir(b"/\0".as_ptr() as *const libc::c_char) } != 0 {
                std::process::exit(1);
            }
            let nullfd = unsafe { libc::open(b"/dev/null\0".as_ptr() as *const libc::c_char, libc::O_RDWR) };
            if nullfd < 0 {
                std::process::exit(1);
            }
            unsafe {
                libc::dup2(nullfd, 0);
                libc::dup2(nullfd, 1);
                libc::dup2(nullfd, 2);
                if nullfd > 2 {
                    libc::close(nullfd);
                }
            }
            Ok(DaemonNotify { fd: pipe[1] })
        }
        _pid => {
            // Original parent: wait for readiness or failure, then exit.
            unsafe { libc::close(pipe[1]) };
            let mut byte = 0u8;
            let rc = loop {
                let rc = unsafe { libc::read(pipe[0], &mut byte as *mut u8 as *mut libc::c_void, 1) };
                if rc >= 0 {
                    break rc;
                }
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    break -1;
                }
            };
            unsafe { libc::close(pipe[0]) };
            std::process::exit(if rc == 1 { 0 } else { 1 });
        }
    }
}

/// Opens `path` without truncating it and takes an exclusive flock on it,
/// failing if another process holds the lock. The returned `File` must be
/// kept alive for the daemon's lifetime to keep the lock held; it has
/// CLOEXEC set (default for Rust file opens) so hook scripts do not
/// inherit the lock.
pub fn create_pid_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new().write(true).create(true).open(path)?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = io::Error::last_os_error();
        return Err(if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
            io::Error::new(err.kind(), "pid file is locked by a running instance")
        } else {
            err
        });
    }
    Ok(file)
}

/// Truncates a locked pid file and writes the current pid into it.
pub fn write_pid_file(mut file: &File) -> io::Result<()> {
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(format!("{}\n", std::process::id()).as_bytes())
}

/// Changes the owner of an open pid file; `uid_t::MAX`/`gid_t::MAX` leaves
/// the respective owner unchanged (same as passing -1 to `chown`).
pub fn chown_pid_file(file: &File, uid: libc::uid_t, gid: libc::gid_t) -> io::Result<()> {
    if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Resolves a user name or numeric id to a uid.
pub fn resolve_uid(user: &str) -> io::Result<libc::uid_t> {
    if let Ok(id) = user.parse::<libc::uid_t>() {
        return Ok(id);
    }
    let name = CString::new(user).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid user name"))?;
    let pw = unsafe { libc::getpwnam(name.as_ptr()) };
    if pw.is_null() {
        Err(io::Error::new(io::ErrorKind::NotFound, format!("unknown user {}", user)))
    } else {
        Ok(unsafe { (*pw).pw_uid })
    }
}

/// Resolves a group name or numeric id to a gid.
pub fn resolve_gid(group: &str) -> io::Result<libc::gid_t> {
    if let Ok(id) = group.parse::<libc::gid_t>() {
        return Ok(id);
    }
    let name = CString::new(group).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid group name"))?;
    let gr = unsafe { libc::getgrnam(name.as_ptr()) };
    if gr.is_null() {
        Err(io::Error::new(io::ErrorKind::NotFound, format!("unknown group {}", group)))
    } else {
        Ok(unsafe { (*gr).gr_gid })
    }
}

pub fn get_internal_ip() -> io::Result<Ipv4Addr> {
    // Get the internal address (this trick gets the address by opening a UDP connection which
    // does not really open anything but returns the correct address)
    let dummy_sock = UdpSocket::bind("0.0.0.0:0")?;
    dummy_sock.connect("8.8.8.8:53")?;
    match dummy_sock.local_addr()? {
        SocketAddr::V4(addr) => Ok(*addr.ip()),
        addr => Err(io::Error::new(io::ErrorKind::AddrNotAvailable, format!("Not an IPv4 address: {}", addr))),
    }
}

/// Normalizes a peer address for dialing: strips an optional `ws://`/`wss://`
/// scheme (the transport is implicit in the socket type) and appends the
/// default port when missing. The heuristic assumes a single `:` means
/// `host:port` while multiple colons mean unbracketed IPv6 with no port -
/// bracketed IPv6 is only port-less when nothing follows the closing
/// colon (`1.2.3.4:5000`). Unbracketed IPv6 addresses contain multiple colons
/// and never carry a port in this notation.
pub fn normalize_peer_addr(addr: &str, default_port: u16) -> String {
    let addr = addr.strip_prefix("ws://").or_else(|| addr.strip_prefix("wss://")).unwrap_or(addr);
    let has_port = match addr.rfind(']') {
        Some(pos) => addr[pos..].contains(':'),
        None => addr.matches(':').count() == 1,
    };
    if has_port {
        addr.to_string()
    } else {
        format!("{}:{}", addr, default_port)
    }
}

#[allow(unknown_lints, clippy::needless_pass_by_value)]
pub fn resolve<Addr: ToSocketAddrs + fmt::Debug>(addr: Addr) -> Result<SmallVec<[SocketAddr; 4]>, Error> {
    let mut addrs =
        addr.to_socket_addrs().map_err(|_| Error::NameUnresolvable(format!("{:?}", addr)))?.collect::<SmallVec<_>>();
    // Try IPv4 first as it usually is faster
    addrs.sort_by_key(|addr| match *addr {
        SocketAddr::V4(_) => 4,
        SocketAddr::V6(_) => 6,
    });
    // Remove duplicates in addrs (why are there duplicates???)
    addrs.dedup();
    Ok(addrs)
}

#[allow(unused_macros)]
macro_rules! addr {
    ($addr: expr) => {{
        std::net::ToSocketAddrs::to_socket_addrs($addr).unwrap().next().unwrap()
    }};
}

pub struct Bytes(pub u64);

impl fmt::Display for Bytes {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> Result<(), fmt::Error> {
        let mut size = self.0 as f32;
        if size >= 512.0 {
            size /= 1024.0;
        } else {
            return write!(formatter, "{:.0} B", size);
        }
        if size >= 512.0 {
            size /= 1024.0;
        } else {
            return write!(formatter, "{:.1} KiB", size);
        }
        if size >= 512.0 {
            size /= 1024.0;
        } else {
            return write!(formatter, "{:.1} MiB", size);
        }
        if size >= 512.0 {
            size /= 1024.0;
        } else {
            return write!(formatter, "{:.1} GiB", size);
        }
        write!(formatter, "{:.1} TiB", size)
    }
}

pub struct CtrlC {
    dummy_time: Instant,
    trap: Trap,
}

impl CtrlC {
    pub fn new() -> Self {
        Default::default()
    }

    pub fn was_pressed(&self) -> bool {
        self.trap.wait(self.dummy_time).is_some()
    }
}

impl Default for CtrlC {
    fn default() -> Self {
        let dummy_time = Instant::now();
        let trap = Trap::trap(&[Signal::SIGINT, Signal::SIGTERM, Signal::SIGQUIT]);
        Self { dummy_time, trap }
    }
}

pub trait TimeSource: Sync + Copy + Send + 'static {
    fn now() -> Time;
}

#[derive(Clone, Copy)]
pub struct SystemTimeSource;

impl TimeSource for SystemTimeSource {
    #[cfg(target_os = "linux")]
    fn now() -> Time {
        let mut tv = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        unsafe {
            libc::clock_gettime(6, &mut tv);
        }
        tv.tv_sec as Time
    }

    #[cfg(not(target_os = "linux"))]
    fn now() -> Time {
        time::get_time().sec
    }
}

thread_local! {
    static MOCK_TIME: AtomicIsize = AtomicIsize::new(0);
}

#[derive(Clone, Copy)]
pub struct MockTimeSource;

impl MockTimeSource {
    pub fn set_time(time: Time) {
        MOCK_TIME.with(|t| t.store(time as isize, Ordering::SeqCst))
    }
}

impl TimeSource for MockTimeSource {
    fn now() -> Time {
        MOCK_TIME.with(|t| t.load(Ordering::SeqCst) as Time)
    }
}

/// Helper function that multiplies the base62 data in buf[0..buflen] by 16 and adds m to it
fn base62_add_mult_16(buf: &mut [u8], mut buflen: usize, m: u8) -> usize {
    let mut d: usize = m as usize;
    for item in buf.iter_mut().take(buflen) {
        d += *item as usize * 16;
        *item = (d % 62) as u8;
        d /= 62;
    }
    assert!(d < 62);
    if d > 0 {
        buf[buflen] = d as u8;
        buflen += 1;
    }
    buflen
}

const BASE62: [char; 62] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M',
    'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j',
    'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
];

/// Encodes data as base62, preserving leading zero bytes as leading '0'
/// characters (one per zero byte), analogous to base58 encoding.
pub fn to_base62(data: &[u8]) -> String {
    let leading_zeros = data.iter().take_while(|&&b| b == 0).count();
    let l = data.len();
    let mut buf = vec![0; l * 2];
    let mut buflen = 0;
    for b in data {
        buflen = base62_add_mult_16(&mut buf, buflen, b / 16);
        buflen = base62_add_mult_16(&mut buf, buflen, b % 16);
    }
    buf[0..buflen].reverse();
    let mut result = String::with_capacity(buflen + leading_zeros);
    for _ in 0..leading_zeros {
        result.push('0');
    }
    for b in &buf[0..buflen] {
        result.push(BASE62[*b as usize]);
    }
    result
}

/// Decodes base62 data, restoring leading '0' characters as leading zero
/// bytes (one per character), analogous to base58 decoding.
pub fn from_base62(data: &str) -> Result<Vec<u8>, char> {
    let leading_zeros = data.chars().take_while(|&c| c == '0').count();
    let mut buf = Vec::with_capacity(data.len() / 2 + data.len() / 4);
    for c in data.chars() {
        let mut val = match c {
            '0'..='9' => (c as usize) % ('0' as usize),
            'A'..='Z' => ((c as usize) % ('A' as usize)) + 10,
            'a'..='z' => ((c as usize) % ('a' as usize)) + 36,
            _ => return Err(c),
        };
        for item in &mut buf {
            val += *item as usize * 62;
            *item = (val % 256) as u8;
            val /= 256;
        }
        if val > 0 {
            buf.push(val as u8);
        }
    }
    buf.reverse();
    let mut result = Vec::with_capacity(buf.len() + leading_zeros);
    result.extend_from_slice(&vec![0; leading_zeros]);
    result.extend_from_slice(&buf);
    Ok(result)
}

#[derive(Default)]
pub struct StatsdMsg {
    entries: Vec<String>,
    key: Vec<String>,
}

impl StatsdMsg {
    pub fn new() -> Self {
        Default::default()
    }

    pub fn add<T: fmt::Display>(&mut self, key: &str, val: T, type_: &str) -> &mut Self {
        self.entries.push(format!("{}.{}:{}|{}", self.key.join("."), key, val, type_));
        self
    }

    pub fn with_ns<F: FnOnce(&mut Self)>(&mut self, ns: &str, f: F) -> &mut Self {
        self.key.push(ns.to_string());
        f(self);
        self.key.pop();
        self
    }

    pub fn build(&self) -> String {
        self.entries.join("\n")
    }
}

pub fn run_cmd(mut cmd: Command) {
    match cmd.status() {
        Ok(status) => {
            if !status.success() {
                error!("Command returned error: {:?}", status.code())
            }
        }
        Err(e) => error!("Failed to execute command {:?}: {}", cmd, e),
    }
}

#[test]
fn base62() {
    assert_eq!("0", to_base62(&[0]));
    assert_eq!("z", to_base62(&[61]));
    assert_eq!("10", to_base62(&[62]));
    assert_eq!("48", to_base62(&[1, 0]));
    assert_eq!("1Xp7Ke", to_base62(b"Test"));
    assert!(from_base62("").unwrap().is_empty());
    assert_eq!(vec![0], from_base62("0").unwrap());
    assert_eq!(vec![61], from_base62("z").unwrap());
    assert_eq!(vec![62], from_base62("10").unwrap());
    assert_eq!(vec![1, 0], from_base62("48").unwrap());
    assert_eq!(b"Test".to_vec(), from_base62("1Xp7Ke").unwrap());
}

#[test]
fn base62_leading_zeros() {
    // Data with leading zero bytes must round-trip; previously the leading
    // zeros were lost because the data was treated as a bare number.
    assert_eq!("", to_base62(&[]));
    assert_eq!("00", to_base62(&[0, 0]));
    assert_eq!("0z", to_base62(&[0, 61]));
    assert_eq!("001Xp7Ke", to_base62(&[0, 0, b'T', b'e', b's', b't']));
    assert_eq!(vec![0, 0], from_base62("00").unwrap());
    assert_eq!(vec![0, 61], from_base62("0z").unwrap());
    assert_eq!(vec![0, 0, b'T', b'e', b's', b't'], from_base62("001Xp7Ke").unwrap());
    // Round-trip various leading-zero patterns
    for data in &[vec![0u8], vec![0, 5], vec![0, 0, 0, 1, 2, 3], vec![1, 2, 3], vec![0u8; 32]] {
        assert_eq!(*data, from_base62(&to_base62(data)).unwrap());
    }
    // A 32-byte key with a leading zero must keep its length
    let mut key = vec![0u8];
    key.extend_from_slice(&[7u8; 31]);
    let decoded = from_base62(&to_base62(&key)).unwrap();
    assert_eq!(32, decoded.len());
    assert_eq!(key, decoded);
}
