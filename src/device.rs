// VpnCloud - Peer-to-Peer VPN
// Copyright (C) 2015-2021  Dennis Schwerdel
// This software is licensed under GPL-3 or newer (see LICENSE.md)

use std::{
    cmp,
    collections::VecDeque,
    convert::TryInto,
    fmt,
    fs::{self, File},
    io::{self, BufRead, BufReader, Cursor, Error as IoError, Read, Write},
    net::{Ipv4Addr, UdpSocket},
    os::{unix::io::AsRawFd, fd::RawFd},
    str,
    str::FromStr
};

use crate::{
    crypto,
    error::Error,
    gso::{GsoMeta, GSO_MAX_INNER, GSO_SPLIT_BUF_SIZE, GSO_SPLIT_BUFS},
    util::MsgBuffer,
};

static TUNSETIFF: libc::c_ulong = 1074025674;
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
static TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;

/// virtio-net GSO type for unsegmented frames.
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
/// virtio-net flag marking a frame that needs checksum completion (CHECKSUM_PARTIAL).
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;

#[repr(C)]
#[derive(Copy, Clone)]
struct IfReqDataAddr {
    family: libc::sa_family_t,
    port: libc::in_port_t,
    addr: Ipv4Addr,
    _dummy: [u8; 8]
}

#[repr(C)]
union IfReqData {
    flags: libc::c_short,
    value: libc::c_int,
    addr: IfReqDataAddr,
    _dummy: [u8; 24],
}

#[repr(C)]
struct IfReq {
    ifr_name: [u8; libc::IF_NAMESIZE],
    data: IfReqData,
}

impl IfReq {
    fn new(name: &str) -> io::Result<Self> {
        if name.len() >= libc::IF_NAMESIZE {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Interface name too long"));
        }
        let mut ifr_name = [0; libc::IF_NAMESIZE];
        ifr_name[..name.len()].clone_from_slice(name.as_bytes());
        Ok(Self { ifr_name, data: IfReqData { _dummy: [0; 24] } })
    }
}

/// The type of a tun/tap device
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq)]
pub enum Type {
    /// Tun interface: This interface transports IP packets.
    #[serde(rename = "tun")]
    Tun,
    /// Tap interface: This interface transports Ethernet frames.
    #[serde(rename = "tap")]
    Tap,
}

impl fmt::Display for Type {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> Result<(), fmt::Error> {
        match *self {
            Type::Tun => write!(formatter, "tun"),
            Type::Tap => write!(formatter, "tap"),
        }
    }
}

impl FromStr for Type {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Ok(match &text.to_lowercase() as &str {
            "tun" => Self::Tun,
            "tap" => Self::Tap,
            _ => return Err("Unknown device type"),
        })
    }
}

impl clap::ValueEnum for Type {
    fn value_variants<'a>() -> &'a [Self] {
        &[Type::Tun, Type::Tap]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(clap::builder::PossibleValue::new(match self {
            Type::Tun => "tun",
            Type::Tap => "tap",
        }))
    }
}

pub trait Device: AsRawFd {
    /// Returns the type of this device
    fn get_type(&self) -> Type;

    /// Returns the interface name of this device.
    fn ifname(&self) -> &str;

    /// Reads a packet/frame from the device
    ///
    /// This method reads one packet or frame (depending on the device type) into the `buffer`.
    /// The `buffer` must be large enough to hold a packet/frame of maximum size, otherwise the
    /// packet/frame will be split.
    /// The method will block until a packet/frame is ready to be read.
    /// On success, the method will return the starting position and the amount of bytes read into
    /// the buffer.
    ///
    /// # Errors
    /// This method will return an error if the underlying read call fails.
    fn read(&mut self, buffer: &mut MsgBuffer) -> Result<(), Error>;

    /// Writes a packet/frame to the device
    ///
    /// This method writes one packet or frame (depending on the device type) from `data` to the
    /// device. The data starts at the position `start` in the buffer. The buffer should have at
    /// least 4 bytes of space before the start of the packet.
    /// The method will block until the packet/frame has been written.
    ///
    /// # Errors
    /// This method will return an error if the underlying read call fails.
    fn write(&mut self, buffer: &mut MsgBuffer) -> Result<(), Error>;

    /// Fills `buffers` with packets/frames until the device queue is empty or
    /// all buffers are used.
    ///
    /// Returns the number of buffers filled. The default implementation reads a
    /// single packet; implementations may override this to drain the queue.
    ///
    /// # Errors
    /// This method will return an error if the underlying read call fails.
    fn read_batch(&mut self, buffers: &mut [MsgBuffer]) -> Result<usize, Error> {
        if buffers.is_empty() {
            return Ok(0);
        }
        match self.read(&mut buffers[0]) {
            Ok(()) => Ok(1),
            Err(e) => Err(e),
        }
    }

    /// Whether this device reports virtio GSO superframes and accepts them for
    /// writes; only a TUN with negotiated offload does. Defaults decline.
    fn offload_capable(&self) -> bool {
        false
    }

    /// Requests the given kernel GSO size limits (best effort). Devices that
    /// cannot be queried or configured keep their current values.
    fn request_gso_limit(&mut self, _limit: usize) {}

    /// Reads one frame with optional segmentation metadata. Devices without
    /// offload return `Unsupported`; the caller then uses `read_batch`.
    fn read_frame(&mut self, _buffer: &mut MsgBuffer) -> Result<FrameRead, Error> {
        Ok(FrameRead::Unsupported)
    }

    /// Writes one frame with its segmentation metadata. Returns `Unsupported`
    /// when the device cannot take the aggregate; the caller must split and
    /// use `write`.
    fn write_frame(&mut self, _buffer: &mut MsgBuffer, _meta: &GsoMeta) -> Result<FrameWrite, Error> {
        Ok(FrameWrite::Unsupported)
    }

    /// Whether undelivered split segments are still buffered in userspace.
    /// They must drain before the event loop sleeps: epoll is level-triggered
    /// on kernel data and cannot wake for memory the kernel never sees.
    fn split_pending(&self) -> bool {
        false
    }

    fn get_ip(&self) -> Result<Ipv4Addr, Error>;
}

/// Result of reading one frame with segmentation metadata.
#[derive(Debug)]
pub enum FrameRead {
    /// This device never produces segmented frames; use `read_batch`.
    Unsupported,
    /// No frame is available right now.
    Blocked,
    /// One ordinary packet; `Some` carries the `NEEDS_CSUM` offsets when the
    /// checksum still has to be completed (`csum_start`, `csum_offset`).
    Plain(Option<(u16, u16)>),
    /// One segmented frame with normalized wire metadata.
    Gso(GsoMeta),
}

/// Result of writing one frame with segmentation metadata.
#[derive(Debug, PartialEq)]
pub enum FrameWrite {
    /// The device accepted the aggregate.
    Injected,
    /// The device cannot take the aggregate; split and use `write`.
    Unsupported,
}

/// Represents a tun/tap device
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
struct OffloadState {
    /// Scratch packet slots that a GSO superframe is split into.
    batch: Vec<Vec<u8>>,
    /// Segment lengths produced by the split.
    sizes: Vec<usize>,
    /// Index range `next..end` of undelivered split segments; drained before
    /// another frame is read, so both `read_frame` and `read_batch` reuse the
    /// slots without heap copies.
    next: usize,
    end: usize,
    /// Whether TUN_F_USO4/6 were negotiated on top of the TCP offloads.
    uso: bool,
}

#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
impl OffloadState {
    fn new(uso: bool) -> Self {
        // The split slots stay unallocated until the first frame actually
        // needs splitting: valid in-subset superframes are forwarded whole,
        // so on most nodes the 2 MiB pool would never be touched.
        Self { batch: Vec::new(), sizes: Vec::new(), next: 0, end: 0, uso }
    }

    /// Allocates the split slots on first use. The first allocation happens
    /// at most once per daemon and outside the steady state, so the one-time
    /// zeroing cost is acceptable even on slow boards.
    fn ensure_batch(&mut self) {
        if self.batch.is_empty() {
            self.batch = vec![vec![0u8; GSO_SPLIT_BUF_SIZE]; GSO_SPLIT_BUFS];
            self.sizes = vec![0usize; GSO_SPLIT_BUFS];
        }
    }

    /// Whether undelivered split segments are still buffered in userspace.
    /// They must drain before the event loop sleeps: epoll is level-triggered
    /// on kernel data and cannot wake for memory the kernel never sees.
    fn split_pending(&self) -> bool {
        self.next < self.end
    }
}

pub struct TunTapDevice {
    fd: File,
    ifname: String,
    type_: Type,
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    offload_state: Option<OffloadState>,
}

impl TunTapDevice {
    /// Creates a new tun/tap device
    ///
    /// This method creates a new device of the `type_` kind with the name `ifname`.
    ///
    /// The `ifname` must be an interface name not longer than 31 bytes. It can contain the string
    /// `%d` which will be replaced with the next free index number that guarantees that the
    /// interface name will be free. In this case, the `ifname()` method can be used to obtain the
    /// final interface name.
    ///
    /// # Errors
    /// This method will return an error when the underlying system call fails. Common cases are:
    /// - The special device file `/dev/net/tun` does not exist or is not accessible by the current user.
    /// - The interface name is invalid or already in use.
    /// - The current user does not have enough permissions to create tun/tap devices (this requires root permissions).
    /// - The interface name is too long.
    #[allow(clippy::useless_conversion)]
    pub fn new(ifname: &str, type_: Type, path: Option<&str>) -> io::Result<Self> {
        let path = path.unwrap_or_else(|| Self::default_path(type_));
        #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
        {
            return Self::create_linux(ifname, type_, path);
        }
        #[cfg(not(all(target_os = "linux", not(target_env = "ohos"))))]
        {
            let fd = fs::OpenOptions::new().read(true).write(true).open(path)?;
            let flags = match type_ {
                Type::Tun => libc::IFF_TUN | libc::IFF_NO_PI,
                Type::Tap => libc::IFF_TAP | libc::IFF_NO_PI,
            };
            let mut ifreq = IfReq::new(ifname)?;
            ifreq.data.flags = flags as libc::c_short;
            let res = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF.try_into().unwrap(), &mut ifreq) };
            match res {
                0 => {
                    let mut ifname = String::with_capacity(32);
                    let mut cursor = Cursor::new(ifreq.ifr_name);
                    cursor.read_to_string(&mut ifname)?;
                    ifname = ifname.trim_end_matches('\0').to_owned();
                    Ok(Self { fd, ifname, type_ })
                }
                _ => Err(IoError::last_os_error()),
            }
        }
    }

    /// Opens and attaches a tun/tap device, optionally with virtio-net headers.
    ///
    /// Returns the file descriptor, the resolved interface name and whether
    /// `IFF_VNET_HDR` ended up active on this attachment. When `try_vnet` is
    /// true but the kernel rejects the flag, the attach is retried without it.
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    fn open_and_attach(path: &str, ifname: &str, type_: Type, try_vnet: bool) -> io::Result<(File, String, bool)> {
        let fd = fs::OpenOptions::new().read(true).write(true).open(path)?;
        // The event loop drains the device until the queue is empty, which
        // requires a non-blocking descriptor.
        let old = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        if old != -1 {
            unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, old | libc::O_NONBLOCK) };
        }
        let base = match type_ {
            Type::Tun => libc::IFF_TUN | libc::IFF_NO_PI,
            Type::Tap => libc::IFF_TAP | libc::IFF_NO_PI,
        } as libc::c_int;
        let mut ifreq = IfReq::new(ifname)?;
        let mut vnet_hdr = try_vnet;
        loop {
            ifreq.data.flags = (base | if vnet_hdr { libc::IFF_VNET_HDR as libc::c_int } else { 0 }) as libc::c_short;
            let res = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF, &mut ifreq) };
            if res == 0 {
                break;
            }
            let err = IoError::last_os_error();
            if !vnet_hdr {
                return Err(err);
            }
            vnet_hdr = false;
        }
        let mut name = String::with_capacity(32);
        Cursor::new(ifreq.ifr_name).read_to_string(&mut name)?;
        Ok((fd, name.trim_end_matches('\0').to_owned(), vnet_hdr))
    }

    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    fn create_linux(ifname: &str, type_: Type, path: &str) -> io::Result<Self> {
        let (mut fd, mut ifname, mut vnet_hdr) = Self::open_and_attach(path, ifname, type_, type_ == Type::Tun)?;
        let mut offload_state = None;
        if vnet_hdr {
            // TUN_F_CSUM and the TCP offloads are required when IFF_VNET_HDR is
            // set, so a failure here falls back to a plain device. USO needs
            // kernel >= 6.2 and is enabled best-effort on top.
            let tcp_offloads = libc::TUN_F_CSUM | libc::TUN_F_TSO4 | libc::TUN_F_TSO6;
            if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETOFFLOAD, tcp_offloads as libc::c_uint) } == 0 {
                let udp_offloads = tcp_offloads | libc::TUN_F_USO4 | libc::TUN_F_USO6;
                let udp_gso = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETOFFLOAD, udp_offloads as libc::c_uint) == 0 };
                info!("Enabled virtio-net offload on {} (UDP GSO: {})", ifname, udp_gso);
                offload_state = Some(OffloadState::new(udp_gso));
            } else {
                let (fd2, ifname2, _) = Self::open_and_attach(path, &ifname, type_, false)?;
                fd = fd2;
                ifname = ifname2;
                vnet_hdr = false;
            }
        }
        if type_ == Type::Tun && !vnet_hdr {
            // The offload mask is device-wide state; clear it so a persistent
            // device left over from an offload-enabled process cannot feed us
            // superframes we did not ask for.
            unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETOFFLOAD, 0) };
        }
        Ok(Self { fd, ifname, type_, offload_state })
    }

    /// Returns the default device path for a given type
    #[inline]
    pub fn default_path(type_: Type) -> &'static str {
        match type_ {
            Type::Tun | Type::Tap => "/dev/net/tun",
        }
    }

    #[cfg(target_os = "android")]
    #[inline]
    fn correct_data_after_read(&mut self, _buffer: &mut MsgBuffer) {}

    #[cfg(any(
        target_os = "bitrig",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "ios",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    #[inline]
    fn correct_data_after_read(&mut self, buffer: &mut MsgBuffer) {
        if self.type_ == Type::Tun {
            // BSD-based systems add a 4-byte header containing the Ethertype for TUN
            if buffer.len() < 4 {
                buffer.clear();
                return;
            }
            buffer.set_start(buffer.get_start() + 4);
        } else {
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[inline]
    fn correct_data_before_write(&mut self, _buffer: &mut MsgBuffer) {}

    #[cfg(any(
        target_os = "bitrig",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "ios",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    #[inline]
    fn correct_data_before_write(&mut self, buffer: &mut MsgBuffer) {
        if self.type_ == Type::Tun {
            // BSD-based systems add a 4-byte header containing the Ethertype for TUN
            let header = match buffer.message().first().map(|b| b >> 4) {
                // IP version
                Some(4) => [0x00, 0x00, 0x08, 0x00],
                Some(6) => [0x00, 0x00, 0x86, 0xdd],
                _ => {
                    buffer.clear();
                    return;
                }
            };
            if buffer.get_start() < 4 {
                buffer.clear();
                return;
            }
            buffer.set_start(buffer.get_start() - 4);
            buffer.message_mut()[0..4].copy_from_slice(&header);
        }
    }

    pub fn get_overhead(&self) -> usize {
        40 /* for outer IPv6 header, can't be sure to only have IPv4 peers */
        + 8 /* for outer UDP header */
        + crypto::EXTRA_LEN + crypto::TAG_LEN /* crypto overhead */
        + 1 /* message type header */
        + match self.type_ {
            Type::Tap => 14, /* inner ethernet header */
            Type::Tun => 0
        }
    }

    pub fn set_mtu(&self, value: Option<usize>) -> io::Result<()> {
        let value = match value {
            Some(value) => value,
            None => {
                let default_device = get_default_device()?;
                get_device_mtu(&default_device)?.saturating_sub(self.get_overhead())
            }
        };
        info!("Setting MTU {} on device {}", value, self.ifname);
        set_device_mtu(&self.ifname, value)
    }

    pub fn configure(&self, addr: Ipv4Addr, netmask: Ipv4Addr) -> io::Result<()> {
        set_device_addr(&self.ifname, addr)?;
        set_device_netmask(&self.ifname, netmask)?;
        set_device_enabled(&self.ifname, true)
    }

    pub fn get_rp_filter(&self) -> io::Result<u8> {
        Ok(cmp::max(get_rp_filter("all")?, get_rp_filter(&self.ifname)?))
    }

    pub fn fix_rp_filter(&self) -> io::Result<()> {
        if get_rp_filter("all")? > 1 {
            info!("Setting net.ipv4.conf.all.rp_filter=1");
            set_rp_filter("all", 1)?
        }
        if get_rp_filter(&self.ifname)? != 1 {
            info!("Setting net.ipv4.conf.{}.rp_filter=1", self.ifname);
            set_rp_filter(&self.ifname, 1)?
        }
        Ok(())
    }
}

impl Device for TunTapDevice {
    fn get_type(&self) -> Type {
        self.type_
    }

    fn ifname(&self) -> &str {
        &self.ifname
    }

    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    fn read(&mut self, buffer: &mut MsgBuffer) -> Result<(), Error> {
        // Shares the batch path so leftover superframe segments stay ordered.
        match self.read_batch(std::slice::from_mut(buffer)) {
            Ok(0) => Err(Error::DeviceIo("Read error", IoError::from(io::ErrorKind::WouldBlock))),
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        }
    }

    #[cfg(not(all(target_os = "linux", not(target_env = "ohos"))))]
    fn read(&mut self, buffer: &mut MsgBuffer) -> Result<(), Error> {
        buffer.clear();
        let read = self.fd.read(buffer.buffer()).map_err(|e| Error::DeviceIo("Read error", e))?;
        buffer.set_length(read);
        self.correct_data_after_read(buffer);
        Ok(())
    }

    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    fn read_batch(&mut self, buffers: &mut [MsgBuffer]) -> Result<usize, Error> {
        // HOT PATH
        let mut n = 0;
        if self.offload_state.is_none() {
            while n < buffers.len() {
                buffers[n].clear();
                match self.fd.read(buffers[n].buffer()) {
                    Ok(0) => break,
                    Ok(read) => {
                        buffers[n].set_length(read);
                        n += 1;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted => break,
                    Err(e) if n > 0 => {
                        error!("Error reading from device: {}", e);
                        break;
                    }
                    Err(e) => return Err(Error::DeviceIo("Read error", e)),
                }
            }
            return Ok(n);
        }
        let state = self.offload_state.as_mut().unwrap();
        while n < buffers.len() {
            // Drain leftover split segments before reading another superframe
            // so the scratch slots can be reused.
            if state.next < state.end {
                let i = state.next;
                state.next += 1;
                buffers[n].clear();
                buffers[n].clone_from(&state.batch[i][..state.sizes[i]]);
                n += 1;
                continue;
            }
            state.next = 0;
            state.end = 0;
            // Read one virtio-net superframe: the header lands in `hdr_buf`,
            // the frame lands directly in the caller's buffer.
            buffers[n].clear();
            let mut hdr_buf = [0u8; tun_rs::VIRTIO_NET_HDR_LEN];
            let (read, capacity) = {
                let frame_buf = buffers[n].buffer();
                let capacity = tun_rs::VIRTIO_NET_HDR_LEN + frame_buf.len();
                let iov = [
                    libc::iovec { iov_base: hdr_buf.as_mut_ptr().cast(), iov_len: hdr_buf.len() },
                    libc::iovec { iov_base: frame_buf.as_mut_ptr().cast(), iov_len: frame_buf.len() },
                ];
                (unsafe { libc::readv(self.fd.as_raw_fd(), iov.as_ptr(), iov.len() as libc::c_int) }, capacity)
            };
            if read < 0 {
                let e = IoError::last_os_error();
                match e.kind() {
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => break,
                    _ if n > 0 => {
                        error!("Error reading from device: {}", e);
                        break;
                    }
                    _ => return Err(Error::DeviceIo("Read error", e)),
                }
            }
            let read = read as usize;
            if read == 0 {
                // A tun descriptor never signals EOF, but spinning on a
                // zero read would starve the event loop all the same.
                break;
            }
            if read <= tun_rs::VIRTIO_NET_HDR_LEN {
                warn!("Ignoring short virtio-net frame of {} bytes", read);
                continue;
            }
            if read == capacity {
                // Tun reads truncate silently when the buffer is too small, so
                // a completely full buffer is indistinguishable from a chopped
                // superframe. Splitting a truncated frame would produce
                // checksummed but payload-incomplete segments - silent
                // corruption. Drop instead; a frame of exactly this size is
                // practically impossible anyway.
                warn!("Dropping possibly truncated virtio-net frame filling the read buffer");
                continue;
            }
            let frame_len = read - tun_rs::VIRTIO_NET_HDR_LEN;
            let hdr = match tun_rs::VirtioNetHdr::decode(&hdr_buf) {
                Ok(hdr) => hdr,
                Err(e) => {
                    warn!("Ignoring undecodable virtio-net header: {}", e);
                    continue;
                }
            };
            if hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE {
                buffers[n].set_length(frame_len);
                if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
                    crate::payload::fix_partial_checksum(buffers[n].message_mut(), hdr.csum_start, hdr.csum_offset);
                }
                n += 1;
                continue;
            }
            // GSO superframe: split into the scratch buffers and publish the
            // index range; the loop above hands the segments out.
            state.ensure_batch();
            let segments = {
                let frame = &mut buffers[n].buffer()[..frame_len];
                tun_rs::DeviceImpl::handle_virtio_read(hdr, frame, &mut state.batch, &mut state.sizes, 0)
            };
            match segments {
                Ok(count) => {
                    debug!("Split GSO superframe of {} bytes into {} segments", frame_len, count);
                    for i in 0..count {
                        crate::payload::fix_ipv4_checksums(&mut state.batch[i][..state.sizes[i]]);
                    }
                    state.next = 0;
                    state.end = count;
                }
                Err(e) => warn!("Dropping unsplittable GSO superframe: {}", e),
            }
        }
        Ok(n)
    }

    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    fn offload_capable(&self) -> bool {
        self.offload_state.is_some()
    }

    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    fn split_pending(&self) -> bool {
        self.offload_state.as_ref().is_some_and(OffloadState::split_pending)
    }

    /// Reads one frame with its virtio-net metadata: `Plain` for ordinary
    /// packets (with NEEDS_CSUM offsets when checksum completion is pending)
    /// and `Gso` for superframes inside the negotiated wire subset. All other
    /// superframes are split on the spot; their segments drain through the
    /// shared index range before the next read.
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    fn read_frame(&mut self, buffer: &mut MsgBuffer) -> Result<FrameRead, Error> {
        // HOT PATH
        let Some(state) = self.offload_state.as_mut() else { return Ok(FrameRead::Unsupported) };
        loop {
            if state.next < state.end {
                let i = state.next;
                state.next += 1;
                buffer.clear();
                buffer.clone_from(&state.batch[i][..state.sizes[i]]);
                return Ok(FrameRead::Plain(None));
            }
            state.next = 0;
            state.end = 0;
            buffer.clear();
            let mut hdr_buf = [0u8; tun_rs::VIRTIO_NET_HDR_LEN];
            let (read, capacity) = {
                let frame_buf = buffer.buffer();
                let capacity = tun_rs::VIRTIO_NET_HDR_LEN + frame_buf.len();
                let iov = [
                    libc::iovec { iov_base: hdr_buf.as_mut_ptr().cast(), iov_len: hdr_buf.len() },
                    libc::iovec { iov_base: frame_buf.as_mut_ptr().cast(), iov_len: frame_buf.len() },
                ];
                (unsafe { libc::readv(self.fd.as_raw_fd(), iov.as_ptr(), iov.len() as libc::c_int) }, capacity)
            };
            if read < 0 {
                let e = IoError::last_os_error();
                return match e.kind() {
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(FrameRead::Blocked),
                    _ => Err(Error::DeviceIo("Read error", e)),
                };
            }
            let read = read as usize;
            if read == 0 {
                // A tun descriptor never signals EOF, but spinning on a
                // zero read would starve the event loop all the same.
                return Ok(FrameRead::Blocked);
            }
            if read <= tun_rs::VIRTIO_NET_HDR_LEN {
                warn!("Ignoring short virtio-net frame of {} bytes", read);
                continue;
            }
            if read == capacity {
                // Same silent-truncation ambiguity as read_batch.
                warn!("Dropping possibly truncated virtio-net frame filling the read buffer");
                continue;
            }
            let frame_len = read - tun_rs::VIRTIO_NET_HDR_LEN;
            let hdr = match tun_rs::VirtioNetHdr::decode(&hdr_buf) {
                Ok(hdr) => hdr,
                Err(e) => {
                    warn!("Ignoring undecodable virtio-net header: {}", e);
                    continue;
                }
            };
            let meta = GsoMeta::from_virtio(hdr);
            if !meta.segmented() {
                let partial = if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
                    Some((hdr.csum_start, hdr.csum_offset))
                } else {
                    None
                };
                buffer.set_length(frame_len);
                return Ok(FrameRead::Plain(partial));
            }
            if frame_len <= GSO_MAX_INNER {
                match crate::gso::check_frame(&meta, &buffer.buffer()[..frame_len], false) {
                    Ok(meta) => {
                        buffer.set_length(frame_len);
                        return Ok(FrameRead::Gso(meta));
                    }
                    Err(e) => debug!("Kernel GSO frame failed the wire checks, splitting instead: {}", e),
                }
            }
            state.ensure_batch();
            let segments = {
                let frame = &mut buffer.buffer()[..frame_len];
                tun_rs::DeviceImpl::handle_virtio_read(hdr, frame, &mut state.batch, &mut state.sizes, 0)
            };
            match segments {
                Ok(count) if count > 0 => {
                    debug!("Split GSO superframe of {} bytes into {} segments", frame_len, count);
                    for i in 0..count {
                        crate::payload::fix_ipv4_checksums(&mut state.batch[i][..state.sizes[i]]);
                    }
                    state.next = 0;
                    state.end = count;
                }
                Ok(_) | Err(_) => {
                    warn!("Dropping unsplittable GSO superframe of {} bytes", frame_len);
                }
            }
        }
    }

    /// Injects one frame with virtio-net GSO metadata via `writev`; the
    /// metadata and frame are written directly without copying. A queue-full
    /// `WouldBlock` is a tail-drop like `write`; an `EINVAL` rejection of the
    /// offload type reports `Unsupported` so the caller can split and retry.
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    fn write_frame(&mut self, buffer: &mut MsgBuffer, meta: &GsoMeta) -> Result<FrameWrite, Error> {
        let Some(state) = &self.offload_state else { return Ok(FrameWrite::Unsupported) };
        // UDP_L4 frames additionally need TUN_F_USO4/6 negotiated; the caller
        // splits and retries on Unsupported.
        if meta.gso_type & !crate::gso::GSO_ECN == crate::gso::GSO_UDP_L4 && !state.uso {
            return Ok(FrameWrite::Unsupported);
        }
        let mut hdr_buf = [0u8; tun_rs::VIRTIO_NET_HDR_LEN];
        meta.encode_virtio(&mut hdr_buf);
        let msg = buffer.message();
        let iov = [
            libc::iovec { iov_base: hdr_buf.as_ptr() as *mut libc::c_void, iov_len: hdr_buf.len() },
            libc::iovec { iov_base: msg.as_ptr() as *mut libc::c_void, iov_len: msg.len() },
        ];
        match unsafe { libc::writev(self.fd.as_raw_fd(), iov.as_ptr(), iov.len() as libc::c_int) } {
            -1 => {
                let e = IoError::last_os_error();
                match e.kind() {
                    io::ErrorKind::WouldBlock => {
                        debug!("Dropping packet, device queue is full");
                        Ok(FrameWrite::Injected)
                    }
                    // The kernel rejects an unsupported offload type before
                    // consuming data; the caller splits and retries.
                    io::ErrorKind::InvalidInput => Ok(FrameWrite::Unsupported),
                    _ => Err(Error::DeviceIo("Write error", e)),
                }
            }
            w if w as usize != msg.len() + hdr_buf.len() => Err(Error::DeviceIo(
                "Write error",
                IoError::new(io::ErrorKind::WriteZero, "short write to device"),
            )),
            _ => Ok(FrameWrite::Injected),
        }
    }

    /// Requests `gso_max_size`/`gso_ipv4_max_size` on the TUN so the kernel
    /// can produce aggregates up to `limit` bytes. Stricter existing values
    /// are kept; the effective values are verified after setup. Persisted
    /// settings on pre-existing TUN devices remain.
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    fn request_gso_limit(&mut self, limit: usize) {
        if self.type_ != Type::Tun || self.offload_state.is_none() {
            return;
        }
        for key in ["gso_max_size", "gso_ipv4_max_size"] {
            match read_gso_limit(&self.ifname, key) {
                Some(current) if current <= limit => continue,
                _ => (),
            }
            // gso_ipv4_max_size is clamped by gso_max_size
            let target = if key == "gso_ipv4_max_size" {
                read_gso_limit(&self.ifname, "gso_max_size").map_or(limit, |max| limit.min(max))
            } else {
                limit
            };
            match std::process::Command::new("ip")
                .args(["link", "set", "dev", &self.ifname, key, &target.to_string()])
                .status()
            {
                Ok(s) if s.success() => match read_gso_limit(&self.ifname, key) {
                    Some(v) if v == target => info!("Set {}={} on {}", key, target, self.ifname),
                    Some(v) => warn!("Could not set {} on {} to {} (effective {})", key, self.ifname, target, v),
                    None => {
                        info!("Requested {}={} on {}; the effective value could not be verified", key, target, self.ifname)
                    }
                },
                Ok(s) => warn!("Could not set {} on {} to {} (ip exited with {})", key, self.ifname, target, s),
                Err(e) => warn!("Could not set {} on {} to {} ({})", key, self.ifname, target, e),
            }
        }
    }

    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    fn write(&mut self, buffer: &mut MsgBuffer) -> Result<(), Error> {
        self.correct_data_before_write(buffer);
        let written = if self.offload_state.is_some() {
            let hdr_buf = [0u8; tun_rs::VIRTIO_NET_HDR_LEN];
            let msg = buffer.message();
            let iov = [
                libc::iovec { iov_base: hdr_buf.as_ptr() as *mut libc::c_void, iov_len: hdr_buf.len() },
                libc::iovec { iov_base: msg.as_ptr() as *mut libc::c_void, iov_len: msg.len() },
            ];
            match unsafe { libc::writev(self.fd.as_raw_fd(), iov.as_ptr(), iov.len() as libc::c_int) } {
                -1 => Err(IoError::last_os_error()),
                w if w as usize != msg.len() + hdr_buf.len() => {
                    Err(IoError::new(io::ErrorKind::WriteZero, "short write to device"))
                }
                _ => Ok(()),
            }
        } else {
            match self.fd.write(buffer.message()) {
                Ok(w) if w == buffer.len() => Ok(()),
                Ok(_) => Err(IoError::new(io::ErrorKind::WriteZero, "short write to device")),
                Err(e) => Err(e),
            }
        };
        match written {
            // A full device queue tail-drops the packet; blocking here would
            // stall the whole event loop on local congestion.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                debug!("Dropping packet, device queue is full");
                Ok(())
            }
            Err(e) => Err(Error::DeviceIo("Write error", e)),
            Ok(()) => Ok(()),
        }
    }

    #[cfg(not(all(target_os = "linux", not(target_env = "ohos"))))]
    fn write(&mut self, buffer: &mut MsgBuffer) -> Result<(), Error> {
        self.correct_data_before_write(buffer);
        match self.fd.write_all(buffer.message()) {
            Ok(_) => self.fd.flush().map_err(|e| Error::DeviceIo("Flush error", e)),
            Err(e) => Err(Error::DeviceIo("Write error", e)),
        }
    }

    fn get_ip(&self) -> Result<Ipv4Addr, Error> {
        get_device_addr(&self.ifname).map_err(|e| Error::DeviceIo("Error getting IP address", e))
    }
}

impl AsRawFd for TunTapDevice {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// Reads a `gso_*_max_size` value reported by `ip -d link show`.
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
fn read_gso_limit(ifname: &str, key: &str) -> Option<usize> {
    let out = std::process::Command::new("ip").args(["-d", "link", "show", "dev", ifname]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut parts = text.split_whitespace();
    while let Some(tok) = parts.next() {
        if tok == key {
            return parts.next().and_then(|v| v.parse().ok());
        }
    }
    None
}

enum MockFrame {
    Plain(Vec<u8>, Option<(u16, u16)>),
    Gso(GsoMeta, Vec<u8>),
    /// A superframe the device cannot forward whole; like the real split
    /// path its segments come out one per read as ordinary packets.
    Split(Vec<Vec<u8>>),
}

pub struct MockDevice {
    inbound: VecDeque<MockFrame>,
    outbound: VecDeque<(Option<GsoMeta>, Vec<u8>)>,
    split_range: VecDeque<Vec<u8>>,
    offload: bool,
    inject_ok: bool,
}

impl MockDevice {
    pub fn new() -> Self {
        Default::default()
    }

    pub fn put_inbound(&mut self, data: Vec<u8>) {
        self.inbound.push_back(MockFrame::Plain(data, None))
    }

    /// Queues a plain frame carrying a `NEEDS_CSUM` partial checksum seed
    /// with the given virtio `csum_start`/`csum_offset`.
    pub fn put_inbound_partial(&mut self, data: Vec<u8>, partial: (u16, u16)) {
        self.inbound.push_back(MockFrame::Plain(data, Some(partial)))
    }

    /// Queues a segmented frame; delivered via `read_frame` when offload is
    /// enabled.
    pub fn put_inbound_gso(&mut self, meta: GsoMeta, data: Vec<u8>) {
        self.inbound.push_back(MockFrame::Gso(meta, data))
    }

    /// Queues a superframe the device splits on the spot: the segments are
    /// delivered one per read as ordinary packets, emulating the kernel
    /// split fallback of a real TUN device.
    pub fn put_inbound_split(&mut self, segments: Vec<Vec<u8>>) {
        self.inbound.push_back(MockFrame::Split(segments))
    }

    pub fn pop_outbound(&mut self) -> Option<Vec<u8>> {
        self.outbound.pop_front().map(|(_, data)| data)
    }

    /// Pops one written frame with its segmentation metadata (`None` for
    /// ordinary packets).
    pub fn pop_outbound_frame(&mut self) -> Option<(Option<GsoMeta>, Vec<u8>)> {
        self.outbound.pop_front()
    }

    /// Whether the device reports and accepts GSO superframes.
    pub fn set_offload(&mut self, enabled: bool) {
        self.offload = enabled;
    }

    /// Whether `write_frame` injects aggregates or reports `Unsupported`.
    pub fn set_inject(&mut self, enabled: bool) {
        self.inject_ok = enabled;
    }

    pub fn has_inbound(&self) -> bool {
        !self.inbound.is_empty()
    }
}

impl MockDevice {
    /// Pops the next deliverable frame: pending split segments first (they
    /// are ordinary packets once split), then queued frames, expanding a
    /// split superframe into its first segment plus a pending range like
    /// the real device split does.
    fn pop_deliverable(&mut self) -> Option<MockFrame> {
        if let Some(seg) = self.split_range.pop_front() {
            return Some(MockFrame::Plain(seg, None));
        }
        match self.inbound.pop_front() {
            Some(MockFrame::Split(mut segments)) => {
                if segments.is_empty() {
                    return None;
                }
                let first = segments.remove(0);
                self.split_range.extend(segments);
                Some(MockFrame::Plain(first, None))
            }
            other => other,
        }
    }
}

impl Device for MockDevice {
    fn get_type(&self) -> Type {
        Type::Tun
    }

    fn ifname(&self) -> &str {
        "mock0"
    }

    fn read(&mut self, buffer: &mut MsgBuffer) -> Result<(), Error> {
        let data = match self.pop_deliverable() {
            Some(MockFrame::Plain(data, _)) | Some(MockFrame::Gso(_, data)) => data,
            Some(MockFrame::Split(_)) => unreachable!("split frames expand in pop_deliverable"),
            None => return Err(Error::Device("empty")),
        };
        buffer.clear();
        buffer.set_length(data.len());
        buffer.message_mut().copy_from_slice(&data);
        Ok(())
    }

    fn write(&mut self, buffer: &mut MsgBuffer) -> Result<(), Error> {
        self.outbound.push_back((None, buffer.message().into()));
        Ok(())
    }

    fn offload_capable(&self) -> bool {
        self.offload
    }

    fn read_frame(&mut self, buffer: &mut MsgBuffer) -> Result<FrameRead, Error> {
        if !self.offload {
            return Ok(FrameRead::Unsupported);
        }
        let frame = match self.pop_deliverable() {
            Some(frame) => frame,
            None => return Ok(FrameRead::Blocked),
        };
        buffer.clear();
        match frame {
            MockFrame::Plain(data, partial) => {
                buffer.set_length(data.len());
                buffer.message_mut().copy_from_slice(&data);
                Ok(FrameRead::Plain(partial))
            }
            MockFrame::Gso(meta, data) => {
                buffer.set_length(data.len());
                buffer.message_mut().copy_from_slice(&data);
                Ok(FrameRead::Gso(meta))
            }
            MockFrame::Split(_) => unreachable!("split frames expand in pop_deliverable"),
        }
    }

    fn split_pending(&self) -> bool {
        !self.split_range.is_empty()
    }

    fn write_frame(&mut self, buffer: &mut MsgBuffer, meta: &GsoMeta) -> Result<FrameWrite, Error> {
        if !self.offload || !self.inject_ok {
            return Ok(FrameWrite::Unsupported);
        }
        self.outbound.push_back((Some(*meta), buffer.message().into()));
        Ok(FrameWrite::Injected)
    }

    fn get_ip(&self) -> Result<Ipv4Addr, Error> {
        Err(Error::Device("Dummy devices have no IP address"))
    }
}

impl Default for MockDevice {
    fn default() -> Self {
        Self {
            outbound: VecDeque::with_capacity(10),
            inbound: VecDeque::with_capacity(10),
            split_range: VecDeque::new(),
            offload: false,
            inject_ok: false,
        }
    }
}

impl AsRawFd for MockDevice {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        unimplemented!()
    }
}

#[allow(clippy::useless_conversion)]
fn set_device_mtu(ifname: &str, mtu: usize) -> io::Result<()> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    let mut ifreq = IfReq::new(ifname)?;
    ifreq.data.value = mtu as libc::c_int;
    let res = unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFMTU.try_into().unwrap(), &mut ifreq) };
    match res {
        0 => Ok(()),
        _ => Err(IoError::last_os_error()),
    }
}

#[allow(clippy::useless_conversion)]
fn get_device_mtu(ifname: &str) -> io::Result<usize> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    let mut ifreq = IfReq::new(ifname)?;
    let res = unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFMTU.try_into().unwrap(), &mut ifreq) };
    match res {
        0 => Ok(unsafe { ifreq.data.value as usize }),
        _ => Err(IoError::last_os_error()),
    }
}

#[allow(clippy::useless_conversion)]
fn get_device_addr(ifname: &str) -> io::Result<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    let mut ifreq = IfReq::new(ifname)?;
    let res = unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFADDR.try_into().unwrap(), &mut ifreq) };
    match res {
        0 => {
            let family = unsafe { ifreq.data.addr.family };
            if family != libc::AF_INET as libc::sa_family_t {
                return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "Invalid address family".to_owned()));
            }
            let ip = unsafe { ifreq.data.addr.addr };
            Ok(ip)
        }
        _ => Err(IoError::last_os_error()),
    }
}

#[allow(clippy::useless_conversion)]
fn set_device_addr(ifname: &str, addr: Ipv4Addr) -> io::Result<()> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    let mut ifreq = IfReq::new(ifname)?;
    ifreq.data.addr.family = libc::AF_INET as libc::sa_family_t;
    ifreq.data.addr.port = 0;
    ifreq.data.addr.addr = addr;
    let res = unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFADDR.try_into().unwrap(), &mut ifreq) };
    match res {
        0 => Ok(()),
        _ => Err(IoError::last_os_error()),
    }
}

#[allow(dead_code)]
#[allow(clippy::useless_conversion)]
fn get_device_netmask(ifname: &str) -> io::Result<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    let mut ifreq = IfReq::new(ifname)?;
    let res = unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFNETMASK.try_into().unwrap(), &mut ifreq) };
    match res {
        0 => {
            let family = unsafe { ifreq.data.addr.family };
            if family != libc::AF_INET as libc::sa_family_t {
                return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "Invalid address family".to_owned()));
            }
            let ip = unsafe { ifreq.data.addr.addr };
            Ok(ip)
        }
        _ => Err(IoError::last_os_error()),
    }
}

#[allow(clippy::useless_conversion)]
fn set_device_netmask(ifname: &str, addr: Ipv4Addr) -> io::Result<()> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    let mut ifreq = IfReq::new(ifname)?;
    ifreq.data.addr.family = libc::AF_INET as libc::sa_family_t;
    ifreq.data.addr.port = 0;
    ifreq.data.addr.addr = addr;
    let res = unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFNETMASK.try_into().unwrap(), &mut ifreq) };
    match res {
        0 => Ok(()),
        _ => Err(IoError::last_os_error()),
    }
}

#[allow(clippy::useless_conversion)]
fn set_device_enabled(ifname: &str, up: bool) -> io::Result<()> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    let mut ifreq = IfReq::new(ifname)?;
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFFLAGS.try_into().unwrap(), &mut ifreq) } != 0 {
        return Err(IoError::last_os_error());
    }
    if up {
        unsafe { ifreq.data.flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short }
    } else {
        unsafe { ifreq.data.flags &= !(libc::IFF_UP as libc::c_short) }
    }
    let res = unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS.try_into().unwrap(), &mut ifreq) };
    match res {
        0 => Ok(()),
        _ => Err(IoError::last_os_error()),
    }
}

fn get_default_device() -> io::Result<String> {
    let fd = BufReader::new(File::open("/proc/net/route")?);
    let mut best = None;
    for line in fd.lines() {
        let line = line?;
        let parts = line.split('\t').collect::<Vec<_>>();
        if parts.len() < 3 {
            continue;
        }
        if parts[1] == "00000000" {
            best = Some(parts[0].to_string());
            break;
        }
        if parts[2] != "00000000" {
            best = Some(parts[0].to_string())
        }
    }
    if let Some(ifname) = best {
        Ok(ifname)
    } else {
        Err(io::Error::new(io::ErrorKind::NotFound, "No default interface found".to_string()))
    }
}

fn get_rp_filter(device: &str) -> io::Result<u8> {
    let mut fd = File::open(format!("/proc/sys/net/ipv4/conf/{}/rp_filter", device))?;
    let mut contents = String::with_capacity(10);
    fd.read_to_string(&mut contents)?;
    u8::from_str(contents.trim()).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid rp_filter value"))
}

fn set_rp_filter(device: &str, val: u8) -> io::Result<()> {
    let mut fd = File::create(format!("/proc/sys/net/ipv4/conf/{}/rp_filter", device))?;
    writeln!(fd, "{}", val)
}
