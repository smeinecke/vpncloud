// VpnCloud - Peer-to-Peer VPN
// Copyright (C) 2015-2021  Dennis Schwerdel
// This software is licensed under GPL-3 or newer (see LICENSE.md)

use super::{
    net::{get_ip, mapped_addr, parse_listen, Socket},
    poll::{WaitImpl, WaitResult},
    port_forwarding::PortForwarding,
    util::MsgBuffer,
};
use byteorder::{NetworkEndian, ReadBytesExt, WriteBytesExt};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io::{self, Cursor, Read, Write},
    net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, TcpStream, UdpSocket},
    os::unix::io::{AsRawFd, RawFd},
    sync::{mpsc, Arc, Mutex, Once},
    thread::spawn,
};
use tungstenite::{client::connect_with_config, protocol::{WebSocket, WebSocketConfig}, Message, accept, accept_with_config, stream::{MaybeTlsStream, NoDelay}};
use url::Url;

macro_rules! io_error {
    ($val:expr, $format:expr) => ( {
        $val.map_err(|err| io::Error::new(io::ErrorKind::Other, format!($format, err)))
    } );
    ($val:expr, $format:expr, $( $arg:expr ),+) => ( {
        $val.map_err(|err| io::Error::new(io::ErrorKind::Other, format!($format, $( $arg ),+, err)))
    } );
}

fn write_addr<W: Write>(addr: SocketAddr, mut out: W) -> Result<(), io::Error> {
    let addr = mapped_addr(addr);
    match mapped_addr(addr) {
        SocketAddr::V6(addr) => {
            out.write_all(&addr.ip().octets())?;
            out.write_u16::<NetworkEndian>(addr.port())?;
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn read_addr<R: Read>(mut r: R) -> Result<SocketAddr, io::Error> {
    let mut ip = [0u8; 16];
    r.read_exact(&mut ip)?;
    let port = r.read_u16::<NetworkEndian>()?;
    let addr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(ip), port, 0, 0));
    Ok(addr)
}

fn serve_proxy_connection(stream: TcpStream) -> Result<(), io::Error> {
    let peer = stream.peer_addr()?;
    info!("WS client {} connected", peer);
    stream.set_nodelay(true)?;
    set_tcp_keepalive(stream.as_raw_fd());
    let mut websocket = io_error!(accept(stream), "Failed to initialize websocket with {}: {}", peer)?;
    let udpsocket = UdpSocket::bind("[::]:0")?;
    let mut msg = Vec::with_capacity(18);
    let mut addr = udpsocket.local_addr()?;
    info!("Listening on {} for peer {}", addr, peer);
    addr.set_ip(get_ip()?);
    write_addr(addr, &mut msg)?;
    io_error!(websocket.send(Message::binary(msg)), "Failed to write to ws connection: {}")?;
    let websocketfd = websocket.get_ref().as_raw_fd();
    let poll = WaitImpl::new(websocketfd, udpsocket.as_raw_fd(), 60 * 1000)?;
    let mut buffer = [0; 65535];
    for evt in poll {
        match evt {
            WaitResult::Socket => {
                let msg = io_error!(websocket.read(), "Failed to read message on websocket {}: {}", peer)?;
                match msg {
                    Message::Binary(data) => {
                        let dst = read_addr(Cursor::new(&data))?;
                        // Send errors are per-destination and non-fatal: clients
                        // can carry gossip-learned addresses that are unreachable
                        // or firewalled on this host (e.g. RFC1918 output drops).
                        // Drop the datagram like the data plane does instead of
                        // tearing down the whole ws connection.
                        if let Err(err) = udpsocket.send_to(&data[18..], dst) {
                            error!("Failed to forward {} bytes to {} for {}: {}", data.len() - 18, dst, peer, err);
                        }
                    }
                    Message::Close(_) => return Ok(()),
                    _ => {}
                }
            }
            WaitResult::Device => {
                let (size, addr) = udpsocket.recv_from(&mut buffer)?;
                let mut data = Vec::with_capacity(18 + size);
                write_addr(addr, &mut data)?;
                data.write_all(&buffer[..size])?;
                io_error!(websocket.send(Message::binary(data)), "Failed to write to {}: {}", peer)?;
            }
            WaitResult::Timeout => {
                io_error!(websocket.send(Message::Ping(Vec::new().into())), "Failed to send ping: {}")?;
            }
            WaitResult::Error(err) => return Err(err),
        }
    }
    Ok(())
}

pub fn run_proxy(listen: &str) -> Result<(), io::Error> {
    let addr = parse_listen(listen, 8080);
    let server = TcpListener::bind(addr)?;
    info!("Listening on ws://{}", server.local_addr()?);
    for stream in server.incoming() {
        let stream = stream?;
        let peer = stream.peer_addr()?;
        spawn(move || {
            if let Err(err) = serve_proxy_connection(stream) {
                error!("Error on connection {}: {}", peer, err);
            }
        });
    }
    Ok(())
}

/// Maximum number of datagrams held between the websocket and the caller,
/// similar to a kernel UDP receive queue. Frames beyond this are dropped.
const MAX_INFLIGHT: usize = 128;

/// Upper bound of tungstenite's outbound write buffer. Datagrams beyond this
/// are dropped like in a full kernel queue instead of growing memory without
/// bound when the underlying stream stalls.
const MAX_WRITE_BUFFER: usize = 1024 * 1024;

fn set_nonblocking(fd: RawFd) -> Result<(), io::Error> {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Enables TCP keepalive so that a silently dead connection (no FIN/RST,
/// e.g. network partition or crashed proxy host) is detected in about a
/// minute instead of whenever the TCP retransmission timeout fires.
#[cfg(target_os = "linux")]
fn set_tcp_keepalive(fd: RawFd) {
    fn opt(fd: RawFd, level: libc::c_int, name: libc::c_int, val: libc::c_int) {
        let rc = unsafe {
            libc::setsockopt(
                fd, level, name,
                &val as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            warn!("Failed to set socket option {}: {}", name, io::Error::last_os_error());
        }
    }
    opt(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
    opt(fd, libc::IPPROTO_TCP as libc::c_int, libc::TCP_KEEPIDLE, 30);
    opt(fd, libc::IPPROTO_TCP as libc::c_int, libc::TCP_KEEPINTVL, 10);
    opt(fd, libc::IPPROTO_TCP as libc::c_int, libc::TCP_KEEPCNT, 3);
}

#[cfg(not(target_os = "linux"))]
fn set_tcp_keepalive(_fd: RawFd) {}


pub struct ProxyConnection {
    addr: SocketAddr,
    socket: WebSocket<MaybeTlsStream<TcpStream>>,
    fd: RawFd,
    dead: Option<io::Error>,
    inflight: VecDeque<(SocketAddr, Vec<u8>)>,
}

impl ProxyConnection {
    /// Latches a terminal connection error and returns it for propagation.
    /// Once set, every later socket operation fails with the same error.
    fn die(&mut self, err: io::Error) -> io::Error {
        let err = io::Error::new(err.kind(), err.to_string());
        self.dead = Some(io::Error::new(err.kind(), err.to_string()));
        err
    }

    fn dead_err(&self) -> io::Error {
        let err = self.dead.as_ref().expect("dead_err on live socket");
        io::Error::new(err.kind(), err.to_string())
    }

    /// Converts a websocket failure into a stream error: `WouldBlock` (no
    /// complete frame buffered) stays a plain I/O error, everything else is
    /// a terminal connection loss and gets latched.
    fn ws_err(&mut self, err: tungstenite::Error) -> io::Error {
        match err {
            tungstenite::Error::Io(e) if e.kind() == io::ErrorKind::WouldBlock => e,
            e => self.die(io::Error::new(io::ErrorKind::ConnectionAborted, e)),
        }
    }

    /// Reads at most one datagram from the websocket without blocking.
    /// Returns `Ok(None)` for handled control frames (Ping/Pong are answered
    /// by tungstenite internally), `Err(WouldBlock)` when no complete frame
    /// is buffered and `Err(dead)` once the connection is lost.
    fn read_datagram(&mut self) -> Result<Option<Vec<u8>>, io::Error> {
        if self.dead.is_some() {
            return Err(self.dead_err());
        }
        match self.socket.read() {
            Ok(Message::Binary(data)) => Ok(Some(data.to_vec())),
            Ok(Message::Close(_)) => {
                Err(self.die(io::Error::new(io::ErrorKind::ConnectionAborted, "websocket closed by peer")))
            }
            Ok(_) => Ok(None),
            Err(e) => Err(self.ws_err(e)),
        }
    }

    /// Drives queued protocol replies (pongs, close acks) to the stream.
    /// A pending write that would block is left queued; later operations
    /// flush it.
    fn flush(&mut self) {
        if self.dead.is_some() {
            return;
        }
        if let Err(e) = self.socket.flush() {
            let _ = self.ws_err(e);
        }
    }

    /// Splits a raw websocket datagram into source address and payload.
    /// Malformed frames are a per-datagram error, not a dead stream; the
    /// caller drops them.
    fn parse_datagram(data: &[u8]) -> Result<(SocketAddr, &[u8]), io::Error> {
        let addr = read_addr(Cursor::new(data))?;
        Ok((addr, &data[18..]))
    }

    /// Drains all complete websocket messages into the inflight queue.
    /// Control frames are handled and skipped, malformed datagrams are
    /// dropped like corrupted UDP datagrams. Errors that are not a
    /// `WouldBlock` are stream-level failures already latched by
    /// `read_datagram` and always mean a dead connection.
    fn drain(&mut self) -> Result<(), io::Error> {
        loop {
            match self.read_datagram() {
                Ok(Some(data)) => match Self::parse_datagram(&data) {
                    Ok((src, payload)) => {
                        if self.inflight.len() < MAX_INFLIGHT {
                            self.inflight.push_back((src, payload.to_vec()));
                        }
                    }
                    Err(err) => debug!("Dropping malformed ws datagram: {}", err),
                },
                Ok(None) => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        self.flush();
        Ok(())
    }
}

impl AsRawFd for ProxyConnection {
    fn as_raw_fd(&self) -> RawFd {
        self.fd
    }
}

impl Socket for ProxyConnection {
    fn listen(url: &str) -> Result<Self, io::Error> {
        let parsed_url = io_error!(Url::parse(url), "Invalid URL {}: {}", url)?;
        let mut config = WebSocketConfig::default();
        config.max_write_buffer_size = MAX_WRITE_BUFFER;
        let (mut socket, _) = io_error!(connect_with_config(parsed_url.as_str(), Some(config), 3), "Failed to connect to URL {}: {}", url)?;
        socket.get_mut().set_nodelay(true)?;
        let fd = match socket.get_ref() {
            MaybeTlsStream::Plain(stream) => stream.as_raw_fd(),
            _ => return Err(io::Error::new(io::ErrorKind::Other, "TLS websocket connections are not supported")),
        };
        set_tcp_keepalive(fd);
        // Initial handshake: one binary frame carrying the proxy's UDP
        // forwarding address. The stream is still in blocking mode here.
        let addr_data = loop {
            match socket.read() {
                Ok(Message::Binary(data)) => break data,
                Ok(_) => continue,
                Err(e) => return Err(io::Error::new(io::ErrorKind::Other, format!("Failed to read from ws proxy: {}", e))),
            }
        };
        let addr = read_addr(Cursor::new(&addr_data))?;
        // Nonblocking from here on: a blocking read could stall the whole
        // single-threaded event loop (control frames would re-enter read()).
        // fcntl works for any stream variant once TLS support is compiled in.
        set_nonblocking(fd)?;
        Ok(ProxyConnection { addr, socket, fd, dead: None, inflight: VecDeque::new() })
    }

    fn receive(&mut self, buffer: &mut MsgBuffer) -> Result<SocketAddr, io::Error> {
        // Single-datagram interface for non-Linux platforms; Linux uses the
        // batched path. WouldBlock has to be waited out here.
        loop {
            self.drain()?;
            if let Some((src, payload)) = self.inflight.pop_front() {
                if payload.len() > buffer.buffer().len() {
                    continue;
                }
                buffer.clear();
                buffer.clone_from(&payload);
                return Ok(src);
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// Drains all complete websocket messages into the inflight queue, then
    /// serves up to `buffers.len()` datagrams from it without blocking.
    fn receive_batch(&mut self, buffers: &mut [MsgBuffer], addrs: &mut [SocketAddr]) -> Result<usize, io::Error> {
        self.drain()?;
        let mut count = 0;
        for (buf, addr) in buffers.iter_mut().zip(addrs.iter_mut()) {
            let Some((src, payload)) = self.inflight.pop_front() else { break };
            if payload.len() > buf.buffer().len() {
                continue;
            }
            buf.clear();
            buf.clone_from(&payload);
            *addr = src;
            count += 1;
        }
        Ok(count)
    }

    fn send(&mut self, data: &[u8], addr: SocketAddr) -> Result<usize, io::Error> {
        if self.dead.is_some() {
            return Err(self.dead_err());
        }
        let mut msg = Vec::with_capacity(data.len() + 18);
        write_addr(addr, &mut msg)?;
        msg.write_all(data)?;
        match self.socket.send(Message::binary(msg)) {
            Ok(()) => Ok(data.len()),
            // Nonblocking stream with a full send buffer: tungstenite keeps
            // the frame queued and later socket operations flush it, so the
            // datagram counts as sent like a UDP datagram in a full queue.
            Err(tungstenite::Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => Ok(data.len()),
            // Bounded write buffer is full: the frame is handed back unqueued,
            // so drop the datagram like a tail-drop in a full kernel queue
            // instead of growing memory without bound on a stalled stream.
            Err(tungstenite::Error::WriteBufferFull(_)) => {
                debug!("WS write buffer full, dropping datagram for {}", addr);
                Ok(data.len())
            }
            Err(e) => Err(self.ws_err(e)),
        }
    }

    fn address(&self) -> Result<SocketAddr, io::Error> {
        Ok(self.addr)
    }

    fn fatal_error(&self) -> Option<&io::Error> {
        self.dead.as_ref()
    }

    fn create_port_forwarding(&self) -> Option<PortForwarding> {
        None
    }
}

// ---------------------------------------------------------------------------
// Native websocket transport (#40): the node itself is a websocket endpoint
// and peers connect with `-c ws://addr:port`, no proxy needed.
// ---------------------------------------------------------------------------

/// Maximum datagrams queued on a single websocket connection; beyond that,
/// datagrams are dropped (UDP semantics).
const WS_CONN_QUEUE: usize = 256;
/// Datagrams queued per peer while an outbound connection is being established.
const WS_PENDING_OUT: usize = 64;
/// Global cap on datagrams received but not yet consumed by the event loop.
const WS_INBOUND_CAP: usize = 4096;
/// Poll timeout while a partial ws write needs to be flushed.
const WS_FLUSH_RETRY_MS: libc::c_int = 50;

/// Decides whether a `listen` URL means "bind a native websocket server".
///
/// `ws-listen://addr:port` always binds. `ws://0.0.0.0:port`, `ws://[::]:port`
/// and `ws://*:port` bind as well. `ws://host:port` with any other host keeps
/// the old meaning of connecting to a websocket proxy (#205).
pub fn native_ws_bind(listen: &str) -> Option<String> {
    let (rest, force) = if let Some(rest) = listen.strip_prefix("ws-listen://") {
        (rest, true)
    } else if let Some(rest) = listen.strip_prefix("ws://") {
        (rest, false)
    } else {
        return None;
    };
    let hostport = rest.split('/').next().unwrap_or(rest);
    if force {
        return Some(hostport.to_string());
    }
    let host = if let Some(inner) = hostport.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else if let Some((host, _)) = hostport.rsplit_once(':') {
        host
    } else {
        hostport
    };
    if host.is_empty() || host == "*" || host == "0.0.0.0" || host == "::" {
        Some(hostport.to_string())
    } else {
        None
    }
}

fn ws_peer_url(addr: SocketAddr) -> String {
    format!("ws://{}/", crate::util::addr_nice(addr))
}

/// A nonblocking loopback socket used to wake the event loop and per-connection
/// threads when queued datagrams are ready.
fn wakeup_socket() -> io::Result<(UdpSocket, SocketAddr)> {
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        if let Ok(sock) = UdpSocket::bind(bind) {
            sock.set_nonblocking(true)?;
            let addr = sock.local_addr()?;
            return Ok((sock, addr));
        }
    }
    Err(io::Error::last_os_error())
}

fn drain_socket(sock: &UdpSocket) {
    let mut discard = [0u8; 64];
    while sock.recv_from(&mut discard).is_ok() {}
}

#[derive(Clone)]
struct ConnHandle {
    tx: mpsc::SyncSender<Vec<u8>>,
    wake: Arc<UdpSocket>,
    wake_addr: SocketAddr,
}

impl ConnHandle {
    fn poke(&self) {
        let _ = self.wake.send_to(&[1], self.wake_addr);
    }
}

/// Waits on a connection's stream and wakeup fds; returns (stream, wake) revents.
fn wait_conn(stream_fd: RawFd, wake_fd: RawFd, timeout: libc::c_int) -> (i16, i16) {
    let mut fds = [
        libc::pollfd { fd: stream_fd, events: libc::POLLIN, revents: 0 },
        libc::pollfd { fd: wake_fd, events: libc::POLLIN, revents: 0 },
    ];
    if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) } <= 0 {
        return (0, 0);
    }
    (fds[0].revents, fds[1].revents)
}

/// One thread per websocket connection: forwards frames in both directions.
///
/// `rx` carries datagrams queued by the event loop; `conn_wake` pokes this
/// thread out of poll so writes happen immediately instead of on a timer.
/// Incoming payloads are pushed to `inbound` and the socket wakeup is poked.
fn run_ws_conn<S: Read + Write>(
    mut ws: WebSocket<S>,
    stream_fd: RawFd,
    peer: SocketAddr,
    inbound: Arc<Mutex<VecDeque<(SocketAddr, Vec<u8>)>>>,
    inbound_wake: UdpSocket,
    inbound_addr: SocketAddr,
    rx: mpsc::Receiver<Vec<u8>>,
    conn_wake: UdpSocket,
    conns: Arc<Mutex<HashMap<SocketAddr, ConnHandle>>>,
) {
    let mut flush_pending = false;
    'outer: loop {
        loop {
            match rx.try_recv() {
                Ok(data) => match ws.send(Message::Binary(data.into())) {
                    Ok(()) | Err(tungstenite::Error::WriteBufferFull(_)) => {}
                    Err(tungstenite::Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => flush_pending = true,
                    Err(e) => {
                        debug!("Websocket connection to {} closed on write error: {}", peer, e);
                        break 'outer;
                    }
                },
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => break 'outer,
            }
        }
        if flush_pending {
            match ws.flush() {
                Ok(()) => flush_pending = false,
                Err(tungstenite::Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => {
                    debug!("Websocket connection to {} closed on flush error: {}", peer, e);
                    break 'outer;
                }
            }
        }
        let timeout = if flush_pending { WS_FLUSH_RETRY_MS } else { -1 };
        let (stream_re, wake_re) = wait_conn(stream_fd, conn_wake.as_raw_fd(), timeout);
        if stream_re & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) as i16 != 0 {
            break;
        }
        if wake_re & libc::POLLIN as i16 != 0 {
            drain_socket(&conn_wake);
        }
        if stream_re & libc::POLLIN as i16 != 0 {
            loop {
                match ws.read() {
                    Ok(Message::Binary(data)) => {
                        let mut inbound = inbound.lock().unwrap();
                        if inbound.len() < WS_INBOUND_CAP {
                            inbound.push_back((peer, data.to_vec()));
                            drop(inbound);
                            let _ = inbound_wake.send_to(&[1], inbound_addr);
                        } else {
                            debug!("Dropping datagram from {} - inbound queue full", peer);
                        }
                    }
                    Ok(Message::Ping(pong)) => match ws.send(Message::Pong(pong)) {
                        Ok(()) | Err(tungstenite::Error::WriteBufferFull(_)) => {}
                        Err(tungstenite::Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => flush_pending = true,
                        Err(_) => break 'outer,
                    },
                    Ok(Message::Close(_)) => break 'outer,
                    Ok(_) => {}
                    Err(tungstenite::Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        debug!("Websocket connection to {} closed on read error: {}", peer, e);
                        break 'outer;
                    }
                }
            }
        }
    }
    conns.lock().unwrap().remove(&peer);
    info!("Websocket connection to {} closed", peer);
}

/// Direct websocket transport: this node listens on TCP and speaks raw
/// vpncloud messages in binary ws frames with its peers.
///
/// The pollable fd is a loopback wakeup socket; per-connection threads do all
/// stream I/O and funnel datagrams through `inbound`/`conns` queues. Peers are
/// keyed by their TCP endpoint, the same way UDP peers are keyed by their UDP
/// endpoint.
pub struct WsNativeSocket {
    addr: SocketAddr,
    wakeup: UdpSocket,
    wakeup_addr: SocketAddr,
    inbound: Arc<Mutex<VecDeque<(SocketAddr, Vec<u8>)>>>,
    conns: Arc<Mutex<HashMap<SocketAddr, ConnHandle>>>,
    connecting: Arc<Mutex<HashSet<SocketAddr>>>,
    pending_out: Arc<Mutex<HashMap<SocketAddr, VecDeque<Vec<u8>>>>>,
    /// The bound listener, taken by `start` when the accept thread is spawned.
    listener: Mutex<Option<TcpListener>>,
    /// Outbound datagrams queued before `start` ran (e.g. sends that happen
    /// before daemonize forks - threads do not survive fork, so no connection
    /// thread may be spawned yet).
    deferred: Mutex<HashMap<SocketAddr, VecDeque<Vec<u8>>>>,
    start_once: Once,
}

impl WsNativeSocket {
    fn poke(&self) {
        let _ = self.wakeup.send_to(&[1], self.wakeup_addr);
    }

    /// Handshakes and registers an accepted stream, then runs its io loop.
    /// Runs on a per-connection thread so a stalled client handshake cannot
    /// block the accept loop.
    fn run_accepted(
        stream: TcpStream,
        peer: SocketAddr,
        inbound: Arc<Mutex<VecDeque<(SocketAddr, Vec<u8>)>>>,
        inbound_wake: UdpSocket,
        inbound_addr: SocketAddr,
        conns: Arc<Mutex<HashMap<SocketAddr, ConnHandle>>>,
    ) {
        let peer = mapped_addr(peer);
        let mut config = WebSocketConfig::default();
        config.max_write_buffer_size = MAX_WRITE_BUFFER;
        let stream_fd = stream.as_raw_fd();
        let ws = match accept_with_config(stream, Some(config)) {
            Ok(ws) => ws,
            Err(e) => {
                debug!("Websocket handshake with {} failed: {}", peer, e);
                return;
            }
        };
        if set_nonblocking(stream_fd).is_err() {
            return;
        }
        set_tcp_keepalive(stream_fd);
        let _ = ws.get_ref().set_nodelay(true);
        let (tx, rx) = mpsc::sync_channel(WS_CONN_QUEUE);
        let (conn_wake, wake_addr) = match wakeup_socket() {
            Ok(pair) => pair,
            Err(e) => {
                error!("Failed to create connection wakeup socket: {}", e);
                return;
            }
        };
        conns.lock().unwrap().insert(peer, ConnHandle { tx, wake: Arc::new(conn_wake.try_clone().expect("clone wakeup")), wake_addr });
        info!("Websocket peer {} connected", peer);
        run_ws_conn(ws, stream_fd, peer, inbound, inbound_wake, inbound_addr, rx, conn_wake, conns);
    }

    /// Starts all socket threads. Must only run after daemonize has forked:
    /// spawned threads do not survive fork, so construction and pre-fork sends
    /// only bind sockets and queue datagrams. Called lazily from the event
    /// loop entry points (as_raw_fd/receive), all of which run post-fork.
    fn start(&self) {
        self.start_once.call_once(|| {
            let listener = self.listener.lock().unwrap().take();
            if let Some(listener) = listener {
                let local = self.addr;
                let inbound = self.inbound.clone();
                let inbound_wake = self.wakeup.try_clone().expect("clone wakeup");
                let wakeup_addr = self.wakeup_addr;
                let conns = self.conns.clone();
                spawn(move || {
                    info!("Listening for websocket peers on ws://{}", local);
                    for stream in listener.incoming() {
                        match stream {
                            Ok(stream) => {
                                let peer = match stream.peer_addr() {
                                    Ok(peer) => peer,
                                    Err(_) => continue,
                                };
                                let inbound = inbound.clone();
                                let inbound_wake = inbound_wake.try_clone().expect("clone wakeup");
                                let conns = conns.clone();
                                spawn(move || {
                                    Self::run_accepted(stream, peer, inbound, inbound_wake, wakeup_addr, conns)
                                });
                            }
                            Err(err) => error!("Websocket accept error: {}", err),
                        }
                    }
                });
            }
            let deferred = std::mem::take(&mut *self.deferred.lock().unwrap());
            for (addr, queue) in deferred {
                self.pending_out.lock().unwrap().insert(addr, queue);
                self.connecting.lock().unwrap().insert(addr);
                self.spawn_connect(addr);
            }
        });
    }

    /// Queues `first` for an outbound websocket connection to `addr` and
    /// spawns the connection thread unless one is already up or connecting.
    fn connect_out(&self, addr: SocketAddr, first: Vec<u8>) {
        let addr = mapped_addr(addr);
        {
            let mut pending = self.pending_out.lock().unwrap();
            let queue = pending.entry(addr).or_default();
            if queue.len() < WS_PENDING_OUT {
                queue.push_back(first);
            }
        }
        {
            let mut connecting = self.connecting.lock().unwrap();
            if self.conns.lock().unwrap().contains_key(&addr) || !connecting.insert(addr) {
                return;
            }
        }
        self.spawn_connect(addr);
    }

    /// Spawns the thread performing the outbound handshake to `addr` and then
    /// running the connection io loop. `addr` must already be in `connecting`.
    fn spawn_connect(&self, addr: SocketAddr) {
        let url = ws_peer_url(addr);
        let inbound = self.inbound.clone();
        let inbound_wake = self.wakeup.try_clone().expect("clone wakeup");
        let inbound_addr = self.wakeup_addr;
        let conns = self.conns.clone();
        let connecting = self.connecting.clone();
        let pending_out = self.pending_out.clone();
        spawn(move || {
            let mut config = WebSocketConfig::default();
            config.max_write_buffer_size = MAX_WRITE_BUFFER;
            match connect_with_config(&url, Some(config), 3) {
                Ok((mut ws, _)) => {
                    let _ = ws.get_mut().set_nodelay(true);
                    let stream_fd = match ws.get_mut() {
                        MaybeTlsStream::Plain(stream) => stream.as_raw_fd(),
                        _ => {
                            error!("TLS websocket connections are not supported");
                            connecting.lock().unwrap().remove(&addr);
                            pending_out.lock().unwrap().remove(&addr);
                            return;
                        }
                    };
                    if set_nonblocking(stream_fd).is_err() {
                        connecting.lock().unwrap().remove(&addr);
                        pending_out.lock().unwrap().remove(&addr);
                        return;
                    }
                    set_tcp_keepalive(stream_fd);
                    let (tx, rx) = mpsc::sync_channel(WS_CONN_QUEUE);
                    if let Some(queued) = pending_out.lock().unwrap().remove(&addr) {
                        for msg in queued {
                            if tx.try_send(msg).is_err() {
                                break;
                            }
                        }
                    }
                    let (conn_wake, wake_addr) = match wakeup_socket() {
                        Ok(pair) => pair,
                        Err(e) => {
                            error!("Failed to create connection wakeup socket: {}", e);
                            connecting.lock().unwrap().remove(&addr);
                            return;
                        }
                    };
                    conns.lock().unwrap().insert(addr, ConnHandle { tx, wake: Arc::new(conn_wake.try_clone().expect("clone wakeup")), wake_addr });
                    connecting.lock().unwrap().remove(&addr);
                    info!("Websocket connection to {} established", addr);
                    run_ws_conn(ws, stream_fd, addr, inbound, inbound_wake, inbound_addr, rx, conn_wake, conns);
                }
                Err(err) => {
                    warn!("Native websocket connect to {} failed: {}", url, err);
                    connecting.lock().unwrap().remove(&addr);
                    pending_out.lock().unwrap().remove(&addr);
                }
            }
        });
    }
}

impl AsRawFd for WsNativeSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.start();
        self.wakeup.as_raw_fd()
    }
}

impl Socket for WsNativeSocket {
    fn listen(url: &str) -> Result<Self, io::Error> {
        let bind_str = native_ws_bind(url)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("Not a native websocket listen URL: {}", url)))?;
        let bind_addr = parse_listen(&bind_str, 8080);
        let listener = TcpListener::bind(bind_addr)?;
        let local = listener.local_addr()?;
        let (wakeup, wakeup_addr) = wakeup_socket()?;
        let socket = Self {
            addr: local,
            wakeup,
            wakeup_addr,
            inbound: Arc::new(Mutex::new(VecDeque::new())),
            conns: Arc::new(Mutex::new(HashMap::new())),
            connecting: Arc::new(Mutex::new(HashSet::new())),
            pending_out: Arc::new(Mutex::new(HashMap::new())),
            listener: Mutex::new(Some(listener)),
            deferred: Mutex::new(HashMap::new()),
            start_once: Once::new(),
        };
        Ok(socket)
    }

    fn receive(&mut self, buffer: &mut MsgBuffer) -> Result<SocketAddr, io::Error> {
        self.start();
        // Single-datagram interface for non-Linux platforms; Linux uses the
        // batched path. Blocks on the wakeup socket until a datagram arrives.
        loop {
            drain_socket(&self.wakeup);
            let mut inbound = self.inbound.lock().unwrap();
            if let Some((addr, data)) = inbound.pop_front() {
                let has_more = !inbound.is_empty();
                drop(inbound);
                if has_more {
                    self.poke();
                }
                buffer.clear();
                buffer.set_length(data.len());
                buffer.message_mut().copy_from_slice(&data);
                return Ok(addr);
            }
            drop(inbound);
            let mut fds = [libc::pollfd { fd: self.wakeup.as_raw_fd(), events: libc::POLLIN, revents: 0 }];
            unsafe { libc::poll(fds.as_mut_ptr(), 1, -1) };
        }
    }

    fn receive_batch(&mut self, buffers: &mut [MsgBuffer], addrs: &mut [SocketAddr]) -> Result<usize, io::Error> {
        self.start();
        if buffers.is_empty() || addrs.is_empty() {
            return Ok(0);
        }
        drain_socket(&self.wakeup);
        let count = buffers.len().min(addrs.len());
        let mut n = 0;
        {
            let mut inbound = self.inbound.lock().unwrap();
            while n < count {
                if let Some((addr, data)) = inbound.pop_front() {
                    buffers[n].clear();
                    buffers[n].set_length(data.len());
                    buffers[n].message_mut().copy_from_slice(&data);
                    addrs[n] = addr;
                    n += 1;
                } else {
                    break;
                }
            }
            let has_more = !inbound.is_empty();
            drop(inbound);
            if has_more {
                self.poke();
            }
        }
        Ok(n)
    }

    fn send(&mut self, data: &[u8], addr: SocketAddr) -> Result<usize, io::Error> {
        let addr = mapped_addr(addr);
        let handle = self.conns.lock().unwrap().get(&addr).cloned();
        if let Some(handle) = handle {
            match handle.tx.try_send(data.to_vec()) {
                Ok(()) => {
                    handle.poke();
                    return Ok(data.len());
                }
                // A full per-connection queue tail-drops the datagram, matching
                // UDP semantics on a congested link.
                Err(mpsc::TrySendError::Full(_)) => return Ok(data.len()),
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    self.conns.lock().unwrap().remove(&addr);
                }
            }
        }
        if self.start_once.is_completed() {
            self.connect_out(addr, data.to_vec());
        } else {
            // Not started yet: this process has not forked, so a spawned
            // thread would not survive daemonize. Queue the datagram; start()
            // turns it into a real connection.
            let mut deferred = self.deferred.lock().unwrap();
            let queue = deferred.entry(addr).or_default();
            if queue.len() < WS_PENDING_OUT {
                queue.push_back(data.to_vec());
            }
        }
        Ok(data.len())
    }

    fn address(&self) -> Result<SocketAddr, io::Error> {
        let mut addr = self.addr;
        if addr.ip().is_unspecified() {
            addr.set_ip(get_ip()?);
        }
        Ok(addr)
    }

    fn create_port_forwarding(&self) -> Option<PortForwarding> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, TcpListener};
    use std::thread;
    use std::time::{Duration, Instant};

    const PEER: &str = "1.2.3.4:5000";

    fn sa() -> SocketAddr {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    }

    /// Spins up a real ws server on loopback that performs the handshake
    /// (sends its forwarding address) and then runs `script`. Returns the
    /// connect URL and the server thread.
    fn ws_server(
        script: impl FnOnce(WebSocket<TcpStream>) + Send + 'static,
    ) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream.set_nodelay(true).unwrap();
            let mut ws = accept(stream).unwrap();
            let mut frame = Vec::with_capacity(18);
            write_addr(PEER.parse().unwrap(), &mut frame).unwrap();
            ws.send(Message::binary(frame)).unwrap();
            ws.flush().unwrap();
            script(ws);
        });
        (format!("ws://127.0.0.1:{}", port), handle)
    }

    /// Runs `script(ws)` after the handshake and returns it plus the
    /// ProxyConnection's learned address.
    fn connect(
        script: impl FnOnce(WebSocket<TcpStream>) + Send + 'static,
    ) -> (ProxyConnection, thread::JoinHandle<()>) {
        let (url, srv) = ws_server(script);
        let con = ProxyConnection::listen(&url).unwrap();
        assert_eq!(con.address().unwrap().port(), 5000);
        (con, srv)
    }

    fn datagram(payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(18 + payload.len());
        write_addr(PEER.parse().unwrap(), &mut frame).unwrap();
        frame.write_all(payload).unwrap();
        frame
    }

    /// Polls `receive_batch` until it fails or `timeout` elapses.
    fn expect_death(con: &mut ProxyConnection, timeout: Duration) -> io::Error {
        let mut bufs = [MsgBuffer::new(0), MsgBuffer::new(0)];
        let mut addrs = [sa(), sa()];
        let deadline = Instant::now() + timeout;
        loop {
            match con.receive_batch(&mut bufs, &mut addrs) {
                Err(e) => return e,
                Ok(_) => {
                    assert!(Instant::now() < deadline, "connection never died");
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }

    #[test]
    fn close_frame_is_fatal() {
        let (mut con, srv) = connect(|mut ws| {
            ws.close(None).unwrap();
            ws.flush().unwrap();
            thread::sleep(Duration::from_millis(300));
        });
        let err = expect_death(&mut con, Duration::from_secs(3));
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert!(con.fatal_error().is_some());
        srv.join().unwrap();
    }

    #[test]
    fn abrupt_disconnect_is_fatal() {
        // Server drops the TCP connection without a close handshake.
        let (mut con, srv) = connect(|ws| drop(ws));
        let err = expect_death(&mut con, Duration::from_secs(3));
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert!(con.fatal_error().is_some());
        // The latched error is stable across calls and poisons sends too.
        assert!(con.send(&[1, 2, 3], PEER.parse().unwrap()).is_err());
        assert!(con.fatal_error().is_some());
        srv.join().unwrap();
    }

    #[test]
    fn ping_then_silence_does_not_stall() {
        // A control frame must not lead into a second blocking read: the
        // server pings, waits for the auto-pong, then goes silent.
        let (mut con, srv) = connect(|mut ws| {
            ws.send(Message::Ping(vec![1, 2, 3].into())).unwrap();
            ws.flush().unwrap();
            ws.get_mut().set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            match ws.read() {
                Ok(Message::Pong(_)) => {}
                other => panic!("expected auto-pong, got {:?}", other),
            }
            thread::sleep(Duration::from_millis(300));
        });
        thread::sleep(Duration::from_millis(50)); // let the ping arrive
        let start = Instant::now();
        let mut bufs = [MsgBuffer::new(0), MsgBuffer::new(0)];
        let mut addrs = [sa(), sa()];
        assert_eq!(con.receive_batch(&mut bufs, &mut addrs).unwrap(), 0);
        assert!(start.elapsed() < Duration::from_millis(500), "receive_batch stalled");
        assert!(con.fatal_error().is_none());
        srv.join().unwrap();
    }

    #[test]
    fn malformed_frame_is_dropped_not_fatal() {
        // A frame too short for the address header is dropped like a corrupt
        // UDP datagram; the connection stays alive and later valid datagrams
        // are delivered.
        let (mut con, srv) = connect(|mut ws| {
            ws.write(Message::binary(vec![1, 2, 3])).unwrap();
            ws.write(Message::binary(datagram(b"valid"))).unwrap();
            ws.flush().unwrap();
            thread::sleep(Duration::from_millis(300));
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let mut bufs = [MsgBuffer::new(0)];
            let mut addrs = [sa()];
            let n = con.receive_batch(&mut bufs, &mut addrs).unwrap();
            if n == 1 {
                assert_eq!(bufs[0].message(), b"valid");
                break;
            }
            assert!(Instant::now() < deadline, "valid datagram never delivered");
            thread::sleep(Duration::from_millis(10));
        }
        assert!(con.fatal_error().is_none());
        srv.join().unwrap();
    }

    #[test]
    fn coalesced_frames_are_all_delivered() {
        // Two binary datagrams flushed together must both be delivered from
        // a single receive_batch call even without new kernel data arriving.
        let (mut con, srv) = connect(|mut ws| {
            ws.write(Message::binary(datagram(b"first"))).unwrap();
            ws.write(Message::binary(datagram(b"second"))).unwrap();
            ws.flush().unwrap();
            thread::sleep(Duration::from_millis(300));
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut got: Vec<Vec<u8>> = Vec::new();
        while got.len() < 2 {
            let mut bufs = [MsgBuffer::new(0), MsgBuffer::new(0)];
            let mut addrs = [sa(), sa()];
            let n = con.receive_batch(&mut bufs, &mut addrs).unwrap();
            for buf in bufs.iter().take(n) {
                got.push(buf.message().to_vec());
            }
            assert!(Instant::now() < deadline, "coalesced frames not delivered");
            if n == 0 {
                thread::sleep(Duration::from_millis(10));
            }
        }
        assert_eq!(got, vec![b"first".to_vec(), b"second".to_vec()]);
        assert!(con.fatal_error().is_none());
        srv.join().unwrap();
    }

    #[test]
    fn healthy_connection_sends_and_receives() {
        let payload = b"hello".to_vec();
        let (mut con, srv) = connect(move |mut ws| {
            ws.get_mut().set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            match ws.read() {
                Ok(Message::Binary(data)) => assert_eq!(&data[18..], b"hello"),
                other => panic!("expected datagram, got {:?}", other),
            }
        });
        let mut bufs = [MsgBuffer::new(0)];
        let mut addrs = [sa()];
        assert_eq!(con.receive_batch(&mut bufs, &mut addrs).unwrap(), 0);
        assert_eq!(con.send(&payload, PEER.parse().unwrap()).unwrap(), payload.len());
        srv.join().unwrap();
        assert!(con.fatal_error().is_none());
    }

    #[test]
    fn native_bind_detects_unspecified() {
        assert_eq!(native_ws_bind("ws://0.0.0.0:8080").as_deref(), Some("0.0.0.0:8080"));
        assert_eq!(native_ws_bind("ws://[::]:8080").as_deref(), Some("[::]:8080"));
        assert_eq!(native_ws_bind("ws://*:8080").as_deref(), Some("*:8080"));
        assert_eq!(native_ws_bind("ws-listen://127.0.0.1:9000").as_deref(), Some("127.0.0.1:9000"));
        assert!(native_ws_bind("ws://example.com:3210").is_none());
        assert!(native_ws_bind("3210").is_none());
    }

    #[test]
    fn native_ws_localhost_send_recv() {
        let mut server = WsNativeSocket::listen("ws-listen://127.0.0.1:0").expect("server listen");
        let server_addr = server.address().expect("server addr");
        let mut client = WsNativeSocket::listen("ws-listen://127.0.0.1:0").expect("client listen");
        // In production as_raw_fd is called by the event loop setup before any
        // send; it lazily spawns the socket threads (they must not exist before
        // daemonize forks). Trigger the same start here.
        let _ = client.as_raw_fd();
        client.send(b"hello-ws", server_addr).expect("send");

        let mut bufs: Vec<MsgBuffer> = (0..4).map(|_| MsgBuffer::new(100)).collect();
        let mut addrs = [SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)); 4];
        let start = Instant::now();
        let n = loop {
            let n = server.receive_batch(&mut bufs, &mut addrs).expect("recv");
            if n > 0 {
                break n;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "datagram never arrived");
            thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(n, 1);
        assert_eq!(bufs[0].message(), b"hello-ws");
        let from = addrs[0];

        server.send(b"pong-ws", from).expect("reply");
        let start = Instant::now();
        let n = loop {
            let n = client.receive_batch(&mut bufs, &mut addrs).expect("recv");
            if n > 0 {
                break n;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "reply never arrived");
            thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(n, 1);
        assert_eq!(bufs[0].message(), b"pong-ws");
        assert_eq!(addrs[0], mapped_addr(server_addr));
    }
}
