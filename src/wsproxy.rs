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
    collections::VecDeque,
    io::{self, Cursor, Read, Write},
    net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, TcpStream, UdpSocket},
    os::unix::io::{AsRawFd, RawFd},
    thread::spawn,
};
use tungstenite::{client::connect_with_config, protocol::{WebSocket, WebSocketConfig}, Message, accept, stream::{MaybeTlsStream, NoDelay}};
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
}
