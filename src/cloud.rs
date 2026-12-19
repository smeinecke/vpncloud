// VpnCloud - Peer-to-Peer VPN
// Copyright (C) 2015-2021  Dennis Schwerdel
// This software is licensed under GPL-3 or newer (see LICENSE.md)

use std::{
    cmp::{max, min},
    collections::HashMap,
    fmt,
    fs::{self, File},
    io::{self, Cursor, Seek, SeekFrom, Write},
    marker::PhantomData,
    net::{SocketAddr, ToSocketAddrs},
    path::Path,
    str::FromStr,
};

use rand::{
    random,
    seq::{IndexedRandom, SliceRandom},
};
use smallvec::{smallvec, SmallVec};

use crate::{
    beacon::BeaconSerializer,
    config::{Config, DEFAULT_PEER_TIMEOUT, DEFAULT_PORT},
    crypto::{is_init_message, Crypto, MessageResult, PeerCrypto},
    device::{Device, Type},
    error::Error,
    messages::{
        AddrList, NodeInfo, PeerInfo, MESSAGE_TYPE_CLOSE, MESSAGE_TYPE_DATA, MESSAGE_TYPE_KEEPALIVE,
        MESSAGE_TYPE_NODE_INFO,
    },
    net::{is_loopback_ip, mapped_addr, parse_listen, Socket},
    payload::Protocol,
    poll::{WaitImpl, WaitResult},
    port_forwarding::PortForwarding,
    table::ClaimTable,
    traffic::TrafficStats,
    types::{Address, Mode, NodeId, Range, RangeList},
    util::{
        addr_nice, bytes_to_hex, normalize_peer_addr, resolve, CtrlC, Duration, MsgBuffer, StatsdMsg, Time,
        TimeSource,
    },
};

pub type Hash = ahash::RandomState;

const MAX_RECONNECT_INTERVAL: u16 = 3600;
const RESOLVE_INTERVAL: Time = 300;
pub const STATS_INTERVAL: Time = 60;
const OWN_ADDRESS_RESET_INTERVAL: Time = 30;
/// Peer-learned own addresses stay published for this long without being
/// re-confirmed by gossip, then expire.
const LEARNED_ADDRESS_TTL: Time = 600;
const SPACE_BEFORE: usize = 100;
#[cfg(target_os = "linux")]
const RECV_BATCH_SIZE: usize = 16;
const SEND_BATCH_SIZE: usize = 16;

struct PeerData {
    addrs: AddrList,
    #[allow(dead_code)] //TODO: export in status
    last_seen: Time,
    timeout: Time,
    peer_timeout: u16,
    node_id: NodeId,
    crypto: PeerCrypto<NodeInfo>,
}

#[derive(Clone)]
pub struct ReconnectEntry {
    /// Unresolved peer names (one entry per group element) with the time the
    /// next re-resolution is due.
    pub(crate) address: Option<(Vec<String>, Time)>,
    /// Resolved peer addresses. With `prefer_order` this is a priority list:
    /// the first address is tried first and fallbacks only engage while the
    /// peer is not connected through any group address.
    pub(crate) resolved: AddrList,
    pub(crate) tries: u16,
    pub(crate) timeout: u16,
    pub(crate) next: Time,
    pub(crate) final_timeout: Option<Time>,
    /// When true, `resolved` is a priority group of alternative addresses for
    /// the same peer rather than independent endpoints.
    pub(crate) prefer_order: bool,
    /// Index into `resolved` of the address to try next. Starts at usize::MAX
    /// so the first rotation lands on index 0.
    pub(crate) try_index: usize,
}

/// Splits a `-c`/`--peer` argument into its comma-separated group elements,
/// normalizing each (scheme stripped, default port appended).
pub fn split_peer_group(add: &str) -> Vec<String> {
    add.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| normalize_peer_addr(s, DEFAULT_PORT))
        .collect()
}

/// Resolves every name of a peer group into one combined address list. Names
/// that fail to resolve are skipped with a warning. Addresses are stored
/// mapped so they compare equal to peer table keys.
fn resolve_peer_group(names: &[String]) -> AddrList {
    let mut resolved = AddrList::new();
    for name in names {
        match resolve(name as &str) {
            Ok(addrs) => resolved.extend(addrs.into_iter().map(mapped_addr)),
            Err(err) => warn!("Failed to resolve {}: {:?}", name, err),
        }
    }
    resolved
}

/// Buffers outgoing datagrams so they can be sent in one batched syscall.
///
/// The stage never waits for more datagrams: the event loop flushes it
/// whenever the kernel has no further work queued, so datagrams are only
/// batched when the node is behind anyway.
struct SendStage {
    bufs: Vec<MsgBuffer>,
    addrs: [SocketAddr; SEND_BATCH_SIZE],
    pending: usize,
}

impl SendStage {
    fn new() -> Self {
        Self {
            bufs: (0..SEND_BATCH_SIZE).map(|_| MsgBuffer::new(0)).collect(),
            addrs: [SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0); SEND_BATCH_SIZE],
            pending: 0,
        }
    }

    #[inline]
    fn is_full(&self) -> bool {
        self.pending >= SEND_BATCH_SIZE
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.pending == 0
    }

    /// Copies a datagram into the stage. The caller must ensure the stage
    /// is not full.
    #[inline]
    fn push(&mut self, addr: SocketAddr, data: &[u8]) {
        // HOT PATH
        debug_assert!(!self.is_full());
        let idx = self.pending;
        let buf = &mut self.bufs[idx];
        buf.clear();
        // Truncate like a kernel socket buffer would instead of panicking
        let len = data.len().min(buf.buffer().len());
        buf.set_length(len);
        buf.message_mut()[..len].copy_from_slice(&data[..len]);
        self.addrs[idx] = addr;
        self.pending += 1;
    }

    /// Sends all staged datagrams in a single batched syscall. Errors are
    /// logged and the remaining datagrams are dropped, matching the previous
    /// per-datagram best-effort behavior.
    fn flush<S: Socket>(&mut self, socket: &mut S) {
        if self.pending == 0 {
            return;
        }
        let count = self.pending;
        let mut msgs: SmallVec<[&[u8]; SEND_BATCH_SIZE]> = SmallVec::new();
        for buf in self.bufs.iter().take(count) {
            msgs.push(buf.message());
        }
        match socket.send_batch(&msgs, &self.addrs[..count]) {
            Ok(sent) if sent == count => (),
            Ok(sent) => error!("Only {} of {} batched datagrams were sent", sent, count),
            Err(e) => error!("IOError when sending batched datagrams: {}", e),
        }
        self.pending = 0;
    }
}

pub struct GenericCloud<D: Device, P: Protocol, S: Socket, TS: TimeSource> {
    node_id: NodeId,
    config: Config,
    learning: bool,
    broadcast: bool,
    peers: HashMap<SocketAddr, PeerData, Hash>,
    pub(crate) reconnect_peers: SmallVec<[ReconnectEntry; 3]>,
    own_addresses: AddrList,
    learned_addresses: HashMap<SocketAddr, Time, Hash>,
    pending_inits: HashMap<SocketAddr, PeerCrypto<NodeInfo>, Hash>,
    init_fail_log: HashMap<SocketAddr, Time, Hash>,
    table: ClaimTable<TS>,
    socket: S,
    device: D,
    claims: RangeList,
    crypto: Crypto,
    next_peers: Time,
    peer_timeout_publish: u16,
    update_freq: u16,
    stats_file: Option<File>,
    statsd_server: Option<String>,
    next_housekeep: Time,
    next_stats_out: Time,
    next_beacon: Time,
    next_own_address_reset: Time,
    port_forwarding: Option<PortForwarding>,
    traffic: TrafficStats,
    beacon_serializer: BeaconSerializer<TS>,
    broadcast_scratch: MsgBuffer,
    send_stage: SendStage,
    _dummy_p: PhantomData<P>,
    _dummy_ts: PhantomData<TS>,
}

impl<D: Device, P: Protocol, S: Socket, TS: TimeSource> GenericCloud<D, P, S, TS> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: &Config, socket: S, device: D, port_forwarding: Option<PortForwarding>, stats_file: Option<File>,
    ) -> Self {
        let (learning, broadcast) = match config.mode {
            Mode::Normal => match config.device_type {
                Type::Tap => (true, true),
                Type::Tun => (false, false),
            },
            Mode::Router => (false, false),
            Mode::Switch => (true, true),
            Mode::Hub => (false, true),
        };
        let mut claims = SmallVec::with_capacity(config.claims.len());
        for s in &config.claims {
            claims.push(try_fail!(Range::from_str(s), "Invalid subnet format: {} ({})", s));
        }
        if device.get_type() == Type::Tun && config.auto_claim {
            match device.get_ip() {
                Ok(ip) => {
                    let range = Range { base: Address::from_ipv4(ip), prefix_len: 32 };
                    info!("Auto-claiming {} due to interface address", range);
                    claims.push(range);
                }
                Err(Error::DeviceIo(_, e)) if e.kind() == io::ErrorKind::AddrNotAvailable => {
                    info!("No address set on interface.")
                }
                Err(e) => error!("{}", e),
            }
        }
        let now = TS::now();
        let update_freq = min(config.get_keepalive(), u16::MAX as Duration) as u16;
        let node_id = random();
        let crypto = try_fail!(Crypto::new(node_id, &config.crypto), "Invalid crypto configuration: {}");
        let beacon_key = config.beacon_password.as_ref().map(|s| s.as_bytes()).unwrap_or(&[]);
        let mut res = GenericCloud {
            node_id,
            peers: HashMap::default(),
            claims,
            learning,
            broadcast,
            pending_inits: HashMap::default(),
            init_fail_log: HashMap::default(),
            reconnect_peers: SmallVec::new(),
            own_addresses: SmallVec::new(),
            learned_addresses: HashMap::default(),
            peer_timeout_publish: min(config.peer_timeout, u16::MAX as Duration) as u16,
            table: ClaimTable::new(config.switch_timeout as Duration, config.peer_timeout as Duration),
            socket,
            device,
            next_peers: now,
            update_freq,
            stats_file,
            statsd_server: config.statsd_server.clone(),
            next_housekeep: now,
            next_stats_out: now + STATS_INTERVAL,
            next_beacon: now,
            next_own_address_reset: now,
            port_forwarding,
            traffic: TrafficStats::default(),
            beacon_serializer: BeaconSerializer::new(beacon_key),
            broadcast_scratch: MsgBuffer::new(100),
            send_stage: SendStage::new(),
            crypto,
            config: config.clone(),
            _dummy_p: PhantomData,
            _dummy_ts: PhantomData,
        };
        res.initialize();
        res
    }

    #[inline]
    pub fn ifname(&self) -> &str {
        self.device.ifname()
    }

    /// Sends the message to all peers
    ///
    /// Failures for single peers are logged and skipped so that one failing
    /// peer cannot prevent delivery to the remaining peers.
    #[inline]
    fn broadcast_msg(&mut self, type_: u8, msg: &mut MsgBuffer) -> Result<(), Error> {
        debug!("Broadcasting message type {}, {:?} bytes to {} peers", type_, msg.len(), self.peers.len());
        // The addresses are collected first so that the scratch buffer and
        // the send stage can be borrowed without an active peer borrow
        let addrs: SmallVec<[SocketAddr; 16]> = self.peers.keys().copied().collect();
        for addr in addrs {
            // Reuse the scratch buffer across broadcasts instead of allocating
            // a fresh zeroed 64k buffer for every broadcast message
            let peer = match self.peers.get_mut(&addr) {
                Some(peer) => peer,
                None => continue,
            };
            {
                let msg_data = &mut self.broadcast_scratch;
                msg_data.set_start(msg.get_start());
                msg_data.set_length(msg.len());
                msg_data.message_mut().clone_from_slice(msg.message());
                // A single failing peer must not abort the broadcast for all
                // other peers, so errors are only logged here
                if let Err(err) = peer.crypto.send_message(type_, msg_data) {
                    error!("Failed to encrypt broadcast for {}: {}", addr_nice(addr), err);
                    continue;
                }
                self.traffic.count_out_traffic(addr, msg_data.len());
            }
            if self.send_stage.is_full() {
                self.send_stage.flush(&mut self.socket);
            }
            self.send_stage.push(addr, self.broadcast_scratch.message());
        }
        Ok(())
    }

    /// Stages a datagram for sending. Staged datagrams are sent in batches
    /// by `flush_sends`, which must run before the event loop blocks.
    #[inline]
    fn stage_send(&mut self, addr: SocketAddr, data: &[u8]) {
        // HOT PATH
        if self.send_stage.is_full() {
            self.flush_sends();
        }
        self.send_stage.push(addr, data);
    }

    /// Sends all staged datagrams in a single batched syscall.
    fn flush_sends(&mut self) {
        self.send_stage.flush(&mut self.socket);
    }

    /// Returns whether datagrams are staged for sending
    #[inline]
    fn has_pending_sends(&self) -> bool {
        !self.send_stage.is_empty()
    }

    #[inline]
    fn send_to(&mut self, addr: SocketAddr, msg: &mut MsgBuffer) -> Result<(), Error> {
        // HOT PATH
        debug!("Sending msg with {} bytes to {}", msg.len(), addr);
        self.traffic.count_out_traffic(addr, msg.len());
        self.stage_send(addr, msg.message());
        Ok(())
    }

    #[inline]
    fn send_msg(&mut self, addr: SocketAddr, type_: u8, msg: &mut MsgBuffer) -> Result<(), Error> {
        // HOT PATH
        debug!("Sending msg with {} bytes to {}", msg.len(), addr);
        let peer = match self.peers.get_mut(&addr) {
            Some(peer) => peer,
            None => return Err(Error::Message("Sending to node that is not a peer")),
        };
        peer.crypto.send_message(type_, msg)?;
        self.send_to(addr, msg)
    }

    /// Computes the locally detected addresses: configured advertise
    /// addresses, the socket address and port-forwarded addresses. Addresses
    /// learned from peers (they report which address they see us under) are
    /// deliberately not part of this set.
    fn detect_own_addresses(&self) -> io::Result<AddrList> {
        let socket_addr = self.socket.address().map(mapped_addr)?;
        let mut addrs = AddrList::new();
        // 1) Specified advertise addresses
        for addr in &self.config.advertise_addresses {
            addrs.push(parse_listen(addr, socket_addr.port()));
        }
        // 2) Address of UDP socket
        addrs.push(socket_addr);
        // 3) Addresses from port forwarding
        if let Some(ref pfw) = self.port_forwarding {
            addrs.push(pfw.get_internal_ip().into());
            addrs.push(pfw.get_external_ip().into());
        }
        Ok(addrs)
    }

    /// Compares two address lists as sets - reordering (e.g. a learned
    /// address becoming detected) must not count as a change.
    fn same_addr_list(a: &[SocketAddr], b: &[SocketAddr]) -> bool {
        a.len() == b.len() && a.iter().all(|addr| b.contains(addr))
    }

    pub fn reset_own_addresses(&mut self) -> io::Result<()> {
        // Rebuild the detected part but keep peer-learned addresses so that
        // periodic resets do not oscillate the published set. Learned
        // addresses expire: stale entries must not be published forever.
        let now = TS::now();
        self.learned_addresses.retain(|_, t| now - *t < LEARNED_ADDRESS_TTL);
        let mut addrs = self.detect_own_addresses()?;
        for addr in self.learned_addresses.keys() {
            if !addrs.contains(addr) {
                addrs.push(*addr);
            }
        }
        debug!("Own addresses: {:?}", addrs);
        self.own_addresses = addrs;
        Ok(())
    }

    /// Returns the number of peers
    #[allow(dead_code)]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Adds a peer to the reconnect list
    ///
    /// This method adds a peer to the list of nodes to reconnect to. A periodic task will try to
    /// connect to the peer if it is not already connected.
    pub fn add_reconnect_peer(&mut self, add: String) {
        let now = TS::now();
        let names = split_peer_group(&add);
        let resolved = resolve_peer_group(&names);
        self.reconnect_peers.push(ReconnectEntry {
            prefer_order: names.len() > 1,
            address: Some((names, now)),
            tries: 0,
            timeout: 1,
            resolved,
            next: now,
            final_timeout: None,
            try_index: usize::MAX,
        })
    }

    /// Connects to a node given by its address
    ///
    /// This method connects to node by sending a `Message::Init` to it. If `addr` is a name that
    /// resolves to multiple addresses, one message is sent to each of them.
    /// If the node is already a connected peer or the address is blacklisted, no message is sent.
    ///
    /// # Errors
    /// This method returns `Error::NameError` if the address is a name that fails to resolve.
    pub fn connect<Addr: ToSocketAddrs + fmt::Debug + Clone>(&mut self, addr: Addr) -> Result<(), Error> {
        let addrs = resolve(&addr)?.into_iter().map(mapped_addr).collect::<SmallVec<[SocketAddr; 3]>>();
        for addr in &addrs {
            if self.own_addresses.contains(addr)
                || self.peers.contains_key(addr)
                || self.pending_inits.contains_key(addr)
            {
                return Ok(());
            }
        }
        if !addrs.is_empty() {
            self.config.call_hook(
                "peer_connecting",
                vec![("PEER", format!("{:?}", addr_nice(addrs[0]))), ("IFNAME", self.device.ifname().to_owned())],
                true,
            );
        }
        // Send a message to each resolved address
        for a in addrs {
            // Ignore error this time
            self.connect_sock(a).ok();
        }
        Ok(())
    }

    fn create_node_info(&self) -> NodeInfo {
        let mut peers = smallvec![];
        for peer in self.peers.values() {
            peers.push(PeerInfo { node_id: Some(peer.node_id), addrs: peer.addrs.clone() })
        }
        if peers.len() > 20 {
            let mut rng = rand::rng();
            let _ = peers.partial_shuffle(&mut rng, 20);
            peers.truncate(20);
        }
        NodeInfo {
            node_id: self.node_id,
            peers,
            claims: self.claims.clone(),
            peer_timeout: Some(self.peer_timeout_publish),
            addrs: self.own_addresses.clone(),
        }
    }

    fn connect_sock(&mut self, addr: SocketAddr) -> Result<(), Error> {
        let addr = mapped_addr(addr);
        if self.peers.contains_key(&addr)
            || self.own_addresses.contains(&addr)
            || self.pending_inits.contains_key(&addr)
        {
            return Ok(());
        }
        debug!("Connecting to {:?}", addr);
        let payload = self.create_node_info();
        let mut peer_crypto = self.crypto.peer_instance(payload);
        let mut msg = MsgBuffer::new(SPACE_BEFORE);
        peer_crypto.initialize(&mut msg)?;
        self.pending_inits.insert(addr, peer_crypto);
        self.send_to(addr, &mut msg)
    }

    fn crypto_housekeep(&mut self) -> Result<(), Error> {
        let mut msg = MsgBuffer::new(SPACE_BEFORE);
        let mut del: SmallVec<[SocketAddr; 4]> = smallvec![];
        for addr in self.pending_inits.keys().copied().collect::<SmallVec<[SocketAddr; 4]>>() {
            msg.clear();
            match self.pending_inits.get_mut(&addr).unwrap().every_second(&mut msg) {
                Err(_) => del.push(addr),
                Ok(MessageResult::None) => (),
                Ok(MessageResult::Reply) => self.send_to(addr, &mut msg)?,
                Ok(_) => unreachable!(),
            }
        }
        for addr in self.peers.keys().copied().collect::<SmallVec<[SocketAddr; 16]>>() {
            msg.clear();
            match self.peers.get_mut(&addr).unwrap().crypto.every_second(&mut msg) {
                Err(_) => del.push(addr),
                Ok(MessageResult::None) => (),
                Ok(MessageResult::Reply) => self.send_to(addr, &mut msg)?,
                Ok(_) => unreachable!(),
            }
        }
        for addr in del {
            self.pending_inits.remove(&addr);
            if self.peers.remove(&addr).is_some() {
                self.connect_sock(addr)?;
            }
        }
        Ok(())
    }

    fn reconnect_to_peers(&mut self) -> Result<(), Error> {
        let now = TS::now();
        // Bookkeeping first, then the due attempts: attempts need &mut self for
        // connect, so they are collected here and run below.
        let mut attempts: SmallVec<[AddrList; 3]> = smallvec![];
        for entry in &mut self.reconnect_peers {
            // Wait out an in-flight handshake to any group address before
            // rotating to a fallback address
            if entry.resolved.iter().any(|addr| self.pending_inits.contains_key(addr)) {
                entry.next = now + 1;
                continue;
            }
            // Schedule for next second if the peer is connected through any
            // group address
            if entry.resolved.iter().any(|addr| self.peers.contains_key(addr)) {
                entry.tries = 0;
                entry.timeout = 1;
                entry.try_index = usize::MAX;
                entry.next = now + 1;
                continue;
            }
            // Resolve entries anew
            if let Some((ref names, ref mut next_resolve)) = entry.address {
                if *next_resolve <= now {
                    entry.resolved = resolve_peer_group(names);
                    *next_resolve = now + RESOLVE_INTERVAL;
                }
            }
            // Ignore if next attempt is already in the future
            if entry.next > now {
                continue;
            }
            // Due for a connect attempt: priority groups rotate to the next
            // address (wrapping from usize::MAX lands on index 0 for the
            // first attempt), plain entries try all resolved addresses
            if entry.prefer_order {
                if !entry.resolved.is_empty() {
                    entry.try_index = entry.try_index.wrapping_add(1) % entry.resolved.len();
                    let mut addrs = AddrList::new();
                    addrs.push(entry.resolved[entry.try_index]);
                    attempts.push(addrs);
                }
            } else {
                attempts.push(entry.resolved.clone());
            }
            // Exponential back-off: every 10 tries, the interval doubles
            entry.tries += 1;
            if entry.tries > 10 {
                entry.tries = 0;
                entry.timeout *= 2;
            }
            // Maximum interval is one hour
            if entry.timeout > MAX_RECONNECT_INTERVAL {
                entry.timeout = MAX_RECONNECT_INTERVAL;
            }
            // Schedule next connection attempt
            entry.next = now + Time::from(entry.timeout);
        }
        self.reconnect_peers.retain(|e| e.final_timeout.unwrap_or(now) >= now);
        for addrs in attempts {
            self.connect(&addrs as &[SocketAddr])?;
        }
        Ok(())
    }

    fn housekeep(&mut self) -> Result<(), Error> {
        let now = TS::now();
        let mut buffer = MsgBuffer::new(SPACE_BEFORE);
        let mut del: SmallVec<[SocketAddr; 3]> = SmallVec::new();
        for (&addr, data) in &self.peers {
            if data.timeout < now {
                del.push(addr);
            }
        }
        for addr in del {
            info!("Forgot peer {} due to timeout", addr_nice(addr));
            self.peers.remove(&addr);
            self.table.remove_claims(addr);
            self.connect_sock(addr)?; // Try to reconnect
        }
        self.table.housekeep();
        self.init_fail_log.retain(|_, t| now - *t < 300);
        self.crypto_housekeep()?;
        // Periodically extend the port-forwarding
        if let Some(ref mut pfw) = self.port_forwarding {
            pfw.check_extend();
        }
        let now = TS::now();
        // Periodically send peer list to peers
        if self.next_peers <= now {
            debug!("Send peer list to all peers");
            let info = self.create_node_info();
            info.encode(&mut buffer)?;
            self.broadcast_msg(MESSAGE_TYPE_NODE_INFO, &mut buffer)?;
            // Reschedule for next update
            let min_peer_timeout = self.peers.iter().map(|p| p.1.peer_timeout).min().unwrap_or(DEFAULT_PEER_TIMEOUT);
            let interval = min(self.update_freq, max((min_peer_timeout / 2).saturating_sub(60), 1));
            self.next_peers = now + Time::from(interval);
        }
        self.reconnect_to_peers()?;
        if self.next_stats_out < now {
            // Write out the statistics
            self.write_out_stats().map_err(|err| Error::FileIo("Failed to write stats file", err))?;
            self.send_stats_to_statsd()?;
            self.next_stats_out = now + STATS_INTERVAL;
            self.traffic.period(Some(5));
        }
        if let Some(peers) = self.beacon_serializer.get_cmd_results() {
            debug!("Loaded beacon with peers: {:?}", peers);
            for peer in peers {
                self.connect_sock(peer)?;
            }
        }
        if self.next_beacon < now {
            self.store_beacon()?;
            self.load_beacon()?;
            self.next_beacon = now + Time::from(self.config.beacon_interval);
        }
        // Periodically re-detect local addresses to pick up dynamic address
        // changes (upstream issue dswd/vpncloud#326). Note this only sees
        // locally visible addresses: an ISP-side change behind NAT still
        // relies on peer timeouts and peer-learned addresses.
        if self.next_own_address_reset <= now {
            let prev = self.own_addresses.clone();
            self.reset_own_addresses().map_err(|err| Error::SocketIo("Failed to get own addresses", err))?;
            if !Self::same_addr_list(&self.own_addresses, &prev) {
                info!("Local addresses changed, publishing update: {:?}", self.own_addresses);
                let info = self.create_node_info();
                info.encode(&mut buffer)?;
                self.broadcast_msg(MESSAGE_TYPE_NODE_INFO, &mut buffer)?;
                self.reconnect_to_peers()?;
            }
            self.next_own_address_reset = now + OWN_ADDRESS_RESET_INTERVAL;
        }
        Ok(())
    }

    /// Stores the beacon
    fn store_beacon(&mut self) -> Result<(), Error> {
        if let Some(ref path) = self.config.beacon_store {
            if self.own_addresses.is_empty() {
                return Ok(());
            }
            let peers: SmallVec<[SocketAddr; 3]> =
                self.own_addresses.sample(&mut rand::rng(), 3).cloned().collect();
            if let Some(path) = path.strip_prefix('|') {
                self.beacon_serializer
                    .write_to_cmd(&peers, path)
                    .map_err(|e| Error::BeaconIo("Failed to call beacon command", e))?;
            } else {
                self.beacon_serializer
                    .write_to_file(&peers, path)
                    .map_err(|e| Error::BeaconIo("Failed to write beacon to file", e))?;
            }
        }
        Ok(())
    }

    /// Loads the beacon
    fn load_beacon(&mut self) -> Result<(), Error> {
        let peers;
        if let Some(ref path) = self.config.beacon_load {
            if let Some(path) = path.strip_prefix('|') {
                self.beacon_serializer
                    .read_from_cmd(path, Some(50))
                    .map_err(|e| Error::BeaconIo("Failed to call beacon command", e))?;
                return Ok(());
            } else {
                peers = self
                    .beacon_serializer
                    .read_from_file(path, Some(50))
                    .map_err(|e| Error::BeaconIo("Failed to read beacon from file", e))?;
            }
        } else {
            return Ok(());
        }
        debug!("Loaded beacon with peers: {:?}", peers);
        for peer in peers {
            self.connect_sock(peer)?;
        }
        Ok(())
    }

    /// Writes out the statistics to a file
    fn write_out_stats(&mut self) -> Result<(), io::Error> {
        if let Some(ref mut f) = self.stats_file {
            debug!("Writing out stats");
            f.seek(SeekFrom::Start(0))?;
            f.set_len(0)?;
            writeln!(f, "peers:")?;
            let now = TS::now();
            for (addr, data) in &self.peers {
                writeln!(
                    f,
                    "  - \"{}\": {{ ttl_secs: {}, crypto: {} }}",
                    addr_nice(*addr),
                    (data.timeout - now).max(0),
                    data.crypto.algorithm_name()
                )?;
            }
            writeln!(f)?;
            self.table.write_out(f)?;
            writeln!(f)?;
            self.traffic.write_out(f)?;
            writeln!(f)?;
        }
        Ok(())
    }

    /// Sends the statistics to a statsd endpoint
    fn send_stats_to_statsd(&mut self) -> Result<(), Error> {
        if let Some(ref endpoint) = self.statsd_server {
            let peer_traffic = self.traffic.total_peer_traffic();
            let payload_traffic = self.traffic.total_payload_traffic();
            let dropped = &self.traffic.dropped;
            let prefix = self.config.statsd_prefix.as_ref().map(|s| s as &str).unwrap_or("vpncloud");
            let msg = StatsdMsg::new()
                .with_ns(prefix, |msg| {
                    msg.add("peer_count", self.peers.len(), "g");
                    msg.add("table_cache_entries", self.table.cache_len(), "g");
                    msg.add("table_claims", self.table.claim_len(), "g");
                    msg.with_ns("traffic", |msg| {
                        msg.with_ns("protocol", |msg| {
                            msg.with_ns("inbound", |msg| {
                                msg.add("bytes", peer_traffic.in_bytes, "c");
                                msg.add("packets", peer_traffic.in_packets, "c");
                            });
                            msg.with_ns("outbound", |msg| {
                                msg.add("bytes", peer_traffic.out_bytes, "c");
                                msg.add("packets", peer_traffic.out_packets, "c");
                            });
                        });
                        msg.with_ns("payload", |msg| {
                            msg.with_ns("inbound", |msg| {
                                msg.add("bytes", payload_traffic.in_bytes, "c");
                                msg.add("packets", payload_traffic.in_packets, "c");
                            });
                            msg.with_ns("outbound", |msg| {
                                msg.add("bytes", payload_traffic.out_bytes, "c");
                                msg.add("packets", payload_traffic.out_packets, "c");
                            });
                        });
                    });
                    msg.with_ns("invalid_protocol_traffic", |msg| {
                        msg.add("bytes", dropped.in_bytes, "c");
                        msg.add("packets", dropped.in_packets, "c");
                    });
                    msg.with_ns("dropped_payload", |msg| {
                        msg.add("bytes", dropped.out_bytes, "c");
                        msg.add("packets", dropped.out_packets, "c");
                    });
                })
                .build();
            let msg_data = msg.as_bytes();
            let addrs = resolve(endpoint)?;
            if let Some(addr) = addrs.first() {
                match self.socket.send(msg_data, *addr) {
                    Ok(written) if written == msg_data.len() => Ok(()),
                    Ok(_) => Err(Error::Socket("Sent out truncated packet")),
                    Err(e) => Err(Error::SocketIo("IOError when sending", e)),
                }?
            } else {
                error!("Failed to resolve statsd server {}", endpoint);
            }
        }
        Ok(())
    }

    pub fn handle_interface_data(&mut self, data: &mut MsgBuffer) -> Result<(), Error> {
        // HOT PATH
        let (src, dst) = P::parse(data.message())?;
        debug!("Read data from interface: src: {}, dst: {}, {} bytes", src, dst, data.len());
        self.traffic.count_out_payload(dst, src, data.len());
        match self.table.lookup(dst) {
            Some(addr) => {
                if !self.peers.contains_key(&addr) {
                    // COLD PATH
                    // If the peer is not actually connected, remove the entry in the table and try
                    // to reconnect.
                    warn!("Destination for {} not found in peers: {}", dst, addr_nice(addr));
                    self.table.remove_claims(addr);
                    self.connect_sock(addr)?;
                    return Ok(());
                }
                // HOT PATH
                // Peer found for destination
                debug!("Found destination for {} => {}", dst, addr);
                self.send_msg(addr, MESSAGE_TYPE_DATA, data)?;
            }
            None => {
                // COLD PATH
                if self.broadcast {
                    debug!("No destination for {} found, broadcasting", dst);
                    self.broadcast_msg(MESSAGE_TYPE_DATA, data)?;
                } else {
                    debug!("No destination for {} found, dropping", dst);
                    self.traffic.count_dropped_payload(data.len());
                }
            }
        }
        Ok(())
    }

    fn add_new_peer(&mut self, addr: SocketAddr, info: NodeInfo) -> Result<(), Error> {
        info!("Added peer {}", addr_nice(addr));
        self.config.call_hook(
            "peer_connected",
            vec![
                ("PEER", format!("{:?}", addr_nice(addr))),
                ("IFNAME", self.device.ifname().to_owned()),
                ("CLAIMS", info.claims.iter().map(|r| format!("{:?}", r)).collect::<Vec<String>>().join(" ")),
                ("NODE_ID", bytes_to_hex(&info.node_id)),
            ],
            true,
        );
        if let Some(init) = self.pending_inits.remove(&addr) {
            self.peers.insert(
                addr,
                PeerData {
                    addrs: info.addrs.clone(),
                    crypto: init,
                    node_id: info.node_id,
                    peer_timeout: info.peer_timeout.unwrap_or(DEFAULT_PEER_TIMEOUT),
                    last_seen: TS::now(),
                    timeout: TS::now() + self.config.peer_timeout as Time,
                },
            );
            self.update_peer_info(addr, Some(info))?;
            // Gossip the new peer immediately at the next housekeep tick
            // instead of waiting up to the full periodic interval - rapid
            // propagation matters most when a restarted node rejoins the mesh
            // under a new endpoint. Join storms still coalesce into one
            // broadcast per tick.
            self.next_peers = TS::now();
        } else {
            error!("No init for new peer {}", addr_nice(addr));
        }
        Ok(())
    }

    fn remove_peer(&mut self, addr: SocketAddr) {
        if let Some(peer) = self.peers.remove(&addr) {
            info!("Closing connection to {}", addr_nice(addr));
            self.table.remove_claims(addr);
            self.config.call_hook(
                "peer_disconnected",
                vec![
                    ("PEER", format!("{:?}", addr)),
                    ("IFNAME", self.device.ifname().to_owned()),
                    ("NODE_ID", bytes_to_hex(&peer.node_id)),
                ],
                true,
            );
        }
    }

    fn connect_to_peers(&mut self, peers: &[PeerInfo]) -> Result<(), Error> {
        'outer: for peer in peers {
            for addr in &peer.addrs {
                if self.peers.contains_key(addr) {
                    continue 'outer;
                }
            }
            if let Some(node_id) = peer.node_id {
                if self.node_id == node_id {
                    // Check addresses and add addresses that we don't know to own addresses
                    for addr in &peer.addrs {
                        self.learned_addresses.insert(*addr, TS::now());
                        if !self.own_addresses.contains(addr) {
                            self.own_addresses.push(*addr)
                        }
                    }
                    continue 'outer;
                }
                for p in self.peers.values() {
                    if p.node_id == node_id {
                        continue 'outer;
                    }
                }
            }
            self.connect(&peer.addrs as &[SocketAddr])?;
        }
        Ok(())
    }

    fn update_peer_info(&mut self, addr: SocketAddr, info: Option<NodeInfo>) -> Result<(), Error> {
        if let Some(peer) = self.peers.get_mut(&addr) {
            peer.last_seen = TS::now();
            peer.timeout = TS::now() + self.config.peer_timeout as Time;
            if let Some(info) = &info {
                // Update peer addresses, always add seen address
                peer.addrs.clear();
                peer.addrs.push(addr);
                for addr in &info.addrs {
                    if !peer.addrs.contains(addr) {
                        peer.addrs.push(*addr);
                    }
                }
            }
        } else {
            error!("Received peer update from non peer {}", addr_nice(addr));
            return Ok(());
        }
        if let Some(info) = info {
            debug!("Adding claims of peer {}: {:?}", addr_nice(addr), info.claims);
            self.table.set_claims(addr, info.claims);
            debug!("Received {} peers from {}: {:?}", info.peers.len(), addr_nice(addr), info.peers);
            self.connect_to_peers(&info.peers)?;
        }
        Ok(())
    }

    fn handle_payload_from(&mut self, peer: SocketAddr, data: &mut MsgBuffer) -> Result<(), Error> {
        // HOT PATH
        let (src, dst) = P::parse(data.message())?;
        let len = data.len();
        debug!("Writing data to device: {} bytes", len);
        self.traffic.count_in_payload(src, dst, len);
        if let Err(e) = self.device.write(data) {
            error!("Failed to send via device: {}", e);
            return Err(e);
        }
        if self.learning {
            // Learn single address
            self.table.cache(src, peer);
        }
        Ok(())
    }

    fn handle_message(
        &mut self, src: SocketAddr, msg_result: MessageResult<NodeInfo>, data: &mut MsgBuffer,
    ) -> Result<(), Error> {
        // HOT PATH
        match msg_result {
            MessageResult::Message(type_) => {
                // HOT PATH
                match type_ {
                    MESSAGE_TYPE_DATA => {
                        // HOT PATH
                        self.handle_payload_from(src, data)?
                    }
                    MESSAGE_TYPE_NODE_INFO => {
                        // COLD PATH
                        let info = match NodeInfo::decode(Cursor::new(data.message())) {
                            Ok(val) => val,
                            Err(err) => {
                                self.traffic.count_invalid_protocol(data.len());
                                return Err(err);
                            }
                        };
                        self.update_peer_info(src, Some(info))?
                    }
                    MESSAGE_TYPE_KEEPALIVE => {
                        // COLD PATH
                        self.update_peer_info(src, None)?
                    }
                    MESSAGE_TYPE_CLOSE => {
                        // COLD PATH
                        self.remove_peer(src)
                    }
                    _ => {
                        // COLD PATH
                        self.traffic.count_invalid_protocol(data.len());
                        return Err(Error::Message("Unknown message type"));
                    }
                }
            }
            MessageResult::Initialized(info) => {
                // COLD PATH
                self.add_new_peer(src, info)?
            }
            MessageResult::InitializedWithReply(info) => {
                // COLD PATH
                self.add_new_peer(src, info)?;
                self.send_to(src, data)?
            }
            MessageResult::Reply => {
                // COLD PATH
                self.send_to(src, data)?
            }
            MessageResult::None => {
                // COLD PATH
            }
        }
        Ok(())
    }

    pub fn handle_net_message(&mut self, src: SocketAddr, data: &mut MsgBuffer) -> Result<(), Error> {
        // HOT PATH
        let src = mapped_addr(src);
        if is_loopback_ip(&src.ip()) {
            // COLD PATH
            debug!("Dropping packet from loopback address {}", src);
            return Ok(());
        }
        debug!("Received {} bytes from {}", data.len(), src);
        let msg_result = if let Some(init) = self.pending_inits.get_mut(&src) {
            // COLD PATH
            init.handle_message(data)
        } else if is_init_message(data.message()) {
            // COLD PATH
            let mut result = None;
            if let Some(peer) = self.peers.get_mut(&src) {
                if peer.crypto.has_init() {
                    result = Some(peer.crypto.handle_message(data))
                }
            }
            if let Some(result) = result {
                result
            } else {
                let mut init = self.crypto.peer_instance(self.create_node_info());
                let msg_result = init.handle_message(data);
                match msg_result {
                    Ok(res) => {
                        self.config.call_hook(
                            "peer_connecting",
                            vec![
                                ("PEER", format!("{:?}", addr_nice(src))),
                                ("IFNAME", self.device.ifname().to_owned()),
                            ],
                            true,
                        );
                        self.pending_inits.insert(src, init);
                        Ok(res)
                    }
                    Err(err) => {
                        self.traffic.count_invalid_protocol(data.len());
                        return Err(err);
                    }
                }
            }
        } else if let Some(peer) = self.peers.get_mut(&src) {
            // HOT PATH
            peer.crypto.handle_message(data)
        } else {
            // COLD PATH
            info!("Ignoring non-init message from unknown peer {}", addr_nice(src));
            self.traffic.count_invalid_protocol(data.len());
            return Ok(());
        };
        // HOT PATH
        match msg_result {
            Ok(val) => {
                // HOT PATH
                self.handle_message(src, val, data)
            }
            Err(err) => {
                // COLD PATH
                self.traffic.count_invalid_protocol(data.len());
                Err(err)
            }
        }
    }

    fn initialize(&mut self) {
        if let Err(err) = self.reset_own_addresses() {
            error!("Failed to obtain local addresses: {}", err)
        }
    }

    fn process_socket_message(&mut self, src: SocketAddr, buffer: &mut MsgBuffer) {
        // HOT PATH
        self.traffic.count_in_traffic(src, buffer.len());
        match self.handle_net_message(src, buffer) {
            Err(e @ Error::CryptoInitFatal(_)) => {
                // COLD PATH
                debug!("Fatal crypto init error from {}: {}", src, e);
                // A peer retrying a fatally failing init would flood the log
                // once per datagram; log at info level at most once a minute
                // per source and demote repeats to debug.
                let now = TS::now();
                let logged = self.init_fail_log.get(&src).is_some_and(|&t| now - t < 60);
                if logged {
                    debug!("Closing pending connection to {} due to error in crypto init", addr_nice(src));
                } else {
                    info!("Closing pending connection to {} due to error in crypto init", addr_nice(src));
                    self.init_fail_log.insert(src, now);
                }
                self.pending_inits.remove(&src);
                self.config.call_hook(
                    "peer_disconnected",
                    vec![("PEER", format!("{:?}", addr_nice(src))), ("IFNAME", self.device.ifname().to_owned())],
                    true,
                );
            }
            Err(e @ Error::CryptoInit(_)) => {
                // COLD PATH
                debug!("Recoverable init error from {}: {}", src, e);
                info!("Ignoring invalid init message from peer {}", addr_nice(src));
            }
            Err(e) => {
                // COLD PATH
                error!("{}", e);
            }
            Ok(_) => {} // HOT PATH
        }
    }

    #[cfg(any(test, not(target_os = "linux")))]
    fn handle_socket_event(&mut self, buffer: &mut MsgBuffer) {
        // HOT PATH
        let src = try_fail!(self.socket.receive(buffer), "Failed to read from network socket: {}");
        self.process_socket_message(src, buffer);
    }

    /// Receives a batch of datagrams in a single syscall and processes each.
    #[cfg(target_os = "linux")]
    fn handle_socket_batch(&mut self, buffers: &mut [MsgBuffer], addrs: &mut [SocketAddr]) {
        // HOT PATH
        match self.socket.receive_batch(buffers, addrs) {
            Ok(count) => {
                for i in 0..count {
                    self.process_socket_message(addrs[i], &mut buffers[i]);
                }
            }
            Err(e) => error!("Failed to read from network socket: {}", e),
        }
    }

    #[cfg(target_os = "linux")]
    fn handle_device_event(&mut self, buffers: &mut [MsgBuffer]) {
        // HOT PATH
        // Drain fully instead of reading one batch per wakeup: a full batch
        // means more data is queued - either on the device or as leftover GSO
        // segments - and epoll being level-triggered cannot wake us again for
        // segments that only exist in userspace. The cap bounds how long the
        // socket side can be starved; hitting it implies a saturated device
        // queue, so epoll will wake us again right away.
        for _ in 0..64 {
            let count = try_fail!(self.device.read_batch(buffers), "Failed to read from device: {}");
            for buffer in buffers.iter_mut().take(count) {
                if let Err(e) = self.handle_interface_data(buffer) {
                    error!("{}", e);
                }
            }
            if count < buffers.len() {
                break;
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn handle_device_event(&mut self, buffer: &mut MsgBuffer) {
        // HOT PATH
        try_fail!(self.device.read(buffer), "Failed to read from device: {}");
        if let Err(e) = self.handle_interface_data(buffer) {
            error!("{}", e);
        }
    }

    /// The main method of the node
    ///
    /// This method will use epoll to wait in the sockets and the device at the same time.
    /// It will read from the sockets, decode and decrypt the message and then call the
    /// `handle_net_message` method. It will also read from the device and call
    /// `handle_interface_data` for each packet read.
    /// Also, this method will call `housekeep` every second.
    pub fn run(&mut self) {
        let ctrlc = CtrlC::new();
        let mut waiter = try_fail!(
            WaitImpl::new(self.socket.as_raw_fd(), self.device.as_raw_fd(), 1000),
            "Failed to setup poll: {}"
        );
        let mut buffer = MsgBuffer::new(SPACE_BEFORE);
        #[cfg(target_os = "linux")]
        let mut batch_buffers: Vec<MsgBuffer> = (0..RECV_BATCH_SIZE).map(|_| MsgBuffer::new(SPACE_BEFORE)).collect();
        #[cfg(target_os = "linux")]
        let mut batch_addrs = [SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0); RECV_BATCH_SIZE];
        let mut poll_error = false;
        self.config.call_hook("vpn_started", vec![("IFNAME", self.device.ifname())], true);
        loop {
            // COLD PATH: a connection-oriented underlay (e.g. a websocket
            // proxy connection) cannot recover once its connection dies.
            // Exit so a supervisor (systemd Restart=on-failure) can start a
            // fresh daemon with a new connection. Shutdown hooks, beacon
            // cleanup and ifdown are skipped on purpose: there is no
            // graceful peer shutdown over a dead underlay.
            if let Some(err) = self.socket.fatal_error() {
                fail!("Lost connection to network underlay: {}", err);
            }
            // HOT PATH
            // While datagrams are staged for sending, the wait must not block:
            // it only probes for further work. Once the kernel has no more
            // events queued the probe times out and the staged datagrams are
            // flushed in one batch before the loop can block again.
            let evt = if self.has_pending_sends() { waiter.wait_timeout(0) } else { waiter.wait_timeout(1000) };
            match evt {
                WaitResult::Error(err) => {
                    // COLD PATH
                    if poll_error {
                        fail!("Poll wait failed again: {}", err);
                    }
                    debug!("Poll wait failed: {}, retrying...", err);
                    poll_error = true;
                }
                WaitResult::Timeout => self.flush_sends(),
                WaitResult::Socket => {
                    #[cfg(target_os = "linux")]
                    self.handle_socket_batch(&mut batch_buffers, &mut batch_addrs);
                    #[cfg(not(target_os = "linux"))]
                    self.handle_socket_event(&mut buffer);
                }
                WaitResult::Device => {
                    #[cfg(target_os = "linux")]
                    self.handle_device_event(&mut batch_buffers);
                    #[cfg(not(target_os = "linux"))]
                    self.handle_device_event(&mut buffer);
                }
            }
            if self.next_housekeep < TS::now() {
                // COLD PATH
                poll_error = false;
                if ctrlc.was_pressed() {
                    break;
                }
                if let Err(e) = self.housekeep() {
                    error!("{}", e)
                }
                self.next_housekeep = TS::now() + 1
            }
        }
        self.flush_sends();
        info!("Shutting down...");
        self.config.call_hook("vpn_shutdown", vec![("IFNAME", self.device.ifname())], true);
        buffer.clear();
        self.broadcast_msg(MESSAGE_TYPE_CLOSE, &mut buffer).ok();
        self.flush_sends();
        if let Some(ref path) = self.config.beacon_store {
            let path = Path::new(path);
            if path.exists() {
                info!("Removing beacon file");
                if let Err(e) = fs::remove_file(path) {
                    error!("Failed to remove beacon file: {}", e)
                }
            }
        }
    }
}

#[cfg(test)]
use super::device::MockDevice;
#[cfg(test)]
use super::net::MockSocket;
#[cfg(test)]
use super::util::MockTimeSource;

#[cfg(test)]
impl<P: Protocol> GenericCloud<MockDevice, P, MockSocket, MockTimeSource> {
    pub fn socket(&mut self) -> &mut MockSocket {
        &mut self.socket
    }

    pub fn device(&mut self) -> &mut MockDevice {
        &mut self.device
    }

    pub fn trigger_socket_event(&mut self) {
        let mut buffer = MsgBuffer::new(SPACE_BEFORE);
        self.handle_socket_event(&mut buffer);
        self.flush_sends();
    }

    #[cfg(target_os = "linux")]
    pub fn trigger_socket_batch(&mut self) {
        let mut buffers: Vec<MsgBuffer> = (0..RECV_BATCH_SIZE).map(|_| MsgBuffer::new(SPACE_BEFORE)).collect();
        let mut addrs = [SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0); RECV_BATCH_SIZE];
        self.handle_socket_batch(&mut buffers, &mut addrs);
        self.flush_sends();
    }

    #[cfg(target_os = "linux")]
    pub fn trigger_device_event(&mut self) {
        let mut buffers: Vec<MsgBuffer> = (0..RECV_BATCH_SIZE).map(|_| MsgBuffer::new(SPACE_BEFORE)).collect();
        self.handle_device_event(&mut buffers);
        self.flush_sends();
    }

    #[cfg(not(target_os = "linux"))]
    pub fn trigger_device_event(&mut self) {
        let mut buffer = MsgBuffer::new(SPACE_BEFORE);
        self.handle_device_event(&mut buffer);
        self.flush_sends();
    }

    pub fn trigger_housekeep(&mut self) {
        assert!(self.housekeep().is_ok());
        self.flush_sends();
    }

    /// Flushes staged datagrams into the mock socket so tests can observe
    /// them, mirroring the flush-before-sleep of the production event loop
    pub fn flush(&mut self) {
        self.flush_sends();
    }

    pub fn is_connected(&self, addr: &SocketAddr) -> bool {
        self.peers.contains_key(addr)
    }

    pub fn own_addresses(&self) -> &[SocketAddr] {
        &self.own_addresses
    }

    /// Adopts a peer-learned address like the gossip echo in connect_to_peers.
    pub fn learn_address(&mut self, addr: SocketAddr) {
        self.learned_addresses.insert(addr, MockTimeSource::now());
        if !self.own_addresses.contains(&addr) {
            self.own_addresses.push(addr);
        }
    }

    pub fn get_num(&self) -> usize {
        self.socket.address().unwrap().port() as usize
    }
}
