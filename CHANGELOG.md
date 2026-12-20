# Changelog

This project follows [semantic versioning](http://semver.org).

### v2.4.3 (2026-12-20)

- [added] Negotiated DATA_GSO payload aggregation: peers advertising the feature bit carry kernel GSO superframes and merged same-flow UDP datagrams of up to 16000 bytes as one wire datagram on encrypted sessions over direct UDP sockets. Opt out with `--no-data-gso` / `data-gso` - relevant on lossy or fragment-filtering underlays since a maximum-size aggregate crosses the network as about eleven IP fragments and losing any one of them loses the whole datagram
- [added] UDP_SEGMENT batched sending on Linux: maximal runs of same-peer equal-length datagrams in the send stage leave as one kernel-segmented datagram instead of N individual sends. Measured on real kernels: system CPU per delivered byte down 27-40 percent, UDP forwarding throughput up 58 percent on x86-64 and TCP forwarding throughput up 48 percent on aarch64, latency under load halved. Receiver-transparent, so no negotiation is needed; falls back to plain sends on kernels without support (pre-4.18) and for datagrams too large to fit the path MTU unfragmented
- [added] Low-cost packet-path counters in the stats output: frame size distribution, merge scan hit rates, batch fill, split reasons, injection accounting and UDP_SEGMENT run statistics, so future optimization work can measure instead of guess
- [changed] Reduced memory footprint: the 2 MiB split-buffer pool is allocated lazily on first use instead of at startup, which matters on small ARM boards
- [added] `socket-buffer-size` option (`--socket-buffer-size` / `socket_buffer_size` in the config file) to raise the UDP receive/send buffers above the kernel default - helps forwarding nodes absorb bursts; the effective size is logged and clamped values produce a warning (#39)
- [added] Linux TUN devices enable virtio-net offload (TSO/USO): one device read now returns a GSO superframe that is split into individual packets in userspace, and the device event loop drains the queue per wakeup instead of reading one packet per wakeup. Devices are non-blocking now and a full device queue tail-drops outbound packets instead of stalling the event loop. Falls back to a plain device where the kernel lacks offload support or the device type is TAP (#38)
- [added] Nodes can listen for websocket peers natively without a separate ws-proxy process: `-l ws://0.0.0.0:3210` (or `[::]`/`*`, or the explicit `ws-listen://addr:port` scheme) accepts incoming ws connections and peers can connect with `-c ws://addr:port`. Inbound and per-connection queues are bounded and each connection runs on its own thread, so stalled peers cannot block the event loop or exhaust memory (#40)
- [added] A peer can have multiple addresses with priority order: `-c lan:3210,wan:3210` (or a nested list under a single peers entry in the config file) forms a group that is tried in order, falling back to the next address only while no group address is connected and returning to the preferred address after it recovers (#41)
- [added] On Linux the daemon installs a seccomp syscall blacklist once initialization is done (after bind, TUN setup, daemonize and privilege drop): no_new_privs plus a filter that kills the process on dangerous syscalls like module loading, mount, ptrace, key management or io_uring. execve is blocked too unless hooks, device scripts or `|cmd` beacons are configured, since spawned children inherit the filter. Opt out with `--no-seccomp` / `seccomp: false` (#42)

- [fixed] Prefer the most recently refreshed claim when equal-length claims compete, and drop competing cached resolutions when new claims arrive - a restarted node's fresh claim now wins immediately instead of blackholing traffic until the dead endpoint's 300s timeout (#37)
- [fixed] Gossip node info at the next housekeep tick when a peer connects instead of waiting for the periodic interval - mesh propagation after a join is now seconds per hop (#37)

### v2.4.2 (2026-12-19)

- [fixed] Exit with non-zero status when the websocket proxy connection is lost instead of stalling as a CLOSE-WAIT zombie - a supervisor with `Restart=on-failure` (shipped in `vpncloud@.service`) reconnects with a fresh handshake. The websocket socket is now nonblocking so control frames can no longer stall the event loop (#36)
- [fixed] Bound the websocket write buffer to 1 MiB and tail-drop datagrams beyond it - a stalled proxy connection previously queued outbound traffic in memory without limit until the TCP timeout or the service memory cap killed the daemon
- [fixed] Drop malformed websocket datagrams instead of erroring the receive path - one corrupt frame no longer kills the daemon on non-Linux platforms, and a broken proxy can no longer flood the error log
- [fixed] Enable TCP keepalive on websocket connections - a silently dead proxy host (no FIN/RST) is now detected in about a minute instead of the multi-minute TCP retransmission timeout
- [fixed] Publish updated node info and reconnect peers when the detected local addresses change - reconnects after dynamic IP changes were previously slow (upstream issue dswd/vpncloud#326)
- [fixed] Expire peer-learned own addresses after 10 minutes without gossip re-confirmation - they previously accumulated forever once adopted
- [fixed] Rate-limit "Closing pending connection" log messages to once per minute per peer - a peer spamming failed crypto inits previously flooded the log (upstream issue dswd/vpncloud#313)
- [fixed] Drop packets from loopback source addresses (127.0.0.0/8, ::1, mapped forms) before any handshake processing (upstream issue dswd/vpncloud#313)
- [fixed] `get_ip()` now falls back to IPv6 when the host has no IPv4 route, instead of failing (upstream issue dswd/vpncloud#309)
- [fixed] Builds without the `nat` feature (`--no-default-features`) compile again - the port-forwarding stub missed the IP getters used by the cloud
- [changed] Replaced the unmaintained `daemonize` dependency with an explicit fork/privdrop implementation using a readiness pipe: the original process exits only after the daemon child wrote its pid file, and nonzero if startup fails - `Type=forking` service managers no longer race the pid file or miss startup failures (upstream issue dswd/vpncloud#394)
- [changed] Replaced `igd` with maintained `igd-next` for UPnP port forwarding (upstream issue dswd/vpncloud#322)
- [changed] Replaced unmaintained `chrono` dependency with `jiff` for the log timestamp (upstream issue dswd/vpncloud#400)
- [changed] Payload parse errors now hint at mismatched device types (tun vs tap) across nodes (upstream issue dswd/vpncloud#308)
- [added] `mtu` option (`--mtu` / `device.mtu` in the config file) to override the auto-derived device MTU; an invalid explicit value now fails startup (upstream issue dswd/vpncloud#249)

### v2.4.1 (2026-12-19)

- [fixed] Keep ws-proxy connections alive when forwarding to an undeliverable destination address - firewalled or unroutable gossip-learned peer addresses previously killed the whole websocket connection
- [added] APT repository packages for Ubuntu jammy and noble, plus statically linked packages for Debian stretch (musl build, glibc 2.24 compatible)

### v2.4.0 (2026-12-18)

- [added] End-to-end test suite running real daemons in separate network namespaces (contrib/e2e), covering TUN/TAP, all ciphers, peer exchange, beacon discovery, link impairment and a throughput floor
- [added] Performance regression gate `benches/perf_gate.rs` measuring crypto, parsing, claim-table lookups and the full packet path against a baseline
- [added] Fuzzing workflow and seven cargo-fuzz targets for parsers, messages, beacons, config and decryption
- [added] Peer lifecycle and switch simulation tests (peer exchange, dead-peer removal, timeouts, MAC expiry)
- [changed] Migrated CLI parsing from structopt to clap 4
- [changed] Replaced serde_yaml with the maintained serde_yaml_ng fork
- [changed] Removed unused yaml-rust dependency
- [changed] Replaced fnv hashing with ahash in hot-path tables
- [changed] Changed Rust version to 1.96.0
- [changed] Updated dependencies (fixing RUSTSEC advisories), including tungstenite 0.30 and criterion 0.8
- [fixed] Reject replayed nonces inside the reordering window
- [fixed] Beacons and peer advertisements were empty for the first minutes after startup
- [fixed] Local address detection probed 8.8.8.8 even when bound to a concrete address, breaking isolated networks
- [fixed] Fix error when IPv6 is not available
- [fixed] Several panics and integer underflows on malformed input, small peer timeouts, /0 prefixes and short BSD packets
- [fixed] Keys and beacons starting with zero bytes failed to round-trip through base62 encoding
- [fixed] Close messages in unencrypted mode were misparsed as init messages and dropped
- [fixed] Peers given as bracketed IPv6 addresses with explicit ports were rejected
- [fixed] Peers narrowing their claim set kept stale claims routing traffic for their full lifetime
- [fixed] One failing peer aborted broadcast messages for all remaining peers
- [fixed] Listen addresses given as bare IPv6 addresses without port were rejected
- [fixed] Invalid crypto algorithms or keys in config files panicked instead of reporting an error
- [changed] Broadcast messages reuse a scratch buffer instead of zeroing a fresh 64k message buffer per packet
- [changed] Network datagrams are received in batches of up to 16 per syscall on Linux, reducing per-packet syscall overhead when datagrams queue up under load
- [added] Release pipeline producing deb and rpm packages and static binaries for five architectures, a GitHub release and a signed APT repository
- [changed] Outgoing datagrams are staged and sent in batches when the event loop is behind, raising saturated forwarding throughput by about 10 percent

### v2.3.0 (2021-12-23)

- [added] Added build for armv5te (thanks to xek)
- [added] Option to specify advertised addresses
- [added] Peers now learn their own address from peers
- [changed] Changed Rust version to 1.57.0
- [changed] Updated dependencies
- [fixed] Fixed problem with IPv4 addresses in listen option
- [fixed] Fixed periodic broadcast messages in switch mode

### v2.2.0 (2021-04-06)

- [added] Service target file (thanks to mnhauke)
- [added] Added interactive configuration wizard
- [added] Support for (un-)installation
- [added] Building static binaries
- [added] Building i686 rpm
- [changed] Restructured example config
- [changed] Changed Rust version to 1.51.0
- [changed] Updated dependencies
- [changed] Change permissions of /etc/vpncloud

### v2.1.0 (2021-02-06)

- [added] Support for websocket proxy mode
- [added] Support for hook scripts to handle certain situations
- [added] Support for creating shell completions
- [removed] Removed dummy device type
- [changed] Updated dependencies
- [changed] Changed Rust version to 1.49.0
- [fixed] Added missing peer address propagation
- [fixed] Fixed problem with peer addresses without port

### v2.0.1 (2020-11-07)

- [changed] Changed documentation
- [changed] Updated dependencies
- [changed] Retrying connections for 120 secs
- [changed] Resetting own addresses periodically
- [changed] Using smallvec everywhere
- [changed] Assume default port for peers without port
- [fixed] Fixed corner case with lost init message
- [fixed] Do not reconnect to timed out pending connections
- [fixed] Most specific claims beat less specific claims
- [fixed] Count all invalid protocol traffic
- [fixed] Fixed compile with musl
- [fixed] Fixed time format in logs

### v2.0.0 (2020-10-30)

- [added] **Add strong crypto, complete rewrite of crypto system**
- [added] Automatically claim addresses based on interface addresses (disable with --no-auto-claim)
- [added] Allow to give --ip instead of ifup cmd
- [added] Automatically set optimal MTU on interface
- [added] Warning for disabled or loose rp_filter setting
- [added] Add --fix-rp-filter to fix rp filter settings
- [added] Offer to migrate old configs
- [changed] **Complete change of network protocol**
- [changed] Negotiate crypto method per peer, select best method
- [changed] Make encryption the default, no encryption must be stated explicitly
- [changed] Changed default device type to TUN
- [changed] Rename subnet to claim
- [changed] Set peer exchange interval to 5 minutes
- [changed] Periodically send claims with peer list
- [changed] Changed Rust version to 1.47.0
- [removed] Remove network-id parameter
- [removed] Remove port config option in favor of --listen

### UNRELEASED v1.x.y

- [added] Added crypto option AES128
- [added] Default port for peers
- [changed] Updated dependencies
- [changed] Removed C code, now 100% Rust
- [fixed] Fixed keepalive for small timeouts
- [fixed] Fixed problem with port forwarding
- [fixed] Fixed problem with TUN on dynamic host addresses

### v1.4.0 (2020-06-03)

- [added] Added option to listen on specified IP
- [added] Added support for statsd monitoring
- [changed] No longer using two sockets for ipv4 and ipv6
- [changed] Warning for missing router is now info
- [changed] New warning on claimed addresses in learning mode
- [changed] Rewrote argument parsing
- [changed] Changed stats file format to YAML
- [changed] Using asciidoc for manpage
- [changed] Updated dependencies
- [fixed] Fixed problem that could lead to 100% cpu consumption
- [fixed] Fixed startup race condition

### v1.3.0 (2020-01-25)

- [added] Building for aarch64 aka arm64 (thanks to Ivan)
- [added] Added feature to disable special NAT support
- [changed] Improved port forwarding on quirky routers
- [changed] Reduced peer timeout to 5min to work better with NAT
- [changed] Improved builder scripts
- [changed] Updated dependencies
- [fixed] Fixed problem with growing stats file

### v1.2.1 (2019-12-22)

- [fixed] Fixed a problem with service restrictions

### v1.2.0 (2019-12-20)

- [added] Added service restrictions to systemd
- [changed] Rust version 1.40.0
- [changed] Also drop privileges in foreground mode
- [changed] Set builders to Ubuntu 16.04 and CentOS 7
- [changed] Set keepalive to 120 secs when NAT is detected
- [changed] Deleting beacon file at shutdown
- [changed] Updated dependencies
- [fixed] Added parameter keepalive to manpage
- [fixed] Fixed problems on stats file when dropping permissions
- [fixed] Deleting files before overwriting them
- [fixed] Fixed duplicate port bindings

### v1.1.0 (2019-12-04)

- [added] Exchange peer timeout and adapt keepalive accordingly
- [added] Reducing published peer timeout to 5 min when NAT is detected
- [added] Added more tests
- [changed] Rust version 1.39.0
- [changed] Updated dependencies
- [fixed] Fixed potential startup dependency issue
- [fixed] Fixed wrong base62 encoding

### v1.0.0 (2019-03-21)

- [added] Added ability to publish small beacons for rendezvous
- [added] Added build chain for packages
- [added] Added more tests
- [changed] Allow to build binary without manpage
- [changed] Rust edition 2018
- [changed] Rust version 1.33.0
- [changed] Updated dependencies
- [fixed] Fixed bug that could cause repeated initialization messages

### v0.9.1 (2019-02-16)

- [fixed] Fixed bug in new hex secret key functionality

### v0.9.0 (2019-02-15)

- [added] Added support for cross-compilation
- [added] Added keepalive option for nodes behind NAT
- [added] Added ability to write out statistics file with peers and traffic info
- [added] Added dummy device type that does not allocate an interface
- [added] Added ability to change /dev/tun path
- [changed] Using ring instead of libsodium
- [changed] Using PBKDF2 for shared keys (**incompatible**)
- [changed] Updated dependencies
- [fixed] Hashed magics now also consider first character (**incompatible**)

### v0.8.2 (2019-01-02)

- [changed] Using serde instead of rustc_serialize
- [changed] Updated libsodium to 1.0.16
- [changed] Updated dependencies
- [changed] Making clippy happy
- [fixed] Fixed wrong address

### v0.8.1 (2017-05-09)

- [added] Added more tests
- [changed] Updated dependencies
- [changed] Updated libsodium to 1.0.12
- [changed] Small fixes to make clippy happy
- [changed] Removed a layer of indirection from inner loop
- [fixed] Fixed two problems with routing table

### v0.8.0 (2016-11-25)

- [added] Support for automatic port forwarding via UPnP
- [added] Added `-s` shorthand for `--subnet`
- [added] Support for YAML config file via `--config`
- [added] Support for running in the background
- [added] Support for dropping permissions
- [added] Support for writing a pid file
- [added] Support for writing logs to logfile
- [changed] Not overriding recently learnt addresses in switch mode
- [changed] Caching resolved addresses to increase performance
- [changed] Configurable magic header is now used instead of Network-ID (**incompatible**)
- [changed] Clarified documentation on TUN netmasks
- [changed] Added timestamps to output
- [changed] Using new YAML config instead of old config files (**incompatible**)
- [changed] Prefer IPv4 over IPv6 when possible
- [changed] Updated dependencies
- [fixed] Fixed documentation of listen parameter
- [fixed] Fixed problem with multiple subnets
- [fixed] Fixed problem with interrupted poll after suspend to ram
- [fixed] Forgot to extend peer timeout on peer exchange
- [fixed] No longer broadcasting to additional addresses

### v0.7.0 (2016-08-05)

- [added] Added more tests
- [added] Added pluggable polling system
- [added] Added documentation
- [changed] Code cleanup
- [changed] Updated dependencies
- [changed] Turned some clippy warnings off
- [changed] Cross-compiling for ARM
- [changed] Updated libsodium to 1.0.11
- [removed] Removed Address remove code for prefix table
- [fixed] Reconnecting to lost peers when receiving from them or sending to them
- [fixed] Sending peer list more often to prevent timeouts
- [fixed] Removing learnt addresses of lost peers
- [fixed] Fixed possible crash in message decoding

### v0.6.0 (2016-06-02)

- [added] Exponential backoff for reconnect timeouts
- [added] Systemd compatible startup scripts
- [changed] Repeatedly resolving connect addresses to allow DynDNS
- [changed] Listening on IPv4 and IPv6
- [changed] Using SO_REUSEADDR to allow frequent rebinding
- [changed] Building and using local libsodium library automatically
- [changed] Updated dependencies

### v0.5.0 (2016-04-05)

- [added] Added license and copyright information
- [added] Added documentation for daemon config files
- [added] Script for performance measurements
- [added] Added more tests and benchmarks
- [changed] Daemon now detects network config files on its own
- [changed] Using display format for addresses
- [changed] Updated dependencies
- [changed] New measurements
- [changed] Only calling crypto_init once
- [changed] Passing listen address as &str
- [changed] Using FNV hash for better performance
- [changed] Using slice operations instead of loops
- [changed] Updated libsodium to 1.0.10
- [changed] Renamed default.net to example.net
- [fixed] Fixed wrong hex address formatting
- [fixed] Fixed peer exchange for more than 65000 peers
- [fixed] Initializing crypto for benchmarks
- [fixed] Removing learned addresses of lost peers

### v0.4.3 (2016-02-02)

- [changed] Updated libsodium to 1.0.8
- [fixed] Fixed problem with nodes broadcasting to themselves

### v0.4.2 (2016-01-19)

- [changed] Updated dependencies
- [changed] New measurements
- [changed] Using copy trait more often
- [fixed] Fixed deb changelog

### v0.4.1 (2015-12-22)

- [changed] Logging more verbosely
- [fixed] Removing NULL-bytes from interface name
- [fixed] Supporting hostnames as peers
- [fixed] No longer encrypting multiple times
- [fixed] Properly decoding protocol header when sending
- [fixed] Corrected size of read data

### v0.4.0 (2015-12-22)

- [added] Init script
- [changed] Removed last payload memcopy
- [changed] Using RNG to select peers for peers list exchange
- [changed] Updated dependency versions
- [changed] Updated documentation
- [fixed] Printing errors instead of panics in some cases
- [fixed] Build script for Debian packages

### v0.3.1 (2015-12-03)

- [added] Unique node ids to avoid connecting to self (**incompatible**)
- [fixed] Calling sync when writing to TUN/TAP device

### v0.3.0 (2015-12-02)

- [added] Support for AES256GCM encryption
- [added] Including current libsodium in builds
- [added] --crypto parameter to select encryption method
- [changed] Increased ChaCha20Poly1305 nonce from 8 to 12 bytes (**incompatible**)
- [changed] Updated dependency versions
- [changed] More tests
- [changed] Removed more "unsafe" blocks
- [fixed] Forgot to call `sodium_init`, huge performance increase

### v0.2.0 (2015-11-26)

- [added] Sending close message at the end
- [added] Support for IPv6 addresses
- [added] Support for ChaCha20Poly1305 encryption
- [removed] Support for ChaCha20HmacSha512256 encryption
- [changed] Complete rewrite of encryption code (**incompatible**)
- [changed] Removed unused code
- [changed] Some speed improvements
- [changed] Removed lots of "unsafe" blocks (**fixes security issue**)
- [changed] Added benchmarks
- [changed] Two step handshake in order to fix problems with inconsistent state
- [fixed] Pretty error messages instead of panics with traces
- [fixed] Pretty addresses instead of debug representation

### v0.1.0 (2015-11-25)

- First release
