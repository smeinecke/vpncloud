VpnCloud - Peer-to-Peer VPN
---------------------------
![Release](https://img.shields.io/github/v/release/smeinecke/vpncloud)
![Checks](https://github.com/smeinecke/vpncloud/actions/workflows/check.yml/badge.svg?branch=master)
![Security audit](https://github.com/smeinecke/vpncloud/actions/workflows/audit.yml/badge.svg?branch=master)
![Integration Test](https://github.com/smeinecke/vpncloud/actions/workflows/integration.yml/badge.svg?branch=master)
![Benchmarks](https://github.com/smeinecke/vpncloud/actions/workflows/bench.yml/badge.svg?branch=master)
![Fuzzing](https://github.com/smeinecke/vpncloud/actions/workflows/fuzz.yml/badge.svg?branch=master)
![License](https://img.shields.io/badge/license-GPL--3.0-blue)

**VpnCloud** is a high performance peer-to-peer mesh VPN over UDP supporting strong encryption, NAT traversal and a simple configuration. It establishes a fully-meshed self-healing VPN network in a peer-to-peer manner with strong end-to-end encryption based on elliptic curve keys and AES-256. VpnCloud creates a virtual network interface on the host and forwards all received data via UDP to the destination. It can work on TUN devices (IP based) and TAP devices (Ethernet based).

```sh
$> vpncloud -c REMOTE_HOST:PORT -p 'mypassword' --ip 10.0.0.1/24
```

or as config file:

```yaml
crypto:
  password: mysecret
ip: 10.0.0.1
peers:
  - REMOTE_HOST:PORT
```

Documentation lives in the man page ([vpncloud.adoc](vpncloud.adoc), `man vpncloud` when installed); questions and bug reports go to the [issue tracker](https://github.com/smeinecke/vpncloud/issues).

### Credits
VpnCloud was originally created by [Dennis Schwerdel](https://github.com/dswd) at [dswd/vpncloud](https://github.com/dswd/vpncloud).
This repository is an independent fork: it is maintained separately, has
diverged significantly in features and wire protocol extensions, and is
not affiliated with the upstream project. Credit for the original design
and implementation remains with Dennis.

Contributors whose work this project builds on, beyond the commit
history itself:

* [@Lyamc](https://github.com/Lyamc) - reference implementations for the
  native websocket listen support and the seccomp filter design in his
  fork; both were reimplemented here rather than cherry-picked, so the
  credit does not appear in git authorship
* the upstream contributors preserved in the commit history:
  [@ZpmFred](https://github.com/ZpmFred),
  [@night](https://github.com/night),
  [@xek](https://github.com/xek),
  [@jisqyv](https://github.com/jisqyv),
  [@hg](https://github.com/hg),
  [@mnhauke](https://github.com/mnhauke),
  [@fourbytes](https://github.com/fourbytes),
  [@SwagColoredKitteh](https://github.com/SwagColoredKitteh) and
  [@i1i1](https://github.com/i1i1)

If your work ended up in here without credit, that is an oversight -
please open an issue.


### Project Status
This project is still [under development](CHANGELOG.md) but has reached a
somewhat stable state. VpnCloud features the following functionality:

* Automatic peer-to-peer meshing, no central servers
* Automatic reconnecting when connections are lost
* Connecting hundreds of nodes with the VPN
* High throughput and low additional latency, using kernel offload where available: virtio-net superframes on TUN devices, negotiated payload aggregation between capable peers, and UDP_SEGMENT batched sending
* Creating virtual network interfaces based on Ethernet (TAP) and IP (TUN)
* Strong end-to-end encryption using Curve25519 key pairs and AES methods
* Support for different forwarding/routing behaviors (Hub, Switch, Router)
* NAT and firewall traversal using hole punching
* Multiple addresses per peer with priority-ordered failover
* Hardened daemon process: privilege drop, optional seccomp syscall filtering, bounded queues throughout
* Automatic port forwarding via UPnP
* Websocket transport for restrictive environments: nodes can accept websocket connections natively or connect through a separate websocket proxy
* Support for tunneled VLans (TAP devices)
* Support for publishing beacons to help nodes find each other (see the man page)
* Support for statsd monitoring
* Low memory footprint
* Single binary, no dependencies, no kernel module

### Installing

#### Debian and Ubuntu packages

This fork publishes its own APT repository for Debian (`stretch`, `buster`,
`bullseye`, `bookworm`, `trixie`) and Ubuntu (`jammy`, `noble`) on the
architectures `amd64`, `i386`, `armel`, `armhf` and `arm64`:

```sh
apt-get install gpg curl
curl -sL https://smeinecke.github.io/vpncloud/public.gpg | gpg --dearmor -o /usr/share/keyrings/vpncloud.gpg
echo "deb [signed-by=/usr/share/keyrings/vpncloud.gpg] https://smeinecke.github.io/vpncloud/repo bookworm main" > /etc/apt/sources.list.d/vpncloud.list
apt-get update
apt-get install vpncloud
```

Replace `bookworm` with the codename of your distribution release. RPM
packages and statically linked binaries for all supported architectures are
attached to the [GitHub releases](https://github.com/smeinecke/vpncloud/releases).

#### Compiling from source
Prerequisites: Git, [Cargo](https://www.rust-lang.org/install.html), asciidoctor

The checked-out code can be compiled with ``cargo build`` or ``cargo build --release`` (release version). The binary could then be found in `target/release/vpncloud`.

The tests can be run via ``cargo test``.

#### Testing and benchmarking

Besides the unit and simulation tests (`cargo test`), the repository contains:

* **End-to-end suite** (`contrib/e2e/`): runs real daemons in separate network namespaces inside a privileged Docker container and verifies encrypted delivery, all protocol modes, peer exchange, beacon discovery, link impairment and a minimum throughput floor:
  ```sh
  docker build -f contrib/e2e/Dockerfile -t vpncloud-e2e .
  docker run --rm --privileged vpncloud-e2e
  ```
* **Performance regression gate** (`benches/perf_gate.rs`): measures crypto, payload parsing, claim-table lookups and the full packet path against a baseline:
  ```sh
  PERF_UPDATE=1 cargo bench --bench perf_gate   # write baseline
  cargo bench --bench perf_gate                 # compare and gate
  ```
  `PERF_BASELINE` selects an alternate baseline file and `PERF_TOLERANCE_PCT` the allowed regression in percent (default 60). Criterion micro-benchmarks are in `benches/criterion.rs`.
* **Fuzzing** (`fuzz/`): eight `cargo-fuzz` targets covering parsers, messages, beacons, config, decryption and the GSO datapath:
  ```sh
  cargo +nightly fuzz list
  cargo +nightly fuzz run payload -- -max_total_time=600
  ```


#### Cross-Compiling & packaging
Packaging and cross builds run through the docker actions in
[`.github/actions`](.github/actions) (debs, rpms and static musl binaries
for five architectures); the release workflow in
[`.github/workflows/release.yml`](.github/workflows/release.yml) builds,
smoke-tests and publishes them.


### Contributions welcome
There are several areas in which still some work has to be done and where
contributions are very welcome:

* **Linux packages**: VpnCloud is stable enough to be packaged for Linux
  distributions. Maintainers who want to package VpnCloud are very welcome.
* **Help with other platforms**: If you are a Rust developer with experience
  on Windows or MacOS your help on porting VpnCloud to those platforms is very
  welcome.
* **Security review**: The security has been implemented with strong security
  primitives but it would be great if a cryptography expert could verify the
  system.
* **Feedback on use cases**: Some feedback on how VpnCloud is being used and
  maybe some tutorials covering common use cases would be nice.


### Semantic Versioning
This project uses [semantic versioning](http://semver.org).
