# Agent notes

Build, test and verification commands for this repository.

## Build and test

```sh
cargo build --release
cargo test --release            # 330+ tests, 1 ignored
cargo test --all-features
```

The ignored test `tests::peers::update_primary_address` needs simulator
support for rebinding a node's socket address and stays ignored until that
exists.

## End-to-end suite

```sh
docker build -f contrib/e2e/Dockerfile -t vpncloud-e2e .
docker run --rm --privileged vpncloud-e2e
```

Requires a privileged container (netns, bridge, TUN/TAP, `tc netem`).
`THROUGHPUT_FLOOR` (Mbit/s, default 30) sets the iperf3 gate. See
`contrib/e2e/README.md` for the test list.

## Performance gate

```sh
cargo bench --bench perf_gate                   # compare against baseline
PERF_UPDATE=1 cargo bench --bench perf_gate     # rewrite baseline
PERF_BASELINE=/tmp/base.txt cargo bench --bench perf_gate
PERF_TOLERANCE_PCT=30 cargo bench --bench perf_gate
```

`benches/perf_baseline.txt` is machine-specific; fair comparisons are
same-run. `cargo bench --bench criterion` runs the criterion benches.
The gate scores each bench by the minimum of 7 samples because
interference only ever inflates a measurement. Nanosecond-scale benches
(cache effects, table lookups) can still move on very noisy shared
runners; if a single bench spikes while everything else stays flat,
treat it as runner noise and rerun before believing a regression.
Both bench crates include sources via `benches/.code.rs`, so they see
the `#[cfg(test)]` simulator internals.

## Fuzzing

```sh
cargo +nightly fuzz list
cargo +nightly fuzz run payload -- -max_total_time=600
```

Runs must happen inside `fuzz/` semantics; `cargo fuzz run` does not
accept `--manifest-path` (the CI workflow cds into the directory).

## Audit

```sh
cargo audit
```

Expected: 0 vulnerabilities, warnings for `daemonize` (unmaintained) and
`unsafe-libyaml` (serde_yaml_ng backend).

## Performance analysis

Facts learned from measuring real daemon CPU in the e2e environment
(UDP flood, TUN mode, aes256):

- Forwarding nodes are CPU-bound at 100 percent of one core; the daemon
  is single-threaded.
- Roughly 85 percent of CPU time is kernel/syscall time, around 10-15
  percent userspace. Throughput gains require cutting per-packet kernel
  work, not userspace micro-optimizations.
- The throughput ceiling is gated by the unbatchable per-packet work:
  tun reads (one frame per syscall) and UDP sends. Receive batching
  engages but does not raise the ceiling in symmetric forwarding tests.
- TCP throughput tests are useless for measuring batching effects:
  TCP self-paces, so receive queues rarely build up. Use UDP floods.
- Userspace per-packet costs that mattered: the 64 KB MsgBuffer zeroing
  (about 500 ns when actually written) hit every broadcast packet before
  the scratch-buffer reuse.

Kernel facts learned empirically (linux, verified on 6.x):

- UDP_SEGMENT cmsgs work on IPv4, IPv6 and IPv4-mapped IPv6 sockets, but
  the kernel rejects the send with EMSGSIZE when a segment would itself
  need fragmentation: gso_size plus IP/UDP headers must fit the path MTU
  regardless of the IP_MTU_DISCOVER setting (1472 passes on MTU 1500,
  1473 fails). The daemon's segmented-send path therefore falls back to
  plain sends for oversized runs.
- A single UDP_SEGMENT datagram may not exceed about 65507 bytes total
  even though it never hits the wire as one datagram.

Measurement harnesses: `contrib/e2e/measure-udpseg.sh` (traffic-shape
eligibility counts) and `contrib/e2e/bench-udpseg.sh` (throughput, CPU
per delivered byte, latency under load) run in the privileged e2e-style
container; mount different daemon binaries over /usr/local/bin/vpncloud
to compare builds.

For callgrind profiling, build a bench target with `harness = false`
that loops the simulator hot path - otherwise the binary runs the unit
test harness instead. Symbols need `RUSTFLAGS="-C strip=none"` because
the release profile strips. perf is blocked on this host
(kernel.perf_event_paranoid=4); valgrind/callgrind works.

## Conventions and pitfalls

- `Simulator::simulate_time(t)` takes an absolute end time, not a duration.
- Peer removal happens in `Cloud::housekeep`, not in the crypto layer.
- `MsgBuffer::new` zeroes a 64 KB array; construction is cheap only if the
  memory is never written. Unicast/broadcast paths reuse long-lived buffers.
- Plain (`--mode normal` unencrypted) transport still requires
  `--password`/`--private-key` for peer authentication.
- Commit messages: imperative, no emoji; use `-` not em dashes.
- Known harmless warnings: `cfg(target_os = "bitrig")`,
  `cfg(feature = "bench")`, unused `clap::Subcommand` import, deprecated
  `f32::INFINITY`/`u32::max_value`.

## Release pipeline

`.github/workflows/release.yml` runs on `v*` tags (or `workflow_dispatch`
as a dry run that builds and smoke-tests without publishing).

Release procedure:

1. Prepend a `vpncloud (<version>) stable; urgency=medium` entry to
   `assets/changelog.txt` (deb changelog format, not markdown).
2. Ensure `Cargo.toml` `version` matches the release version AND sync
   `Cargo.lock` (a plain `cargo check` rewrites the root package entry).
   The packaging actions build with `--locked` and the verify job only
   greps `Cargo.toml`, so a stale lock file passes verify and then fails
   every build job - v2.4.3 had to be retagged over this.
3. `git tag v<version> && git push origin v<version>`.

The `verify` job fails fast if tag, `Cargo.toml` version and the top
changelog entry disagree. Build jobs produce 5 debs, 5 rpms and 4 static
musl binaries via the docker actions in `.github/actions/`; `smoke-test`
runs every artifact under qemu-user; `release` creates the GitHub release;
`apt-publish` pushes the debs to the `gh-pages` APT repo (Debian buster,
bullseye, bookworm, trixie; Ubuntu jammy, noble; Debian stretch) via
`smeinecke/apt-repo-action` using `version_by_filename` (`~codename` in
the version segment).

The `stretch-deb` job repacks the musl static binaries into stretch debs
(glibc 2.24 cannot run the GLIBC_2.28-linked regular build) with version
suffix `~stretch`, which sorts below the plain revision so a
dist-upgrade swaps to the glibc build. The repack must use `-Zxz`:
modern dpkg-deb defaults to zstd, which dpkg 1.18 on stretch cannot
unpack. The job installs each deb via `dpkg --unpack` inside
`debian:stretch-slim` containers (foreign arches via qemu binfmt) and
runs `vpncloud --version` - `dpkg -i` would fail on the systemd-less
postinst, which is not what is being tested.

reprepro names pool files from the deb control metadata, not the file
name, so all suites share one pool file per version+arch. Deb builds are
not bit-identical, so re-running a tag's pipeline skips every deb
("Already existing files") - the published first build stays, which is
correct. Adding a new suite for an already-published version only works
with the artifact bytes of the original publish run (GH artifact
`deb`); download them, rename to `~codename`, and run
`reprepro -b repo --keepunusednewfiles includedeb <codename> <file>`
inside a `gh-pages` checkout after adding the Codename stanza to
`repo/conf/distributions`.

One-time repo prerequisites: `APT_PUBLIC_KEY`/`APT_SIGNING_KEY` secrets
and GitHub Pages enabled on the `gh-pages` branch (created by the first
publish run).

Local validation of the docker actions:

```sh
docker build -t vpncloud-build-deb .github/actions/build-deb/
docker run --rm -v "$PWD":/src -w /src vpncloud-build-deb   # writes dist/
```

### Packaging notes

- Build base is `debian:buster-slim` (glibc 2.28) so binaries run on all
  repo-supported distros; buster apt comes from `archive.debian.org`.
- Cross linking uses real Debian cross gccs (`gcc-i686-linux-gnu` etc.) -
  `gcc-multilib` conflicts with the arm cross packages since bullseye.
- `toolchain` in `[package.metadata]` must be >= 1.78 or the v4
  `Cargo.lock` will not parse; tools (cargo-deb, cargo-generate-rpm) are
  installed unpinned on that same toolchain.
- rpm packages are generated by `cargo generate-rpm` (pure Rust, reads
  `[package.metadata.generate-rpm]`) - no rpmbuild/centos needed.
- Static musl builds self-link with rustc's self-contained crt objects;
  the gnu cross gccs serve as the linker driver (`CARGO_TARGET_*_LINKER`)
  and as ring's C compiler (`CC_*`).
- cargo-deb >= 3 appends a `-1` debian revision to file names; the
  entrypoint normalizes `vpncloud_<ver>-*_<arch>.deb` back to
  `vpncloud_<ver>_<arch>.deb`.
- `assets/deb-scripts/postinst` must be named exactly `postinst` (not
  `postint`) or cargo-deb silently drops the maintainer script.
