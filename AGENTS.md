# Agent notes

Build, test and verification commands for this repository.

## Build and test

```sh
cargo build --release
cargo test --release            # 105 tests, 1 ignored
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
