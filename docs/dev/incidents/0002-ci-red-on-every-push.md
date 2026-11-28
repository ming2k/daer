---
id: INC-0002
title: "Every CI run was red: a 32 GiB allocation, a case list that discovered nothing, and a datagram listener on the wrong port"
status: resolved
date: 2026-11-28
affected: ["0.0.2", "0.1.4"]
signal:
  - event: daemon.udp_unavailable
  - counter: flow.datagram_table_full
regression:
  - tests/e2e/ebpf_datapath.rs::the_compiled_symbol_spelling_is_discovered_as_a_triple
  - tests/e2e/ebpf_datapath.rs::the_unprefixed_spelling_is_not_a_case
  - tests/e2e/control_transparent.rs::the_datagram_relay_is_wired_into_the_daemon
  - tests/e2e/control_transparent_udp4.rs::a_redirected_ipv4_datagram_is_proxied_by_the_daemon
  - tests/e2e/control_transparent_udp6.rs::a_redirected_ipv6_datagram_is_proxied_by_the_daemon
  - crates/daer-routing/src/drb.rs::decoding_rejects_header_offsets_that_point_outside_the_payload
events_added: []
adr: [ADR-0007, ADR-0052]
---

# 0002. Every CI run was red

- Status: resolved
- Date: 2026-11-28
- Applies to: `daer-routing`, `daer-control`, `daer-relay`, `tests/e2e`, `crates/xtask`

Every push to `main` between 2026-10-30 and 2026-11-28 ended with three to five failed jobs.
The runs were read as "CI is flaky" and the release history was tagged through them. They
were not flaky: each failure was deterministic, reproduced locally on the first attempt, and
had a different root cause. This record names all three because a single red run hid them
behind one another.

## 1. The observable failure

`gh run list` showed no green run in the repository's history at all. The failing jobs were
`test`, `kernel-datapath` and `e2e-ingress`, with these messages:

```text
test            memory allocation of 34359738360 bytes failed (SIGABRT)
kernel-datapath no pktgen_/setup_/check_ triples found in target/ebpf/datapath_test.bpf.o
e2e-ingress     the redirected IPv4/IPv6 datagram must complete: Resource temporarily
                unavailable (os error 11); relay stats: DatagramSnapshot { 0, 0, 0, 0, 0 }
```

## 2. Root cause

### 2.1 A header count used as an allocation size

`DrbSet::decode` read `v4_count`, `v6_count` and the domain record count out of the artifact
header and called `Vec::with_capacity(count)` **before** bounds-checking the payload they
described. A header claiming `u32::MAX` entries asked for 32 GiB. On a runner with overcommit
disabled the allocation aborts the process, so the test that exists to prove untrusted
offsets are rejected was killed by an untrusted count instead.

The test passed on a developer machine with `vm.overcommit_memory = 0` only because the
kernel answered the request. `ulimit -v 2000000` reproduces the abort in one command.

### 2.2 The case list was read from the wrong name

`ebpf/kern/tests/bpf_test.c` spells its symbols `int testpktgen_<case>(...)` and puts
`SEC("classifier/pktgen/<case>")` on them. `aya` keys `Ebpf::programs()` by the **symbol**,
not the section, so the harness split `testpktgen_dport_match` on the first `_`, got the
prefix `testpktgen`, matched no role, and discovered zero cases — then panicked with a
message that blamed the build ("the test object was built without the case programs"), which
was exactly wrong. The object had 57 complete triples.

### 2.3 The datagram listener bound a second ephemeral port

ADR-0043 made both ingress listeners bind port `0`, and `Daemon::bind` read the ephemeral
port **once**, from the TCP listener, and published that single number as `daemon.port`. The
UDP listener got its own `port = 0` and therefore a different port. Everything that names a
port — the documented `tproxy to :<port>` topology, the privileged `control_transparent_udp4/6`
fixtures, `daer status`'s `datapath.port` — therefore pointed at a socket that had no UDP
listener behind it. The datagram was redirected into a closed port and dropped, the relay saw
nothing (all its counters stayed zero), and the client timed out.

TCP and UDP have disjoint port spaces, so sharing the number was always legal; nothing had
asked the two listeners to agree.

### 2.4 The release build could not compile the object

Found while building the release artifacts: `daer_abi_assertions.h` generated `_Static_assert(offsetof(...))`.
`headers/bpf_helpers.h` redefines `offsetof` as `(unsigned long)&((type *)0)->member` for CO-RE
reasons, and clang rejects that form in a constant expression. A developer's clang (22.x)
accepted it; clang 15 — what Ubuntu 22.04 and any conservative builder ships — fails the
whole translation unit with 20 errors. The object that CI builds was therefore not the object
a distribution can rebuild.

### 2.5 The DHCP fixture could not see cgroup v2

`control_dhcp` ran the daemon with `ip netns exec`. `ip netns exec` re-mounts `/sys` as a
namespace-private sysfs, and a network namespace without a cgroup namespace of its own then
sees an empty `/sys/fs/cgroup`. `daer run` attaches its `pname` hooks to
`/sys/fs/cgroup/cgroup.controllers` and refuses to start without it, so the fixture could
never start the daemon it exists to test. `nsenter --net=` does not touch `/sys`.

## 3. Why it was not caught

- **The unit test could not fail where it mattered.** `decoding_rejects_header_offsets…`
  asserted the right property but ran only on machines that overcommit, and no gate ran it
  under a memory limit.
- **The discovery code had no test.** Its panic message asserted a cause ("built without the
  case programs") that the harness had not checked; a unit test over a list of names would
  have failed in 5 ms in the fast job.
- **No test asserted the two listeners agree.** `the_datagram_relay_is_wired_into_the_daemon`
  asserted that a datagram *socket* exists, not that it is the one a redirect can reach.
- **The release path was never built in CI.** `packaging/daer.plan.toml` and the object
  compile were only exercised on a tag, so a packager that could not run was discovered by
  the release, not by the merge.
- **ADR-0007 was violated in exactly the way it describes:** three gates were red, the red
  was read as flake, and the release history was tagged through it.

## 4. Fix and falsifier

| Fix | Falsifier |
| :--- | :--- |
| Resolve the payload slice before allocating; clamp the domain-record capacity to what the stream can hold | `ulimit -v 2000000 cargo test -p daer-routing --lib drb::` exits 0; before the fix it aborted with SIGABRT |
| Strip the `test` symbol prefix before reading the role, and look the program up with the same spelling | `tests/e2e/ebpf_datapath.rs::the_compiled_symbol_spelling_is_discovered_as_a_triple`, plus `the_unprefixed_spelling_is_not_a_case` as its negative control; both run unprivileged in the `test` job |
| Bind the datagram listener on the TCP listener's port | `the_datagram_relay_is_wired_into_the_daemon` asserts `datagrams.port() == daemon.port`; reverting the fix fails it and both two-namespace UDP cases |
| Generate `__builtin_offsetof` | the release job builds with the distribution's clang; `crates/xtask/src/dist.rs` pins the flags |
| Enter namespaces with `nsenter --net=` | `control_dhcp::a_dhcp_lease_is_acquired_while_daer_owns_the_wan` reaches `datapath attached` |
| Build and unpack the release artifacts on every push | `.github/workflows/ci.yml`'s `package` job, including a byte-for-byte reproducibility diff |

## 5. Content hooks added

`daemon.udp_unavailable` already existed and was emitted when the datagram bind failed; the
gap was that a *successful* bind on the wrong port is silent. The new assertion is the hook:
`daer status` reports one `datapath.port`, and the daemon must prove both transports own it.

## 6. Residual limits

- The `package` job unpacks the artifacts and runs `daer check`, but it does not install them
  with `dpkg`/`systemctl` on a disposable host. That is still the delivery check
  (`scripts/delivery-check.sh`).
- The aarch64 datapath object is compiled from `ebpf/kern/headers/vmlinux-arm64.h`, a
  snapshot. A kernel whose struct layout differs needs `daer-datapath-*-src.tar.gz` and
  `build-object.sh`; nobody has yet verified the arm64 snapshot against a live arm64 kernel.
- The privileged jobs still run as root on GitHub's hosted image. A kernel change in that
  image is a change in what they measure; the job comments say which parts are fixtures.
