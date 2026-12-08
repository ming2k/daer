# Build & Run Guide

How to build `daer` from source and run it on a development machine. This is the contributor
view: it names the tasks that build and check the tree.

An operator setting up a real box wants [Getting Started](../tutorials/getting-started.md) and
[Deployment](../how-to/deployment.md) instead; they cover the redirect, the policy route and the
systemd unit, which this page deliberately does not repeat.

---

## 1. Prerequisites

| Thing | Why |
| :--- | :--- |
| Rust 1.95+ (edition 2024) | the workspace's MSRV, enforced by `rust-version` |
| Linux 6.6+ | TCX (`BPF_TCX_INGRESS`/`BPF_TCX_EGRESS`), `bpf_loop`, and the cgroup hooks the datapath uses |
| `clang` | compiles `ebpf/kern` — there is no prebuilt object in the repository |
| `bpftool` | dumps the per-kernel `vmlinux.h` the datapath includes |
| cgroup v2 | the six `pname` hooks attach to the unified hierarchy at daemon startup |
| `CAP_BPF` + `CAP_NET_ADMIN` + `CAP_PERFMON` + `CAP_SYS_ADMIN` | only for the privileged gates in §4; building and the unprivileged gates need nothing. The first three load/attach the datapath; `CAP_SYS_ADMIN` creates and enters the private ingress namespace (ADR-0038) |

---

## 2. Building

There are two products, and the second one does not come from `cargo build`:

```bash
cargo build --release                  # target/release/daer, target/release/daer-drb
cargo xtask ebpf                       # target/ebpf/datapath.bpf.o  (needs clang)
```

`daer` is the single public binary: `run`, `check`, `route`, `probe`, `status`, `elect`,
`schema`, `version` (ADR-0015/ADR-0041/ADR-0047, `[INV-CLI-01]`). `daer-drb` is the
rule-artifact producer and is
*not* linked into the daemon — `tests/integration/cli_surface.rs` asserts that closure stays
empty (ADR-0031).

For a failure that needs a real backtrace, build the forensic profile:

```bash
cargo build --profile forensic        # line tables + unwinding, not the shipped build
```

The release build is deliberately stripped and `panic = "abort"`. The forensic build keeps
line tables and unwinding so the panic hook and the RAII cleanup paths can produce evidence;
use it only to explain a failure, never as the artifact you deploy.

`cargo xtask ebpf` compiles against `ebpf/kern/headers/vmlinux.h`, a vendored `bpftool` BTF
snapshot. A snapshot is a fixture, not a promise: the datapath sets
`BPF_NO_PRESERVE_ACCESS_INDEX`, so the struct offsets it reads are the snapshot's offsets, and a
kernel whose layout differs will refuse the object in the verifier. Rebuild the header where the
object will run when that happens:

```bash
mkdir -p ebpf/kern/headers
bpftool btf dump file /sys/kernel/btf/vmlinux format c > ebpf/kern/headers/vmlinux.h
cargo xtask ebpf
```

That is exactly what `daer-datapath-*-src.tar.gz`'s `build-object.sh` does on an installed host;
[Deployment § Build](../how-to/deployment.md#prebuilt-linux-artifacts) is the operator view.

`cargo xtask dist` is the release producer: it stages the same tree `cargo xtask install`
writes, adds the distribution files, and emits the Linux tarball and the datapath source
archive. It writes to `target/dist` by default (`--out`, `--version`). The `package` CI job runs
it on every push, including a byte-for-byte reproducibility diff, so a packager that cannot run
is caught by a merge rather than by a tag.

The ABI is generated, not hand-written (ADR-0021). `ebpf/abi.toml` is the only place a map name,
program name, discriminant or struct layout is declared, and `cargo xtask abi` writes both
`ebpf/kern/daer_abi.h` and `crates/daer-ebpf/src/generated.rs` from it. Both are tracked, so a
line that smells wrong is either a stale artifact — regenerate it — or a change that belongs in
`abi.toml`.

---

## 3. Running it locally

```bash
sudo ./target/release/daer check -c daer.example.toml     # unprivileged: does it compile?
sudo ./target/release/daer run   -c config.toml --object target/ebpf/datapath.bpf.o
```

`daer.example.toml` is the minimal starter configuration and validates offline with no network
access. For progressive recipes covering subscriptions, rule sets, Fake-IP, and protocols, see
the [Configuration Guide](../how-to/configuration/index.md).

To ask what the daemon *would* do without touching the box, add `--dry-run`:

```bash
daer run -c config.toml --dry-run --object target/ebpf/datapath.bpf.o
```

That is the unprivileged half of the verification split in ADR-0029: it builds the generation,
validates the object against the ABI, computes the runtime parameter and reports which
capabilities the next phase would need — and returns before the port is bound, the device pair is
created, the private ingress namespace exists, any sysctl or policy route is written, or `bpf()` is
called.

A real run creates `daer0ns` first, then creates the veth pair with `daer0peer` already inside
it, before binding the listeners. If the listener and the packet are in different namespaces,
`bpf_sk_assign` can report success and the transport stack still answers `NO_SOCKET`; the
namespace is a prerequisite, not an optimization.
The host must already have the forwarding and martian sysctls listed in
[`docs/how-to/deployment.md#host-sysctls`](../how-to/deployment.md#host-sysctls); the daemon
checks them and refuses to change them.
`nsenter --mount=/proc/$(systemctl show -p MainPID --value daer)/ns/mnt ip -n daer0ns link`
and `... route` are the topology checks; the mount is private to the daemon, so the host's
`ip netns list` does not show it.

---

## 4. Verifying

The per-layer commands, and the ones to run before pushing:

```bash
# L1: unit tests in library and binary targets
cargo nextest run --workspace -E 'kind(lib) + kind(bin)'
# L1: doctests (nextest does not run them)
cargo test --workspace --doc

# L2: the root integration harness
cargo build -p daer-cli -p daer-drb --bins
cargo nextest run --workspace -E 'binary(integration)'

# L3: the root e2e harness (most tests skip without privilege)
cargo nextest run --workspace -E 'binary(e2e)'
```

The checks that do not run Rust tests are the ABI drift check, the diagnostic event catalog
check (`cargo xtask events --check`), the incident-record check
(`cargo xtask incident --check`), `cargo fmt --check`, `clippy -D warnings`, and the
unprivileged preflight (`cargo xtask preflight`). `.github/workflows/ci.yml` runs the same
steps, with tests selected by nextest filtersets.

[Test Architecture](testing.md) defines what belongs in each layer, the unit-test placement
rules, the skip policy, and the privileged test commands. The two privileged gates answer
different questions over different dependency closures, so neither substitutes for the other.
Locally, run them with `cargo xtask e2e` (builds as your normal user, elevates only the
compiled `e2e` binary via `sudo`, fails on any `skipped: ` line, and isolates `ingress` inside
a private network + mount namespace so host firewalls and an active `daer.service` do not
interfere):

```bash
cargo xtask e2e kernel   # verifier, TCX, cgroup v2 pname hooks, and in-kernel datapath cases
cargo xtask e2e ingress  # transparent TCP/UDP4/UDP6, private netns lifecycle, DHCP, cli_live, SIGHUP
cargo xtask e2e          # both gates in order
```

The underlying raw commands CI runs are:

```bash
cargo build -p daer-cli --bin daer
cargo test -p daer-tests --test e2e --no-run
binary="$(find target/debug -type f -name 'e2e-*' -perm -u+x \
  -printf '%T@ %p\n' | sort -nr | head -n 1 | cut -d' ' -f2-)"

# does the eBPF object load and behave?
cargo xtask ebpf --tests
sudo "$binary" --include-ignored --nocapture --test-threads=1 \
  ebpf_kernel::the_object_loads_and_verifies \
  ebpf_kernel::a_tcx_program_attaches_to_loopback \
  ebpf_kernel::cgroup_hooks_attach_to_the_unified_hierarchy \
  ebpf_datapath::every_datapath_case_passes

# does a redirected flow reach the daemon and come back?
DAER_NETNS_TEST=1 sudo --preserve-env=DAER_NETNS_TEST "$binary" \
  --nocapture --test-threads=1 \
  control_transparent:: control_transparent_udp4:: control_transparent_udp6:: \
  control_netns_lifecycle:: cli_reload::
```

The tests skip with a reason when a fixture is missing. A skip is a fact on a laptop and a
hole in CI, so the privileged CI jobs run the same binary and fail on the `skipped: ` line.
The remaining non-test entry points are documented in
[`scripts/README.md`](../../scripts/README.md).

## 5. Diagnosing a flow

The daemon's decisions are reachable without running it, and they come from the same loader the
daemon uses (`[INV-LOADER-01]`), so a diagnostic cannot disagree with the service:

```bash
daer route example.com --why -c config.toml
daer check -c config.toml --nodes
daer probe node <tag> -c config.toml
```
