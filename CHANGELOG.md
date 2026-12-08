# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.9] - 2026-12-08

### Added

- **Manual group elections with configured `default`, cache fallback, and election-scoped probing ([ADR-0057](docs/adr/0057-manual-group-elections-and-cache-fallback.md)).**
  `type = "manual"` elections now accept a `group` pool in addition to a singleton `node`, support
  an explicit `default` node, fall back deterministically when a persisted runtime choice is no
  longer present after a subscription refresh, and support election-scoped probing via `daer probe`
  alongside aligned table formatting in `daer-cli`.
- **Canonical node identifiers and `@<sub_name>:<slug>` subscription namespace ([ADR-0058](docs/adr/0058-canonical-node-identifiers-and-subscription-namespace.md)).**
  Subscription nodes are now canonicalized into Unicode-safe kebab-case identifiers under the
  `@<sub_name>:<slug>` namespace with deterministic collision disambiguation, avoiding shell
  quoting friction and namespace ambiguity with hand-written `[[node]]` entries. Shared base64
  decoding is consolidated in `daer-primitives::encoding`.
- **`cargo xtask e2e` subcommand.** Builds unprivileged and runs privileged kernel and ingress
  E2E gates via `sudo`.

### Changed

- **`scripts/install.sh` hardening.** Release configuration installation now applies `0640`
  permissions explicitly via `install -Dm0640`, and `post_install_hardening` removes legacy
  pre-TCX artifacts (`/usr/bin/daer-cleanup`, `/usr/lib/daer/datapath.o`) and tightens existing
  runtime/secret directories (`go-rwx`).

## [0.1.8] - 2026-12-07

### Added

- **One interface can carry both the WAN and the LAN role.** A host with a single physical
  port — a laptop on Wi-Fi, or a router-on-a-stick gateway — can now name the same device in
  `lan-interface` and `wan-interface`. `daer-config` no longer rejects the overlap, `daer run`
  no longer re-rejects it after resolving `wan-interface = "auto"`, and
  `daer-control::datapath::attach` partitions the configured interfaces into disjoint LAN,
  WAN and Shared roles before attaching. A `Shared` device gets the combined-role hooks
  (`wan_lan_ingress_l2/l3`, `lan_wan_egress_l2/l3`), which parse each packet once and
  dispatch WAN-then-LAN or LAN-then-WAN on `DAER_TC_CONTINUE`; the other two roles are
  attached exactly as before. This is the "explicit attach plan with its own test" the
  2026-11-14 amendment to ADR-0024 required before the combined hooks could come back.
- **`scripts/install.sh --release`: a one-line install that actually works.** The script used
  to open with `cd "$(dirname "${BASH_SOURCE[0]}")/.."` to find the workspace it builds from,
  so a piped `curl … | bash` — the form the README documents — had no checkout to resolve and
  could not run. `--release` resolves the newest tag from the GitHub releases redirect,
  accepts only a `vX.Y.Z` spelling, downloads the `linux-gnu.tar.gz` for the host architecture
  and `SHA256SUMS` over HTTPS, requires exactly one checksum line for the archive, verifies it
  with `sha256sum --check --strict`, and extracts it. A configuration the operator already has
  is preserved across the upgrade, and the backup/rollback snapshot covers the installed
  `usr/*` set rather than a previous `/etc`. Building from a checkout remains the default for
  a script that is not piped.

### Changed

- **The Debian package is gone; the tarball and the installer replace it.** `cargo xtask dist`
  now emits two artifacts instead of three, and the hand-assembled `ar`/`control`/`conffile`
  code path and its tests are removed. Debian and Ubuntu users install with
  `scripts/install.sh --release` or `sudo tar -C / -xzf …`; an existing package installation
  should be removed with `apt remove daer` first so two packagers do not both claim
  `/usr/bin/daer`. The release workflow publishes only the tarball and the datapath source
  archive, and its `publish` job is now gated on `github.event_name == 'push'`, so a
  `workflow_dispatch` dry run cannot reach a step that needs a tag.
- **`wan-interface = "auto"` overlap is no longer an error.** The previous release rejected a
  resolved LAN/WAN overlap with "one interface cannot carry both roles in this build". That
  message no longer describes the datapath, and the case it described is the feature above.
  A `lan-interface` entry that is empty or repeated is still rejected — the check that guard
  became, and what its negative control now pins.
- **The datapath scratch maps are one map.** `pkt_scratch_map`, `parse_ctx_scratch_map`,
  `route_ctx_scratch_map`, `wan_egress_route_scratch_map` and `conntrack_args_map` are now
  fields of a single `percpu_scratch_map`, taking the object from 21 maps to 17. No field is
  shared between subsystems, so the scratch argument is unchanged. `outbound_connectivity_map`
  moves from `preamble.h` to `state.h` with the rest, and `unused_lpm_type` is renamed
  `lpm_trie_template`, which is what it is. Generationality is now read from the generated
  `PER_GENERATION`/`SHARED` sets instead of a hand-maintained match that could drift from
  `ebpf/abi.toml`.
- **The vendored `vmlinux.h` is 432 lines instead of 155,998.** The full `bpftool` BTF dump is
  replaced by a minimal self-contained UAPI + CO-RE header covering only the structs the
  datapath reads. A host whose kernel layout differs still rebuilds against its own BTF with
  `build-object.sh`, which runs the real `bpftool btf dump`; `daer check --object` remains the
  gate that refuses an object the kernel will not accept.

### Fixed

- **A missing verifier guarantee in the CO-RE path is now tested.** `cgroup.h` reads
  `BPF_CORE_READ(task, mm, arg_start)`, which only relocates if `task_struct` and `mm_struct`
  keep `preserve_access_index`. Trimming `vmlinux.h` puts that attribute under manual control
  for the first time, so `core_relocations_are_present_and_apply_to_host_btf` asserts that
  the host's own `/sys/kernel/btf/vmlinux` relocation actually changes the instruction
  stream, and `datapath_compiles_for_big_endian_bpfeb` builds the object for `bpfeb`. Both are
  unprivileged, so a regression fails on a merge rather than on a privileged run.
- **The C datapath harness is navigable.** `bpf_test.c`/`bpf_test.h` (5,485 lines of cases
  and helpers) are split into `tests/cases/` and `tests/helpers/`, and `xtask` copies
  subdirectories recursively instead of special-casing `src/` and `tests/`. The case count is
  now 60: the three new shared-role cases cover the WAN→LAN and LAN→WAN fall-through and the
  negative control where an unsupported L4 protocol short-circuits with `DAER_TC_PASS` rather
  than reaching the LAN redirect.

## [0.1.7] - 2026-12-07

### Fixed

- **Every CI gate passes again.** The defects below are independent, each is covered by a
  falsifier, and `v0.1.6` shipped with all seven jobs red and no published artifacts.
- **The aarch64 release build compiles.** `Security::auto()` called
  `std::arch::is_x86_feature_detected!` unconditionally, and that macro is a compile error on
  every other target: the `aarch64` build job died in `cargo xtask preflight` before a single
  binary was produced, so no ARM release could be published. Detection is now per-architecture
  and mirrors the reference's `HasAESGCMHardwareSupport` — AES **and** PMULL on ARM64, AES,
  PCLMULQDQ, SSE4.1 and SSSE3 on x86 — with ChaCha20-Poly1305 as the answer everywhere else.
- **The kernel datapath gate runs its cases again.** `reset_routing` converted `routing_map`
  with `HashMap::try_from`, but the map is a `BPF_MAP_TYPE_ARRAY`; `aya` rejected the view with
  `invalid map type 2` before the first case ran and all 57 cases reported that same line. The
  harness addresses it with `Array`, and `flow_state_maps_use_lru_eviction`'s neighbour
  `the_routing_tables_are_arrays_the_harness_can_address` pins the map type from the compiled
  object, so the mistake is caught by an unprivileged job.
- **The kernel datapath harness threads the write-back.** `BPF_PROG_TEST_RUN` returns the
  packet and skb context as the program left them; the harness discarded both, so `check` read
  a zeroed packet and returned `DAER_TC_DROP` for all 57 cases even after they ran. `run` now
  returns the write-back (bounded by `data_size_out`/`ctx_size_out`), `pktgen` → `setup` →
  `check` are chained, and `test_architecture`'s source gate fails when `run_case` stops
  threading it — the check needs no capability, so the defect cannot hide until a privileged
  run.
- **The test object gets the short UDP expiry it was written against.**
  `wan_egress_udp_expired_state_recreates_handoff` seeds a state expired "by exactly one
  nanosecond" from `bpf_ktime_get_ns()`. With the production 300-second backstop that
  subtraction underflows on a host whose uptime is below it, `udp_conn_state_expired()` treats
  the entry as live, and the case silently exercises the existing-state path — it passed on
  machines with long uptime and failed in CI. `bpf_test.c` documents the requirement and
  `cargo xtask ebpf --tests` now passes `-DUDP_CONN_STATE_TIMEOUT_NS=1000000000`; the
  production object keeps the documented backstop.
- **The C self-checks read the tproxy mark the way the datapath writes it.** `set_tproxy_cb`
  packs the listener kind into the high nibble of `cb[0]` and
  `tproxy_daer0peer_ingress` compares `(cb0 & 0x0fffffff)`, but the `check_*` helpers compared
  the whole word — so every case that expected a redirect (20 of 57) failed on its own
  assertion. The mask now matches, and `ebpf_object` asserts the two spellings stay in step.
- **The LPM template is the inner map, as the reference harness had it.** `bpf_test.c`'s
  `setup` programs write their prefixes into `unused_lpm_type` and then read them back through
  `lpm_array_map[slot]`; the slot must therefore hold *that* map. A freshly created trie of the
  same shape inserts and loads and then misses every lookup, which kept 22 `ipset`,
  `source_ipset` and redirect cases red. The harness also drains `trace_pipe` after each case
  now, so a failing `check` names the field it disagreed with instead of only its verdict.
- **The harness primes the two maps `aya` leaves to the caller.** `bpf_test.c` declares
  `entry_call_map`'s tail-call target in its `.values` initialiser and `lpm_array_map` is an
  `ARRAY_OF_MAPS` whose slots must hold a live inner trie; `Ebpf::load` writes neither, and the
  reference `bpf2go` harness did both. Without the tail-call target 29 cases ran `setup` to its
  end without ever reaching the datapath, and without a trie `route_match_lpm` answered
  `-EFAULT`. `prepare` loads every program, points `entry_call_map[0]` at
  `tproxy_wan_egress_l2`, and gives each of the `MAX_LPM_NUM` slots a trie sized like the
  object's `unused_lpm_type` template.
- **The link-layer variant is read namespace-aware.** `LinkKind::of` parsed
  `/sys/class/net/<if>/type`, which reports the *initial* network namespace's devices: the
  DHCP fixture's veth (`dw*`) exists only inside the daemon's private netns, so the read failed
  with `ENOENT` and the daemon refused to attach — the `e2e-ingress` gate failed on its own
  skip detector. The type now comes from `SIOCGIFHWADDR` on an `AF_INET` socket, which resolves
  the device in the calling namespace, and three tests cover the loopback/absent/overlong cases.
- **The supply-chain gate passes.** `cargo deny check` failed on four advisories. `serde_json`
  is bumped to `1.0.157` (RUSTSEC-2026-0649, RUSTSEC-2026-0650), `pin-project-lite` to `0.2.19`
  (yanked `0.2.17`), and `x25519-dalek` to `3.0` — the only release on `curve25519-dalek`
  `5.1.0`, which is the patched line for RUSTSEC-2026-0620.

## [0.1.6] - 2026-12-07

### Added

- **`EX_CONFIG` (78) exit status.** A missing configuration file, a TOML syntax error, a
  schema/semantic validation failure and a routing-lowering failure now exit `78` instead of
  `1`; transient failures (network fetches, runtime I/O, kernel errors) stay on `1` so
  `Restart=on-failure` can still retry them. `install/daer.service` sets
  `RestartPreventExitStatus=78`, so a typo in `/etc/daer/config.toml` stops immediately
  instead of burning through `StartLimitBurst` and locking out `systemctl restart`. `daer
  check` classifies the same failures the same way, so the deployment gate and the daemon
  cannot report a broken configuration with two different statuses.
- **Install backups and rollback.** `scripts/install.sh` backs up any previously installed
  artifacts under `/var/lib/daer/backups/<timestamp>` (a `manifest.sha256`, metadata and a
  relative `latest` symlink), prunes to the newest `DAER_BACKUP_KEEP` (5), and gains
  `--list-backups` and `--rollback [BACKUP]`. Rollback verifies the manifest and the file set
  against the backup before touching a live file, and refuses any path outside `usr/`.

### Changed

- **`[[routing.rule]].name` is optional.** When it is set it must still be non-empty and
  unique; unnamed rules are labelled by index (`rule #0`) in `daer route` and render as
  `"name": null` in the JSON report. Whether a name is present is part of the canonical policy
  hash, so adding or removing one is a reload change rather than a silent no-op.
- **The event-rate contract is a compile-time constant, not a `.rodata` injection point.**
  `struct daer_event_rate` and the two reserved keys it carried are gone; the window, the
  reserved keys and the map capacity are `EVENT_RATE_*` macros in the datapath. The two
  reserved event types (6 and 7) are removed and the remaining types are renumbered —
  `REDIRECT_UPDATE_FAILED` 8→6, `SYN_REBIND_REROUTED` 9→7, `MAX` 10→8 — with the Rust mirror
  and `daer_ebpf::telemetry::event_type_name` following.
- **The vendored BTF tree is one snapshot, not five.** Only the headers the datapath actually
  includes are kept; `bpf_tracing.h`, `bpf_probe_read.h`, `bpf_timer.h`, `socket_defs.h`,
  `pkt_cls_defs.h` and the per-architecture `vmlinux-{arm64,riscv,powerpc,loongarch}.h` files
  are deleted. The misspelled `upai_in6_defs.h` is replaced by a hand-written
  `uapi_in6_defs.h` that supplies the IPv6 `IPPROTO_*` constants a BTF-derived `vmlinux.h`
  cannot provide. `vmlinux.h` is the x86_64 snapshot; to build for another architecture, point
  `DAER_BPF_HEADERS` at a snapshot taken on that architecture.
- **`daer.example.toml` is a minimal starter**, not the annotated reference. It validates
  offline with no network access; the field-by-field tables are in
  [`docs/reference/configuration.md`](docs/reference/configuration.md) and the progressive
  recipes in the [Configuration Guide](docs/how-to/configuration/index.md).
- **`cargo xtask install` no longer removes pre-TCX leftovers** (`/usr/bin/daer-cleanup`,
  `/usr/lib/daer/datapath.o`); those releases are far enough behind that the removal is dead
  weight in the install path.
- `.gitattributes` marks `ebpf/kern/headers/**` as `linguist-vendored` and the generated ABI
  and catalog bindings as `linguist-generated`, so repository statistics describe hand-written
  code and the header pruning does not distort a diff review.

### Fixed

- **A malformed `log-level` was classified differently by `check` and `run`.** `daer check`
  exited `1` while `daer run --dry-run` exited `78` for the same configuration, contradicting
  the new exit-status contract. Both now report a `daer_config::ConfigError`, and a test pins
  the parity. A TOML syntax error was also flattened into a formatted string by the loader, so
  the new classifier could not recognise it at all; `load_resolved` now keeps the typed
  `LoadError` in the `anyhow` chain.
- **`configuration_errors_exit_with_ex_config_78` was not hermetic.** It inherited the
  caller's `RUST_LOG`, which deliberately outranks `log-level`; on a machine with `RUST_LOG`
  exported, `set_log_filter` returned early and the assertion passed without ever exercising
  the path it claims to test. The test now clears the variable first.

## [0.1.5] - 2026-11-28

### Added

- **Prebuilt Linux release artifacts.** `cargo xtask dist` packages the install tree into a
  portable `daer-<version>-<arch>-linux-gnu.tar.gz`, a Debian/Ubuntu `.deb`, and
  `daer-datapath-<version>-src.tar.gz` (the datapath source plus `build-object.sh`, which
  rebuilds the object against the target host's own BTF). The archives are byte-for-byte
  reproducible: `SOURCE_DATE_EPOCH`, sorted ustar members and `gzip -n`, so the published
  `SHA256SUMS` can be checked against a local rebuild. `.github/workflows/release.yml`
  builds them on a tag for x86_64 and aarch64 on Ubuntu 22.04 (glibc 2.35), verifies the
  unpacked tree with `daer check`, and publishes; the new `package` CI job runs the same
  packaging on every push so a broken packager cannot reach a tag.
- **`package` CI job** builds the artifacts, unpacks them, runs `daer check` against the
  installed configuration and object, and diffs two consecutive runs to prove the artifacts
  are reproducible.

### Fixed

- **CI is green again.** Three independent, deterministic defects were making every push
  red (INC-0002):
  - `DrbSet::decode` allocated `Vec::with_capacity(header_count)` before bounds-checking the
    payload, so a corrupt DRB header asking for `u32::MAX` IPv4 intervals requested 32 GiB
    and aborted the process on any host without overcommit. The slice is now resolved first,
    and the domain-record capacity is clamped to what the stream can hold.
  - The kernel-datapath harness read its `pktgen_`/`setup_`/`check_` case list from symbol
    names spelled `testpktgen_…`, so it discovered zero of the object's 57 triples and
    panicked with a message that blamed the build. The `test` prefix is stripped for
    discovery and restored for lookup, with an unprivileged unit test and a negative control.
  - The transparent datagram listener bound its own ephemeral port while `tproxy to :<port>`
    names the TCP listener's port, so every redirected UDP flow reached a socket with no
    listener. `TransparentDatagramListener::bind_with_options` now takes the port to bind and
    `Daemon::bind` passes the TCP listener's, asserted by
    `the_datagram_relay_is_wired_into_the_daemon`.
- **The datapath object builds with the distribution's clang.** `daer_abi_assertions.h`
  emitted `_Static_assert(offsetof(...))`, and `headers/bpf_helpers.h` redefines `offsetof`
  as a pointer expression that clang 15 rejects in a constant expression. It now emits
  `__builtin_offsetof`.
- **The DHCP e2e fixture can start the daemon.** It entered its namespace with
  `ip netns exec`, which re-mounts `/sys` as a private sysfs and hides the cgroup v2
  hierarchy, so `daer run` refused to attach its `pname` hooks. It now uses
  `nsenter --net=`.
- **CI jobs fail for datapath reasons only.** The privileged jobs resolve the `e2e` binary
  from Cargo's own `--message-format=json` output instead of the newest `e2e-*` file in
  `target/debug` (a restored cache could hold a stale one), retry the apt and `xray` fetches
  that used to turn red on a mirror hiccup, and every job has a timeout.

### Changed

- **The documentation names the prebuilt artifacts.** [Deployment](docs/how-to/deployment.md#prebuilt-linux-artifacts)
  and the README cover the archive layout, the glibc floor, reproducibility, and rebuilding
  the datapath object on a kernel whose BTF differs.

## [0.1.4] - 2026-11-26

### Added

- **`BPF_STATS_HANDOFF_UPDATE_FAILED` datapath counter** and `flow.datagram_table_full`
  diagnostic event so `routing_handoff_map` update failures and UDP session table saturation
  are never silent.

### Changed

- **Flow-keyed eBPF state maps use kernel LRU eviction.** `redirect_track`,
  `routing_handoff_map`, `cookie_pid_map`, and `conn_state_map` are now
  `BPF_MAP_TYPE_LRU_HASH` without `BPF_F_NO_PREALLOC`, preventing map exhaustion on
  long-running daemons.
- **Transparent UDP `:53` DNS interception is stateless.** Intercepted UDP DNS queries are
  answered via `DatagramAction::Reply` on short-lived tasks without consuming datagram
  session table slots or spawning long-lived reply pumps.

### Fixed

- **UDP reply pumps are bounded to session and relay lifetime.** `Peer::drop` and relay
  shutdown abort active reply pumps, downstream replies refresh idle liveness, and closed
  sessions evict themselves immediately by `flow_id` without holding a strong reference cycle.

## [0.1.3] - 2026-11-16

### Breaking

- **The diagnostic event contract changed.** Several events now carry the fields their call
  sites can actually supply, and the catalog no longer promises fields nothing emitted:
  `daemon.datapath_attached`, `daemon.health_started`, `daemon.shutdown`, `dryrun.listen`,
  `generation.reloaded`, `provider.updated`, `provider.refresh_published`,
  `flow.rejected`, `flow.abnormal_end`, `flow.datagram_rejected`, `dns.transient_error`,
  `dns.send_failed`, `datapath.object_missing` and `datapath.event` changed their field sets.
  `flow.dial_failed` gained `detail`. Dashboards and alert rules that match on the removed
  fields must be updated.

### Added

- **`dial-timeout` and `tcp-keepalive` process settings.** The outbound deadline now covers
  DNS, TCP, TLS and the proxy protocol handshake as one budget; TCP keepalive is applied to
  data-path outbound sockets (`"0s"` disables it).
- **Passive failure cooldown for elections.** `failure-threshold` (default `3`) and
  `cooldown` (default `30s`) skip a candidate after consecutive live-flow dial failures and
  emit `election.node_cooldown`. A successful dial or healthy probe clears the cooldown. If
  every candidate is cooling, selection falls back to the best candidate instead of refusing
  all traffic until a timer expires.
- **Structured dial failures.** `flow.dial_failed` now carries the failing stage, a stable
  error code and a `detail` string; DNS, TCP, TLS and protocol-handshake failures are no
  longer flattened into one "connect failed" message.
- **Subscription and provider summaries** are emitted as `subscription.summary` and
  `provider.summary` info events instead of being mixed into `daer check` warnings.
- **New event-catalog entries** for `flow.relay_reset`, `flow.shutdown_aborted` and
  `flow.datagram_refusal_suppressed`; suppressed repeated datagram refusals are bounded by a
  short-TTL, capped negative cache.

### Changed

- **netune is upgraded to `v0.1.1`.** TLS profiles are applied through
  `TlsRouterConnector`/the owned TLS connector, DoT uses the router connector, and the
  outbound handshake budget is shared across the layers instead of restarting per phase.
- **A peer reset ends a relay at `debug`,** not as a client-visible warning; shutdown
  abort of an in-flight flow is recorded as `flow.shutdown_aborted` rather than
  `flow.abnormal_end`.
- **Packaging uses `--locked` and schema 6.** The package build and `scripts/install.sh`
  no longer resolve a different lockfile, and the generated `/etc/daer/config.toml` matches
  the current configuration schema.

### Fixed

- **Vision no longer switches to raw copy before a split `Direct` block is complete.** A
  multi-record `Direct` downlink could stop decrypting outer TLS records too early and leak
  ciphertext into the inner stream; the switch now waits for both content and padding.
- **`daer check` on the packaged configuration no longer fails with
  `unknown schema version 5`.**
- **The `SIGTERM` lifecycle e2e assertion no longer mistakes the normal
  `panicked=0` shutdown counter for a panic.**
- **DNS upstream error codes are derived from typed errors** instead of matching English
  message substrings.

## [0.1.1] - 2026-11-15

### Breaking

- **Datagram diagnostic events carry both endpoints.** `flow.datagram_refused`,
  `flow.datagram_session_failed`, `flow.datagram_session_closed` and
  `flow.datagram_reply_failed` now report `source` and `destination`;
  `flow.datagram_forward_failed` reports `destination`. The previous `address` field was
  the client source and could not distinguish a DHCP broadcast from a client flow.
- **`daer check` reports the kernel tier.** It now prints `kernel policy: equivalent`,
  `partitioned (…)` or `full deferral (…)` and uses the same resolved loader as `daer run`
  and `daer route` ([INV-LOADER-01]).

### Added

- **`daer check --json` and `daer route --json`.** Both commands now emit a versioned
  (`schema = 1`) JSON document for deployment gates and scripts. `route --json` always
  carries the rule trace; `check --json` carries the kernel tier, domain plan, object and
  host summaries, and warnings. Human-only `--nodes` is rejected with `check --json`
  rather than embedded in an unstable shape.

### Fixed

- **IPv4 routing rules now match in the kernel.** The Rust LPM and handoff encoders use the
  datapath's IPv4-mapped IPv6 form (`::ffff:a.b.c.d`, `u6_addr32[2] = 0x0000ffff`) instead
  of a zero-filled prefix. Every IPv4 prefix rule previously missed, handing all IPv4 flows
  to userspace. The encoding is declared once in `ebpf/abi.toml`.
- **DHCP is never proxied.** The datapath passes BOOTP/DHCPv4 (UDP 67/68) and DHCPv6
  (UDP 546/547) through on both WAN egress and ingress, and on LAN ingress. This prevents a
  lease renewal from being re-originated by the userspace UDP relay, which cannot send the
  broadcast and left the host without an address after the lease expired.
- **A partitioned kernel policy is no longer reported as a full deferral.** The daemon and
  the dry run distinguish prefix rules that execute in the kernel from a policy that hands
  every flow to userspace.

## [0.1.0] - 2026-11-14

The first release candidate for staging deployment. The unprivileged contract and the
userspace ingress path are green; the target-host kernel, delivery and soak gates in
[Production Readiness](docs/dev/production-readiness.md) still define whether it is
certified for general traffic.

### Breaking

- **DNS interception is active by default whenever `[dns].upstream` is declared.** `:53`
  UDP and TCP flows reaching the control plane are now answered by `daer-dns` without
  requiring `[dns].bind` or changes to `/etc/resolv.conf`. Set `[dns].intercept = false` to
  keep the old pass-through behaviour, or when only the explicit `[dns].bind` listener
  should answer queries ([ADR-0054](docs/adr/0054-transparent-dns-interception.md)).
- **Fake-IP no longer requires `[dns].bind`.** It requires an active DNS ingress
  (`[dns].intercept` or `[dns].bind`) and at least one `[dns].upstream`. A configuration
  that enables Fake-IP with no upstream is now a load error.

### Added

- **Transparent DNS interception (`[dns].intercept`).** UDP and TCP `:53` queries are
  answered in-process, including Fake-IP, `[dns.request]` routing and the cache. `asis`
  falls through to the client's original resolver without consuming TCP bytes. The
  optional `[dns].bind` listener remains available for hosts that also want a local
  resolver socket ([ADR-0054](docs/adr/0054-transparent-dns-interception.md)).
- **Direct outbound Fake-IP unwrapping.** A `direct` TCP or UDP flow whose destination is
  a synthetic `198.18.0.0/15` address is resolved to a real address through the configured
  DNS upstreams, respecting `so-mark` and `[dns.request]`, instead of dialing a synthetic
  address ([ADR-0055](docs/adr/0055-direct-fake-ip-unwrapping.md)).
- **Single-instance daemon ownership.** The daemon takes an exclusive
  `/run/daer/daer.lock` before creating the private ingress, deletes `daer0` synchronously
  on drop, and reclaims a stale link before creating a new pair. This removes the
  `systemctl restart` race that could trip `start-limit-hit`
  ([ADR-0056](docs/adr/0056-single-instance-ingress-ownership.md)).

### Fixed

- **TLS 1.3 and Vision writes no longer fail under backpressure.** A partial socket write
  or `Pending` after framing now retains and drains the frame instead of returning
  `Ok(0)`, which made `copy_bidirectional` fail with `WriteZero` and corrupt long-lived
  streams.
- **The IPv4 transparent ingress test brings `lo` up** in a fresh user namespace, matching
  the IPv6 fixture.

### Changed

- **One install entry point and no project-specific test runner.** `scripts/install.sh`
  builds and installs the release artifacts; `scripts/delivery-check.sh` is the privileged
  real-delivery and `SIGKILL` gate. The old `scripts/verify/` and `scripts/ops/` runners
  are removed. Privileged CI runs the `e2e` binary directly and fails on any `skipped: `
  line, so a skip cannot read as coverage ([ADR-0052](docs/adr/0052-layered-test-architecture.md)).

## [0.0.15] - 2026-11-14

### Breaking

- **Configuration schema 6 makes routing actions bare strings and renames the defaults.**
  `routing.fallback`, `dns.request.fallback` and `dns.response.fallback` become `default`.
  An `action` or `default` is `"direct"`, `"block"`, or the name of a declared `[[election]]`;
  the `{ election = "name" }` table is rejected. The legacy aliases are removed: `tag` must be
  `name`, the node types `socks`/`ss`/`any-tls` are no longer accepted, the `vision` and
  `vision-udp443` flow aliases are gone, and `[[rule-provider]]` must be `[[rule-set]]`.
  `dns.ipversion-prefer` is `"any"`, `"ipv4"` or `"ipv6"` instead of `0`, `4` or `6`, and DNS
  TTLs are duration strings (`"60s"`) rather than bare seconds.

### Changed

- **The shared primitive crates are renamed.** `daer-common` is now `daer-primitives`; the
  dev-only `daer-test-support` crate is now `test-support` and still never enters a production
  dependency closure. `daer route explain` renders an election action by name.

## [0.0.14] - 2026-11-14

### Breaking

- **Configuration schema 5: the process scope is the top level, and probe belongs to the
  election ([ADR-0053](docs/adr/0053-process-scope-and-election-owned-probe.md)).** `[global]`
  is removed; `log-level`, `lan-interface`, `wan-interface` and `disable-waiting-network` are
  top-level keys. `[global.tls]` becomes `[tls]`. `so-mark` is no longer a configuration key:
  the internal loop-evasion mark is the fixed constant `0x64616572`. `[global.probe]` is
  removed: each `[[election]]` resolves its probe from built-in defaults, `tolerance` is an
  election policy key valid only for `min-moving-avg`, and a manual election rejects probe
  settings because it is never scheduled for probing. Top-level scalar keys must appear before
  the first table header.
- **Configuration schema 4: domain acquisition is explicit and DNS-first.**
  `[global].sniffing-timeout` and `auto-sniff-punt` are deleted. A `domain(...)` rule now
  requires `[routing.sniff] enabled`; `enabled = true` allows a bounded first-packet
  inspection and requires `timeout`, while `enabled = false` never inspects payload and
  forbids `timeout`. DNS/Fake-IP always wins: Fake-IP, then a unique DNS-snooper candidate
  for `(client, resolved)`, then the explicit sniff, then address. `[dns].bind` is the only
  listener switch; `[dns.fake-ip] enabled = true` requires it and no longer starts port 53
  implicitly. The DNS snooper stores a candidate set, so an ambiguous shared address is
  reported rather than silently resolved to the last writer. See ADR-0050 and ADR-0051.
- **Configuration schema 3: routing actions are outbounds and rules are named tables.**
  `[routing].rules` is deleted. Each rule is a `[[routing.rule]]` table with a stable `name`,
  a `match` expression, and a typed `action`:
  `action = "direct"`, `action = "block"`, or `action = { election = "proxy" }`. The same
  action type is used by `fallback`. `direct` and `block` are built-in outbounds, not nodes or
  elections; election results are node outbounds. Built-in names are reserved for node labels.
  The match language is a conjunction normal form with one canonical vocabulary
  (`domain`, `dip`, `sip`, `dport`, `sport`, `l4proto`, `pname`, `mac`, `dscp`, `ipversion`,
  `rule-set`, `ip-set`, `domain-set`); the `provider`, `ip` and `port` aliases are deleted.
  See ADR-0049.
- **`direct` is a routing verdict, not a node.** `[[node]] type = "direct"` and `direct://`
  links are rejected. Use `action = "direct"` in a `[[routing.rule]]` or as `fallback`, and
  remove a detour when the inner leg is direct. `daer probe node direct` remains a local-path
  diagnostic, but it never enters the node pool. Built-in policy names (`direct`, `block`,
  `must_rules`, `<OR>`, `<AND>`) are also reserved as node names, so a label cannot make the
  probe and the compiler disagree about what a name means.
- **Intrinsic-TLS protocols put TLS in `[node.tls]`.** Trojan, AnyTLS and Hysteria 2 no longer
  accept flat `sni`, `allow-insecure` or `pin-sha256`; their TLS parameters are one table.
  VLESS/VMess keep `[node.security]`, because there the security layer is selectable
  (`none`/`tls`/`reality`).
- **Hysteria 2's node shape is layered.** `ports` is the port-union string
  (`"443,20000-20010"`), `[node.bandwidth]` holds `up-mbps`/`down-mbps`, `[node.quic]` holds
  windows, durations and `congestion`, `[node.port-hopping]` holds the hop schedule, and
  `[node.obfs]` stays a tagged table. The old flat `hop-interval`/`up-mbps`/`congestion` keys
  are gone.
- **The global `allow-insecure` switch is gone.** Certificate verification is a property of
  one node's TLS leg, not of the daemon: a single self-signed or expired node must not turn
  verification off for every other node. Use the node-level key instead — under
  `[node.security]` for VLESS/VMess, and under `[node.tls]` for Trojan, AnyTLS and
  Hysteria 2. Subscription links that carry `allowInsecure=1` already map to that node.
- **`wan-interface` is `"auto"` or an explicit interface list, never a mix.** The old
  `wan-interface = ["auto"]` spelling is rejected; write `wan-interface = "auto"` to follow
  the default route, or `wan-interface = ["eth0", "wg0"]` to name egress interfaces. `auto`
  is no longer a list element, so there is no order-dependent duplicate or ambiguous
  "automatic selection plus a named interface" state. An empty explicit list remains an
  error, and repeated names are rejected.
- **Configuration schema 2 separates resources from elections
  ([ADR-0046](docs/adr/0046-resource-election-model.md)).** `[[group]]` is now a pure
  candidate pool; `[[election]]` is the routing target and the owner of the selection rule and
  probe settings. Routing rules and `fallback` name elections, never groups. A node can be an
  election input directly (`node = "…"`), and a single node no longer requires a dynamic group.
  `group.policy`, `group.health-check`, `[global.health-check]`, `tcp-url`, `tcp-method`,
  `fixed(n)`, and rules targeting groups are rejected. The clean break has no schema-1 shim.
  Schema 3 keeps the model and replaces the string action with the typed
  `action = { election = "…" }` spelling described above.
- **Runtime elections are controlled by `daer elect <election> <node>` / `--reset`
  ([ADR-0047](docs/adr/0047-runtime-election-control.md)).** A separate
  `/run/daer/admin.sock` (`0600 root:root` by default; opt-in `0660` group delegation) is
  the authorization boundary; overrides
  persist under `/var/lib/daer/elections.json`. `daer status --nodes/--groups/--elections`
  are the read-only views. There is no separate control binary and no dynamic URL policy
  creation.
- **Linux 6.6 is now the minimum kernel, and TCX is the only TC attachment
  ([ADR-0042](docs/adr/0042-tcx-only-linux-6-6.md)).** The classic `cls_bpf` path,
  `DAER_TC_ATTACH`, the `clsact` qdisc ownership logic, the crash-recovery journal,
  `daer-cleanup`, and the systemd `ExecStopPost=` hook are deleted. TCX links are fd-owned,
  so every TC program detaches when the daemon exits, including after `SIGKILL`; the veth
  peer is created directly in the private ingress namespace, so the namespace and the pair
  have one lifetime. Incident bundles are written directly to `/var/lib/daer/incidents`.
  Pre-TCX state is not migrated: an operator upgrading across this boundary must remove a
  stale host qdisc/filter explicitly.
- **Node names must be unique across the resolved pool ([ADR-0044](docs/adr/0044-outbound-detour-chain.md)).**
  A `detour` names exactly one node, so duplicate `name`/`tag` values are now a load error
  instead of an ambiguous pool. A `direct` node also cannot declare `detour` (it has no server
  leg to replace); route to the inner node's group instead. URI chain strings (`a -> b`) remain
  rejected — the chain is a structured `[[node]] detour`.

### Changed

- **The reference example now validates on a clean, offline machine.** Its rule-set
  declarations are commented templates; the active routing rules use inline `dip(...)` and
  `domain(...)` predicates. Uncomment the `[[rule-set]]` blocks and switch to `rule-set(...)`
  when the compiled artifacts are available. This removes the previous 404-on-first-run
  experience without weakening the rule-set documentation.
- **Action-target validation has one implementation.** Configuration validation, generation
  construction, and the CLI diagnostic path all call
  `daer_config::validate::check_action_target`, so a group is rejected as an action in the same
  way everywhere.
- **The internal direct node dialer is gone.** `NodeDialer` no longer carries a `DirectTransport`
  or accepts `direct`/`direct://` links. The built-in direct policy uses the control plane's
  `DirectDialer`; `daer probe node direct` remains a diagnostic special case.
- **Rule provider declarations are now `[[rule-set]]` tables.** The shorter key describes
  what the entry is — a named, reusable set of IP and domain patterns — and keeps it distinct
  from the predicate-and-action rules in `[routing].rules`. `rule-set(name)` is the preferred
  routing predicate; `provider(name)` and the legacy `[[rule-provider]]` table remain accepted
  as aliases. The internal resolver is still the rule provider pool.
- **The datapath translation unit and object are named for the datapath, not one of its
  hooks.** `ebpf/kern/tproxy.c` is now `ebpf/kern/datapath.bpf.c`; the build produces
  `target/ebpf/datapath.bpf.o`, the test object is `datapath_test.bpf.o`, and packaged
  installs use `/usr/lib/daer/datapath.bpf.o`. The `.bpf` stem follows the eBPF toolchain
  convention and makes the object's target explicit. Program and map names such as
  `tproxy_lan_ingress_l2` are ABI and are unchanged. Operators using a custom `--object`
  path or a packaged unit must update the path (ADR-0024, naming amendment).
- **Daemon artifacts are private by construction.** `state.json`, `events.jsonl`, incident
  bundles and `persist.d` subscription caches are written with explicit `0600`/`0700`
  modes, and the unit sets `UMask=0077`. Previously the modes depended on the caller's umask;
  `persist.d` can contain node credentials.
- **`pname(...)` is now backed by attached cgroup v2 hooks.** The loader attaches the six
  `cgroup/` programs to the unified hierarchy at startup; a host without cgroup v2 fails the
  datapath gate instead of accepting an inert process-name rule. `pname` describes the local
  process that opened a host-originated flow, not a LAN client's process.
- **The inherited TCP offload/sockmap path was removed.** It described a Go control plane
  and a Go session that do not exist in this Rust project; no loader path attached it or
  populated `fast_sock`/`tcp_offload_*`. The three programs and three maps are gone from the
  object and ABI.
- **The four combined-role classifiers were removed.** The supported topology is one role
  per interface. `lan-interface ∩ wan-interface` is rejected at validation (and after
  `wan-interface = "auto"` resolves at startup); a single-interface dual-role mode would be
  a separate feature with its own attach plan.

### Fixed

- **A package upgrade removes the pre-TCX cleanup helper and object.** `post_install`,
  `post_upgrade` and `post_remove` remove `/usr/bin/daer-cleanup` and
  `/usr/lib/daer/datapath.o`; `cargo xtask install` removes the same legacy paths from a live
  or reused staging tree. A package manager cannot remove a manually installed orphan it
  does not own.

- **REALITY offers both key shares and reports the current Xray client version.** The
  ClientHello now carries `X25519MLKEM768` and classic `X25519` over the same ephemeral
  secret, and the handshake accepts either group from the server. Current nodes still
  authenticate the hybrid share; older nodes that only inspect classic X25519 no longer
  forward the flow to the impersonated site. `VERSION` tracks Xray 26.11.9.

### Added

- **IPv4 UDP has a real two-namespace `tproxy` gate.**
  `crates/daer-control/tests/transparent_udp4.rs` builds the client/origin topology, asserts
  the negative control, the
  origin nonce and the relay counters, and is required as `3-udp4` in the privileged e2e job.
  The old single-namespace test stays ignored because its fixture is invalid.
- **Outbound detour chains ([ADR-0044](docs/adr/0044-outbound-detour-chain.md)).**
  `[[node]] detour = "<name>"` makes an outer proxy protocol run over another node's server
  leg while still carrying the flow's final target; `[[subscription]] detour` applies the
  same chain to every node a subscription contributes. Chains are validated as a DAG (unknown,
  self-referential and cyclic edges are load errors), health probes traverse the chain, and
  `daer route nodes` / `daer probe node` report it. Hysteria 2 cannot be the outer hop because
  its QUIC socket stack has no datagram-under-proxy seam; a detoured SOCKS5 node is TCP-only
  because a UDP associate would bypass the chain.

### Tests

- **The test suite is layered, and nextest selects each layer ([ADR-0052](docs/adr/0052-layered-test-architecture.md)).**
  `cargo nextest run --workspace -E 'kind(lib) + kind(bin)'` runs unit tests,
  `-E 'binary(integration)'` runs the root integration harness, and `-E 'binary(e2e)'` runs the
  privileged harness. Doctests remain `cargo test --workspace --doc` because nextest does not
  support them. CI runs the layers as separate jobs.
- **External tests moved to one workspace harness.** The root package `daer-tests` owns
  `tests/integration/main.rs` and `tests/e2e/main.rs`, each compiling many modules; `tests/common`
  and the dev-only `daer-test-support` crate share scratch directories, nonces and binary
  lookup. The number of test link steps drops from one per file to two.
- **The test-architecture audit is an integration test.**
  `tests/integration/test_architecture.rs` enforces ignore reasons, harness placement, the
  dev-only test-support boundary, and the `DAER_REQUIRE` key set. It found that `3-netns` was
  emitted but never required, so the private-ingress lifecycle could skip while the job stayed
  green; it is now in `DAER_REQUIRE`.
- **A QUIC Initial whose varint token or packet length exceeds `MAX_SNIFF_LEN` is malformed.**
  `sniff_quic` used to return `NeedMore { want: <declared length> }`, asking a caller that
  obeys the budget to buffer an unbounded amount. The new unit and integration tests pass
  hostile lengths and a deterministic arbitrary-byte corpus through both entry points.
- `tests/integration/rule_ast_canonical_contract.rs` asserts insertion-order-independent
  canonicalisation and exact, contiguous, aligned decomposition over deterministic interval
  corpora; `tests/integration/observe_catalog_contract.rs` validates the generated event
  catalog's codes, severities, counters, rate groups, remediations and required fields.
- **Unit-test modules that dominated their file moved to sibling files.** The test bodies of
  `daer-cli/src/main.rs`, `daer-relay/src/{serve.rs,inbound/udp.rs,relay/datagram.rs}`,
  `daer-dns/src/{resolver.rs,cache.rs}`, `daer-config/src/{model.rs,validate.rs}` and
  `daer-control/src/decide.rs` now live under `src/<module>/tests.rs`; the production files
  keep only `#[cfg(test)] mod tests;`.

## [0.0.13] - 2026-11-11

### Changed

- Documentation now distinguishes verified IPv6 UDP `tproxy` coverage from the still-unproven
  IPv4 fixture in the roadmap and deployment guide.

## [0.0.12] - 2026-11-11

### Added

- **Typed diagnostic plane ([ADR-0040](docs/adr/0040-typed-diagnostic-plane.md)).** New
  Layer 1 `daer-observe` crate with a generated event catalog (`crates/daer-observe/events.toml`),
  stable event codes/severity/remediation, `flow_id`/`query_id` correlation, neutral
  `DialFailure`/`ErrorCode`, typed redaction (`Secret`, `RedactedLink`), and a dependency
  firewall: only `daer-observe` and the CLI subscriber may use `tracing`. Client-visible
  failures (dial, relay, DNS upstream, datagram session) are now `warn` events instead of
  `debug`-only lines. `cargo xtask events --check` fails on catalog drift, a raw `tracing`
  macro, or a call-site severity mismatch.
- **`daer status` and runtime snapshots ([ADR-0041](docs/adr/0041-runtime-status-verb.md)).**
  The daemon writes `/run/daer/state.json` every five seconds and serves the same snapshot on
  a read-only `/run/daer/control.sock`; `daer status [--json|--bundle]` reads the live socket
  or falls back to the state file and says which it used. The snapshot includes generation,
  policy hash, datapath attachment, flow/datagram/DNS counters, and the BPF counters.
- **Kernel telemetry has a consumer.** `bpf_stats_map` (17 keys) and `event_ringbuf` (10
  record types) are declared in `ebpf/abi.toml`, generated on both sides, and read by
  `daer-ebpf::telemetry`. The daemon drains the ring, emits `datapath.event`, and publishes
  non-zero `bpf_stats_map` deltas as `datapath.stats`. A dropped kernel event is counted by
  `BPF_STATS_EVENT_DROP`, not silently lost.
- **Incident artifacts and post-bug enforcement.** Panic hook and `SIGUSR1` write a redacted
  bundle (`manifest.json`, `snapshot.json`, `events.jsonl`, `README.txt`) under
  `/var/lib/daer/incidents`; the JSON event stream is written to `/run/daer/events.jsonl`.
  Incident records moved to `docs/dev/incidents/` and are validated by
  `cargo xtask incident --check` (signal, event codes, regression test references).

- **Opt-in TCX attachment for the host TC hooks.** `DAER_TC_ATTACH=tcx` uses `bpf_link`
  instead of classic `cls_bpf`, so the host filters detach with the process (including
  `SIGKILL`) and no `clsact` qdisc is created. It is a validation knob, not the default:
  the real-daemon delivery check (`DAER_TC_ATTACH=tcx scripts/ops/daer-netns-e2e.sh`) must
  prove `bpf_sk_assign` delivery on a 6.6+ kernel before the default changes.
- **`daer check --host` gates the host sysctl prerequisites.** It reads `/proc/sys` and
  exits non-zero on a missing forwarding or martian setting; the host install script runs it
  before restarting the service, so a misconfigured host fails the gate instead of the unit.
- **Full IPv6 dual-stack data path.** `listen_socket_map` now has four slots — tcp4, udp4,
  tcp6, udp6 — and `assign_listener` selects by protocol and family. The daemon publishes the
  IPv6 UDP listener fd and refuses to attach if either datagram family is missing, so a v6
  datagram can no longer be assigned to a v4 socket. `tests/object.rs` pins the map capacity
  and `daer-ebpf` pins the key order.
- **Optional IPv6 Fake-IP (`dns.fake-ip.inet6`).** A second, independent synthetic pool
  answers `AAAA` with addresses in the configured IPv6 prefix. When `inet6` is absent the
  historical IPv4-only behavior is preserved: `AAAA` is an empty NOERROR so dual-stack clients
  fall back to the synthetic `A`.
- **Systemd readiness, watchdog and lifecycle notifications (`daer-cli`, `install/daer.service`).**
  `daer run` now implements the small `sd_notify` protocol directly: it reports startup
  progress, sends `READY=1` only after the listeners and datapath are attached,
  `RELOADING=1`/`READY=1` around `SIGHUP`, `STOPPING=1` before draining, and feeds
  `WATCHDOG=1` when the unit sets `WatchdogSec=`. The shipped unit is `Type=notify`,
  `NotifyAccess=main`, and restarts a wedged control plane instead of leaving it "active".
- **`daer run --shutdown-timeout <SECONDS>`.** Bounds the grace period for already-relayed
  flows after `SIGTERM`/`SIGINT`; `0` stops immediately. The shipped unit uses `5` rather
  than the ten-second manual default.
- **Transparent-ingress incident record and convergence checklist.** The private-namespace
  fix, reply-socket readiness, accept-loop liveness, and health-probe failures are documented
  together in [`docs/dev/incidents/0001-transparent-ingress.md`](docs/dev/incidents/0001-transparent-ingress.md),
  with the falsifier for each and an eight-point checklist for future changes.

### Changed

- **Host forwarding sysctls are prerequisites, not daemon state.** `daer run` no longer writes
  `net.ipv4.ip_forward`, `net.ipv4.conf.all.forwarding`, `net.ipv4.conf.all.rp_filter`,
  `net.ipv4.conf.all.arp_filter` or `net.ipv6.conf.all.forwarding`; it fails with the exact
  key and a `/etc/sysctl.d/99-daer.conf` remediation when they are not set. A `SIGKILL` can
  no longer leave a host-global forwarding policy changed. The `daer0`/`daer0peer` per-device
  and namespace-local knobs are still owned and removed with their devices. See
  [`docs/how-to/deployment.md#host-sysctls`](docs/how-to/deployment.md#host-sysctls).
- **The recovery journal is versioned, and `daer-cleanup` is host-TC-only for current runs.**
  A v2 journal carries `interface`/`qdisc` records only; the namespace, pair and ingress
  sysctls die with the process, and host-global sysctls are prerequisites. A pre-v2 journal
  (or a missing journal from an older run) still triggers the full legacy restore. This is
  the last step before `daer-cleanup` can be retired once the host TC attachment is fd-owned.
- **Rule provider paths are system-wide only.** HTTP providers cache under
  `/var/cache/daer/rules` (`DAER_RULE_CACHE_DIR` overrides); operator-managed local
  `.drb`/`.rules` files belong under `/var/lib/daer/rules`; `/etc/daer` is configuration
  only. The XDG/`$HOME/.cache` fallback and package-shipped rule paths are removed. The
  systemd unit creates `/var/lib/daer` via `StateDirectory` and `/var/cache/daer` via
  `CacheDirectory`, and the package creates the empty `/var/lib/daer/rules`.
- **A cancelled daemon now stops its datagram task instead of leaving it spinning.**
  `Daemon::serve` wraps the spawned UDP relay in an abort-on-drop guard, and
  `TransparentDatagramListener::recv` clears Tokio readiness with `try_io` when `recvmsg`
  returns `WouldBlock`. Dropping the serving future previously detached the relay; an
  edge-triggered readiness loop could then spin on `recvmsg(EAGAIN)` until the runtime shut
  down.
- **Rule attributes are removed from Canonical Rule Source ([ADR-0039](docs/adr/0039-remove-rule-attributes.md)).**
  `@attribute` suffixes, `DomainRule::attributes`, `RuleSet::drop_attribute`/`strip_attributes`,
  and `daer-drb compile --without` are gone. The DRB v2 binary is unchanged; the text grammar
  carries patterns only. `dat_to_rules.py` ignores the upstream `.dat` attribute fields.
- **The ingress namespace mount now dies with the daemon.** `daer run` unshares a private
  mount namespace and mounts a tmpfs at `/run/netns` before creating `daer0ns`. A `SIGKILL`
  therefore releases the namespace, its veth pair, its policy routes, and its namespace-local
  sysctls with the process; the host `/run/netns` is untouched. Diagnostics enter the
  daemon's mount namespace with `nsenter --mount=/proc/<pid>/ns/mnt`. `daer-cleanup` remains
  for the host-side TC filters and global sysctls, which are not namespace-owned.
- **Runtime system state is now self-cleaning, including after a crash.** The datapath
  journal records every host sysctl change and every `clsact` qdisc it creates under
  `/run/daer` before making it; normal Rust destructors restore them, and the dedicated
  `daer-cleanup` helper invoked by `ExecStopPost=` replays the journal after `SIGKILL`,
  panic or a stop timeout. Cleanup also detaches stale host TC filters, deletes the ingress
  namespace and veth pair, and removes host table-2023 policy routing. A failed
  `PreparedIngress` setup now removes the pair it created, and
  `RuntimeDirectoryPreserve=yes` prevents systemd from deleting the shared `/run/netns`
  directory (and other applications' namespaces) on stop.
- **The service unit no longer duplicates configuration loading at startup.**
  `ExecStartPre=/usr/bin/daer check` re-ran the same subscription and rule-provider fetches
  that `daer run` performs before it binds anything, doubling startup network work on every
  start and restart. `Type=notify` now makes systemd wait for the daemon's own pre-bind gate,
  so a broken configuration still fails before the service is considered started. The unit
  also restarts after one second instead of five and bounds shutdown at 15 seconds instead of
  thirty.
- **Scripts now have one home and one purpose per directory.** The privileged
  verification gates live under `scripts/verify/`, the legacy GeoData unpacker under
  `scripts/rules/`, and the host install/diagnostic helpers under `scripts/ops/`.
  `cargo xtask kernel-check` and `cargo xtask e2e-check` resolve the new paths, the
  `daer-drb` unpack test follows the rules tool, and `scripts/README.md` is the
  entry-point map. The host helpers take their site configuration with `--config`
  instead of reading a hardcoded path, so credentials stay out of the repository.
  The local install helper and `cargo xtask install` now install `daer-drb` beside
  `daer`, matching the package staging layout.
- **The TCP accept loop no longer shares a task with the datagram relay or a flow decision.**
  `Daemon::serve` uses `serve_parallel`; the join-based `serve_with_datagrams` composition is
  private to the relay's tests instead of part of the public surface.
- **Fixed groups are absent from the health-probe table.** A `fixed(n)` policy is explicit
  operator intent and is not rewritten by probes.
- **Health probes and reply sockets are included in `INV-MARK-01`.** The invariant now names
  every socket daer creates, not only outbound dials.

### Tests

- `serve::tests::a_slow_decision_does_not_block_accepting_the_next_flow` fails if the accept
  loop awaits a flow decision.
- `inbound::udp::tests::the_reply_socket_factory_is_the_socket_that_sends` fails if the reply
  path bypasses the namespace factory.
- `health::tests::a_fixed_group_has_nothing_to_probe` fails if a fixed group re-enters the
  probe path.
- `sd_notify::tests::a_filesystem_socket_receives_the_exact_datagram` fails if readiness is
  never sent; `a_status_value_cannot_smuggle_extra_fields` fails if a status line can inject
  another notification field.
- `daer-control/tests/transparent_udp6.rs` builds a real client/origin two-namespace
  topology, installs an `ip6` tproxy rule and policy route, requires the negative control to
  fail without the daemon, then requires the origin's nonce and the relay counters to advance.
  `scripts/verify/e2e-check.sh` runs it as `3-udp6`; CI makes a skip fatal.

### Fixed

- **`cargo xtask install` now installs under the live `/usr` by default.** An empty
  `DESTDIR` was treated as a relative base, so the default command created `./usr/bin`
  under the caller's working directory instead of `/usr/bin`. The install target is
  normalised once, and a test pins both the default and a staged tree.
- **The host install script no longer forgets `daer-cleanup`.** `daer-install-netns.sh`
  stages with `cargo xtask install --destdir` and copies that tree instead of naming
  binaries itself, so the unit's `ExecStopPost=` helper cannot be omitted. `cargo xtask
  install` also fails when the datapath object or the unit is missing instead of silently
  installing a service that cannot start.
- **The crash journal no longer records per-device sysctls.** `daer0`/`daer0peer` knobs
  disappear with the device, so recording them only made cleanup write to paths that no
  longer exist. Global and `all/` values are still journaled.

## [0.0.11] - 2026-11-11

### Changed

- **Canonical Rule Source v2 ([ADR-0036](docs/adr/0036-canonical-rule-source-v2-and-symbolic-syntax.md)).**
  Domain rules use symbolic syntax: `example.com` is a suffix, `.example.com` matches
  subdomains only, and `=example.com` is exact. The `full:`/`suffix:` spellings are retired and
  produce a named migration warning; `.rules` rendering and `daer-drb decompile` emit the
  canonical symbolic form. Decompile→compile remains byte-identical on a 120,000-pattern
  corpus.
- **Per-provider rule refresh ([ADR-0037](docs/adr/0037-per-provider-refresh-cadence.md)).**
  HTTP providers are checked on their own declared `interval`; the daemon wakes on the shortest
  cadence and skips providers that are not due. A `304 Not Modified` or byte-identical response
  keeps the running generation (and its measured node latency); only changed content is
  republished, and a failed refresh keeps the current rules.
- **netune 0.0.24: owned QUIC and HTTP/3.** `daer` now pins the `v0.0.24` release.
  netune owns the RFC 9000/9221 QUIC engine and the RFC 9114/9204 HTTP/3 + QPACK stack,
  so `quinn`, `quinn-proto`, `h3`, `h3-quinn` and the vendored fork disappear from the
  production graph ([ADR-0035](docs/adr/0035-quic-and-http3-in-netune.md)). The bump also
  carries netune's bounded TLS/HTTP2/QUIC parsing, DPLPMTUD and per-connection QUIC
  lifecycle fixes.
- **Hysteria 2 keeps its product semantics through generic netune seams.**
  Salamander/Gecko and source-port hopping implement `netune_quic::QuicUdpSocket` and are
  built by a per-connection `QuicUdpSocketFactory`; Brutal implements
  `netune_quic::CongestionControllerFactory`; `pin-sha256` reads
  `Connection::peer_certificates`; keep-alives use `QuicProfile.keep_alive`.
  `disable-path-mtu-discovery` maps to `QuicProfile.path_mtu_discovery`, so the owned
  engine's DPLPMTUD probes are disabled rather than silently ignored. Hysteria 2 streams
  are bridged from netune's raw QUIC halves to `AsyncRead + AsyncWrite` locally, so no
  third-party QUIC stream wrapper returns.
- **Typed observation.** A dial nobody observes uses `TraceCollector::disabled()` (no event
  recorded, no sink, no ring filled); an observed dial installs one `DialObserverSink`
  before connecting, so netune's DNS/TCP/TLS marks stream to the observer and the final
  phases are derived from the actual event log. Hysteria 2 passes the collector into
  `netune-quic` and `netune-http3`, so its QUIC/H3 handshake is no longer outside the trace.

### Fixed

- **Transparent ingress lives in the private `daer0ns` network namespace.**
  A redirected host flow and its listener shared the host namespace; `bpf_sk_assign` returned
  success, but the transport stack still dropped the assigned packet with
  `tcp_v4_rcv … NO_SOCKET`. `daer0peer`, the TCP/UDP transparent listeners, table 2023 and the
  peer sysctls now live in `daer0ns`; the host keeps `daer0`, forwarding, and the redirect
  source. Policy routing is keyed by `iif daer0peer`, not fwmark, because listener replies are
  deliberately marked and must leave through the peer instead of looping to `lo`. The peer
  gets a return address/default route/permanent neighbor so listener replies can cross back to
  the host. The unit and preflight add `CAP_SYS_ADMIN`; a stale host table-2023 rule from an
  earlier run is removed at startup. See [ADR-0038](docs/adr/0038-private-ingress-network-namespace.md).
- **The datapath attaches with classic `cls_bpf`, not TCX.** Aya prefers TCX on
  kernels >= 6.6, but `bpf_sk_assign` is the classic tc-ingress helper the datapath was
  written against. Under TCX it returned success while the assigned packet never reached
  the listener's accept queue. `attach_tc` now uses the netlink/cls_bpf path explicitly,
  matching the reference implementation; `tc filter show` reports the programs again.
- **The datagram relay runs in its own task, and health probes carry the daer mark.**
  The TCP accept loop and the UDP relay previously shared one `tokio::join!` task, so a
  blocking or slow datagram operation could stop `accept(2)` from being polled. They are now
  independent tasks. Health probes use the same `so-mark` as every other daer socket instead
  of being recaptured by daer's own WAN hook, and a bare UDP DNS probe address uses port 53
  rather than falling back to the node's proxy port.
- **UDP replies attempt the syscall before reporting WouldBlock.** The reply path used
  Tokio's `try_send_to`; on a freshly created namespace socket its readiness state could still
  be empty, so every DNS reply failed with `operation would block` without a packet leaving.
  Reply sockets are now std nonblocking sockets whose reply path calls `send_to` directly,
  bypassing Tokio readiness, and the namespace factory creates them inside `daer0ns`.
- **UDP listeners and reply sockets carry daer's socket mark and live in the ingress
  namespace.** The TCP listener already did; the UDP wildcard listeners, every cached reply
  socket, and the namespace reply-socket factory now apply the same mark, so replies are not
  treated as new client flows and redirected again. Reply sockets are created through the
  relay's `ReplySocketFactory` seam, which `daer-control` implements with `daer0ns`.
- **The transparent listener carries daer's socket mark.** The listener's SYN-ACK is
  generated by the kernel, so it never went through a daer dialer and had mark 0. The
  datapath's own-traffic test then treated the reply as a new client flow and routed it
  again, leaving the client with retransmitted SYNs and an empty accept queue. The listener
  now applies the same `SO_MARK` as `PARAM.socket_mark`; the direct-listener test still
  accepts and rejects a self-connect as designed.
- **The v6 transparent listener is `IPV6_V6ONLY`.** Removing reuseport exposed a missing
  `set_only_v6`: Linux's `bindv6only=0` default made the `::` bind collide with the
  `0.0.0.0` listener and the daemon failed with `Address already in use`. The v6 socket is
  now explicitly v6-only, so both families bind the same port without reuseport.
- **The transparent listener is not a reuseport socket.** `bpf_sk_assign` names the exact
  listener that must receive the packet; `SO_REUSEPORT` let the stack run reuseport selection
  again, so the assigned connection never reached the accept queue even though the helper
  returned success. The production listener now sets `SO_REUSEADDR` only;
  `bind_shared` keeps reuseport for the handover test.
- **Redirected packets route locally even without their mark.** `RouteTable` installs
  `iif daer0peer table 2023` (v4 and v6) inside the ingress namespace. `daer0peer` is private
  to the datapath, so an arriving packet is ours by construction; this removes the
  mark-preservation assumption from the local-delivery path. There is deliberately no
  mark-keyed rule in the namespace: the listener's marked replies must leave through the
  peer, and a mark rule would send them back to `lo`.
- **The listener assignment survives the redirect.** The L4 protocol was carried only in
  `skb->cb[1]`; the veth redirect on this kernel preserves `cb[0]` but clobbers `cb[1]`, so
  `daer0peer_ingress` skipped `assign_listener` and the flow never reached the transparent
  listener. The tag now carries the listener kind in the high nibble of `cb[0]` as well, and
  a missing tag is counted (`BPF_STATS_PEER_INGRESS_NO_L4`) instead of disappearing.
- **A restarted daemon no longer inherits the previous run's connection state.**
  `conn_state_map` is pinned across restarts, while `datapath_generation` was the constant
  `1`; an old ACTIVE entry was therefore treated as belonging to the current run, and a
  reused five-tuple was refused as a mid-stream SYN rebind (`BPF_STATS_SYN_REBIND_REJECTED`)
  and then passed through without routing. Each start now uses a fresh generation.
- **Host-generated flows are accepted on `daer0peer`.** A flow the box itself opens has a
  source address that is local on `wlan0`; arriving on `daer0peer`, the kernel treated it as a
  martian source and dropped it before `bpf_sk_assign`, so local DNS and TCP timed out while
  the daemon and the node were both healthy. `datapath::Sysctl` now applies the reference's
  host-veth sysctls to both ends of the pair (`accept_local=1`, `rp_filter=0`,
  `arp_filter=0`, plus the `all` forms) and restores them on exit.
- **The redirect target is published into `daer_ifindex_map`.** The loader carried the
  `daer0` ifindex in `PARAM` and exposed `set_device_ifindex`, but `attach` never called it.
  The map therefore read zero, `bpf_redirect(0, 0)` failed, and every flow handed to the
  control plane was dropped before reaching the listener: the daemon attached and listened
  cleanly while DNS and TCP simply timed out. The C fallback now also treats a zero map
  entry as absent, so an old object cannot repeat the silent drop.
- **`listen_socket_map` is a real `SOCKMAP`.** Its value was declared as `__u64` while the
  kernel and `aya` require a 32-bit socket fd, so attaching failed with
  `listen_socket_map is not a SOCKMAP: invalid value size 4, expected 8`. The map is now
  `__u32`, pinned by the object test `the_listener_map_is_a_sockmap_with_fd_sized_values`.
- **The policy-route installer invokes `ip`.** The `ip rule`/`ip route` argument vectors began
  with the family selector, so the daemon tried to execute `-4` as a program and failed with
  `` `-4` is not installed `` before it reached the policy routing. All four forms now start
  with `ip`, pinned by a unit test.
- **The datapath loads under the shipped unit's capability set.** The fast packet parser
  advances a pointer by header lengths read at runtime (IPv4 IHL, IPv6 extension headers),
  which this kernel's verifier only permits with `CAP_PERFMON` (`allow_ptr_leaks`). The unit,
  deployment guide and `Preflight` capability report now name `CAP_PERFMON`; without it the
  load stopped at `tproxy_wan_ingress_l2` with `pointer arithmetic ... prohibited for !root`.
- **A rejected provider refresh cannot strand new rules.** Refreshes are staged in a copy of
  the provider pool and installed only after `daemon.reload` accepts them; the previous code
  mutated the live pool first, so a failed generation build made the next tick see the new
  rules as "unchanged" and never publish them.
- **An invalid `SIGHUP` no longer stops the daemon.** The provider-cadence rebuild reads the
  configuration a second time; a failed reload now keeps both the running generation and the
  previous schedule instead of propagating the load error out of the signal handler. The
  reload test now sends a second, invalid configuration and asserts the process survives.
- **Packaging plan is valid TOML again.** `packaging/daer.plan.toml` had an unterminated
  staging script, so a package build could not read its own plan; the plan now parses and the
  staging script is closed before the output hooks.
- **Malformed DRB headers are rejected, not indexed.** Every offset and interval count in a
  downloaded `.drb` header is bounds-checked before it becomes a slice index; a corrupt
  provider artifact now returns `DrbError` instead of panicking the daemon.
- **DoT/DoH trust-store failure is a configuration error.** A host without a platform trust
  store now makes the upstream fail with `UpstreamError::Failed` during load/check instead of
  aborting on an `expect` in the constructor.
- **Supply-chain advisory RUSTSEC-2026-0383.** `webpki-root-certs` is updated to 1.0.11,
  removing the distrusted emSign root. `deny.toml` now gates advisories, licenses, sources and
  the single-crypto-provider policy in CI.
- Unused direct dependencies were removed from `daer-cli`, `daer-dns`, `daer-sniff` and
  `daer-proxy-protocols`; `xtask` now inherits the workspace version and license.

## [0.0.8] - 2026-11-07

Release 0.0.8 introduces Shadowsocks 2022 (SIP022) with a dual-stack modular architecture,
rule attribute filtering in `daer-drb compile`, and an unpacker tool for legacy `.dat` rule sets.

### Added

- **Shadowsocks 2022 and AEAD dual-stack ([ADR-0034](docs/adr/0034-shadowsocks-2022-and-aead-dual-stack.md)).**
  `daer-proxy-protocols` implements both classic 2017 AEAD and Shadowsocks 2022 side-by-side with
  strict physical modularity in `v1/` and `v2/`:
  - Shadowsocks 2022 (`v2/`): `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, and
    `2022-blake3-chacha20-poly1305` ciphers.
  - BLAKE3 key derivation with SIP022 subkey context; base64 pre-shared key (16 or 32 bytes)
    validation at load time.
  - Mandatory randomized padding (1..=900 bytes) on empty-payload initial requests.
  - Bidirectional ±30s timestamp validation and server-echoed request salt verification to
    prevent replay and active probing attacks.
  - Structured UDP datagrams with per-session client IDs, packet IDs, and AES-ECB header
    obfuscation.
  - Classic AEAD (`v1/`): `chacha20-ietf-poly1305`, `aes-128-gcm`, `aes-256-gcm`, and
    `xchacha20-ietf-poly1305` retained for full compatibility.
  - Unified SIP002 link parser supporting both legacy base64 userinfo and standard
    `method:password` authority.
- **Rule attribute filtering in `daer-drb compile`.** Added `--without <TAG>` flag to drop domain
  rules carrying specific attributes (e.g. `--without ads`) during binary artifact compilation.
- **Legacy GeoData `.dat` unpacker.** Added `scripts/dat_to_rules.py` to unpack legacy `geosite.dat`
  and `geoip.dat` files into Canonical Rule Source format without linking Protobuf into the runtime.
- **Architectural Decision Record ([ADR-0035](docs/adr/0035-quic-and-http3-in-netune.md)).**
  Ratified migration plan for QUIC and HTTP/3 client transports to `netune-quic` and `netune-http3`,
  consolidating crypto under `aws-lc-rs` and restoring [INV-NETUNE-01].

## [0.0.7] - 2026-11-06

Three subsystems were reworked around one theme: a single declaration, and a gate that proves
it is the single one. This is a patch bump because no configuration key was removed and no
node type was dropped — a 0.0.6 configuration still loads — but the rule-artifact format, the
protocol layer types and the generated kernel ABI all changed shape.

### Added

- **DRB v2 and the canonical rule source ([ADR-0031](docs/adr/0031-drb-v2-and-canonical-rules.md),
  [ADR-0027](docs/adr/0027-one-intermediate-rule-set.md), `[INV-DRB-01]`).** `daer-rule-ast` is
  the new intermediate form: every source is read into one `RuleSet`, and `daer-drb` — which
  replaces `geodrb` — writes DRB v2 from it and nothing else. Two sources naming the same rules
  therefore produce **byte-identical** artifacts, and `compile(decompile(drb)) == drb`.
  `daer-geodata` and its Protobuf decoder are deleted, so the runtime can no longer be the
  thing that speaks `.dat`. `daer-drb compile|decompile|inspect|test` is the operator's entry
  point, and `crates/daer-cli/tests/surface.rs` asserts the daemon links none of it.
- **A flat, front-coded domain table ([ADR-0032](docs/adr/0032-flat-front-coded-domain-table.md)).**
  The reverse-label radix from ADR-0031 was measured at 1.002 nodes per rule — no sharing at
  all — and 7x slower than a flat table on miss-heavy input. A reversed-label-sorted,
  front-coded flat table replaces it: every published artifact is now smaller than its DRB v1
  equivalent (geosite-cn −37%), and `crates/daer-routing/tests/artifact_budget.rs` pins size,
  decode cost and the miss-vs-hit ratio so the next such change has to argue with numbers.
- **VLESS as orthogonal layers ([ADR-0028](docs/adr/0028-protocol-layering.md)).** Transport
  (`tcp`, `ws`) × security (`none`, `tls`, `reality`) × flow (`none`, `xtls-rprx-vision`), one
  type per layer, composed in one place per protocol. Vision belongs to VLESS and REALITY is a
  security layer, so neither can be configured on a protocol that cannot carry it, and an
  unimplemented combination is a load error that names it — Vision over `ws` is refused because
  the reference refuses it on both ends. `tests/layer_matrix.rs` starts one local `xray` with
  five inbounds and takes a round trip through each reachable row, with a plaintext listener
  dialled as `security=tls` as the negative control.
- **VMess AEAD ([ADR-0030](docs/adr/0030-vmess-aead-only.md)).** The reference's KDF is a
  nested HMAC over aliasing hashers, pinned by six vectors taken from `aead.KDF` itself; the
  sealed header, the three size modes, both ciphers and both data planes are implemented. The
  legacy handshake is not expressible — a non-zero `alterId` is a load error rather than a
  silent downgrade to a replayable format. `tests/vmess_live.rs` takes a round trip through a
  real `xray` inbound for `auto`, `aes-128-gcm` and `chacha20-poly1305`.
- **Hysteria 2, complete ([ADR-0029](docs/adr/0029-hysteria2-socket-stack.md)).** The QUIC
  endpoint is built from `AsyncUdpSocket` layers via
  `Endpoint::new_with_abstract_socket`, so a wrapper cannot be forgotten: Salamander and Gecko
  obfuscation, per-flow session ids, fragmentation and reassembly, the server's congestion-
  control answer and Brutal are all on the datapath. Port hopping uses
  `Endpoint::rebind_abstract`. `tests/hysteria2_live.rs` starts the reference server itself,
  including one configured **with** Salamander, so the obfuscation is proven on the wire rather
  than in a struct.
- **`daer check --object` and `daer run --dry-run`
  ([ADR-0025](docs/adr/0025-verification-at-the-privilege-boundary.md), `[INV-PREFLIGHT-01]`).**
  `--object` validates a compiled datapath object — names, sections and BTF `func_info` —
  against the ABI without loading it, which is the gate a packaging pipeline runs against the
  artifact it is about to install. `--dry-run` reports the generation, the object and the
  capabilities the next phase needs, and returns before the port is bound, the device pair is
  created, any sysctl or policy route is written, or `bpf()` is called. Both need no
  capability, and `crates/daer-cli/src/preflight.rs` enforces the separation by type: the
  mutating calls live behind `Daemon::bind` and `datapath::attach`, which it never names.
- **`daer probe` for links and subscriptions.** `probe node` accepts a direct node link as well
  as a configured name, `--all` probes every node in a configuration, and `--file` probes every
  node a subscription lists (one link per line, base64, or SIP008 JSON). All of them resolve
  through one decoder, so a link in a file and the same link in a configuration cannot probe
  differently.

### Changed

- **The kernel ABI is generated, and the checks that guard it are gates rather than prose
  ([ADR-0021](docs/adr/0021-kernel-abi-single-source.md), `[INV-ABI-01]`).** `ebpf/abi.toml` is
  the only declaration of map names, program names, discriminants and struct layouts;
  `cargo xtask abi` writes both `ebpf/kern/daer_abi.h` and `crates/daer-ebpf/src/generated.rs`
  from it, and the header emits `_Static_assert` for every size, alignment and field offset.
  Three things had to change for that to be a mechanism instead of a claim:
  - **The generated files are tracked.** `generated.rs` is a `pub mod` of a crate
    `cargo test --workspace` compiles, and the generator lives in `xtask`, not in a `build.rs`.
    Untracked — which is what ADR-0021 originally said, on reasoning that holds for the C header
    and not for the Rust module — a fresh clone, a `git archive` tarball and the CI `test` job
    all fail with `E0583: file not found for module 'generated'`, and the tree builds only where
    a previous run happened to leave the file behind.
  - **The drift gate runs on pull requests.** `cargo xtask abi --check` regenerates and compares
    byte for byte, and is now a step in the `test` job. Its only caller had been
    `cargo xtask ci`, which `.github/workflows/ci.yml` does not run, so `[INV-ABI-01]` was
    enforced on a developer's machine and nowhere else.
  - **Two privileged CI gates could skip without the job noticing.** `kernel-datapath` set
    `DAER_REQUIRE: "7-tcp,8"` and `scripts/kernel-check.sh` emits neither key; an entry that
    matches no skip is inert, so every check in that job could skip while it stayed green. The
    keys are now the script's own (`kernel-binary,7`), the job builds the test object only
    `cargo xtask ebpf --tests` produces (without it section 7 skipped for a second reason), and
    `3-tcp,4` — the transparent data path and the `SIGHUP` reload — get the `e2e-ingress` job
    they never had, because `scripts/e2e-check.sh` could already do that work with no caller.
- **The datapath is a set of modules, and its tests are Rust
  ([ADR-0024](docs/adr/0024-datapath-source-layout.md),
  [ADR-0022](docs/adr/0022-datapath-tests-are-rust.md),
  [ADR-0020](docs/adr/0020-datapath-is-daer-own.md)).** `ebpf/kern/tproxy.c` drops from 4,436
  lines to an include list plus the licence string, with the logic split under
  `ebpf/kern/src/` by **map ownership and attach domain** — the cut lines are what a module
  writes and where it attaches, not directory convention. One translation unit is kept
  deliberately: the 512-byte stack budget depends on clang seeing the whole call graph, so the
  split is a source boundary and not a link boundary. The Go harness is replaced by
  `crates/daer-ebpf/tests/datapath.rs`, which discovers the `pktgen_`/`setup_`/`check_` triples
  from the object itself — a case list enumerated in Rust would be a second source that goes
  stale the first time somebody adds a case.
- **The loader loads; it does not repair.** `crates/daer-ebpf/src/elf.rs` is deleted. The C
  spells section names the way `aya` parses them, so the load-time ELF/BTF rewrite that used to
  paper over a mismatch is not just unnecessary but has nowhere to be added back silently. The
  section-prefix rule is checked from `ebpf/abi.toml` instead.
- **`DomainIndex`/`DomainKey` are gone
  ([ADR-0033](docs/adr/0033-one-domain-table-two-vocabularies.md)).** One `DomainTable` serves
  the artifact, the evaluator and inline rules, which removes the 38 ms per-generation bridge
  between two structures that meant the same thing. Routing accepts only `full:` and `suffix:`
  (a bare name is a suffix in both the configuration and a `.rules` file); `keyword:` and
  `regex:` move to `daer-dns`, which owns the exclusion language that actually needs them, and
  `aho-corasick` leaves `daer-routing`.
- **`OpenDatagram` returns the dial target with the connector** (`DatagramLeg`) instead of the
  relay asking twice (`dial_target` then `open_datagram`). The two calls could straddle a
  reload, so a datagram flow could be dialed to a target that the rule which opened its leg had
  never chosen.

### Fixed

- **`--dry-run` claimed to attach the datapath.** Its help text said "attach the datapath and
  exit without serving", which is the opposite of what it does and of what
  [ADR-0025](docs/adr/0025-verification-at-the-privilege-boundary.md) promises: the command
  returns before any mutation, which is the only reason it needs no capability and the only
  reason a dry run can be believed. The text now says what the code does, and distinguishes
  itself from `--no-datapath`, which does serve and skips only the kernel half.
- **The packaging plan installed a binary that no longer exists and gated on the network.**
  `packaging/daer.plan.toml` shipped `geodrb`, deleted with ADR-0031, so a package build would
  have failed at `install`; it installs `daer-drb` now. Its compile-time gate ran
  `daer check --config daer.example.toml`, whose `[[rule-provider]]` tables are `http` sources,
  so the gate needed the network and a published artifact to exist — and failed for reasons that
  had nothing to do with the object it is supposed to validate. It now checks a self-contained
  configuration, the same minimal one `cargo xtask preflight` writes, for the same reason.
- **`cargo xtask e2e-check` did not exist.** `scripts/e2e-check.sh` was written to verify the
  user-space ingress path and the `SIGHUP` reload, and nothing invoked it: `xtask` dispatched
  only `kernel-check`. The two scripts answer different questions over different dependency
  closures, so both are now named subcommands rather than one entry point.
- **Documentation that pointed at what the tree no longer has.** `AGENTS.md` routed to
  `docs/dev/standards/testing.md`, deleted in favour of
  [ADR-0007](docs/adr/0007-verification.md); the workflow guidance told contributors
  to run `make ci`, and there is no `Makefile` — the gates live in `cargo xtask ci` — and named
  `daer-outbound/tests/*` for suites that moved to `daer-proxy-protocols`. `docs/dev/build-and-run.md`
  named crates (`daer-daemon`, `daer-ctl`), a script (`scripts/run-in-netns.sh`) and a
  configuration path that have never existed in this tree; it now describes the tasks the
  repository actually has.

## [0.0.6] - 2026-11-06

### Changed

- **The crate graph is split by reason-to-change, not by history.** Three boundaries were made
  explicit, each recorded in an ADR:
  - **ADR-0017** — proxy product protocols (shadowsocks, trojan, anytls, hysteria2, reality) and
    the minimal TLS 1.3 client moved out of `daer-outbound` into a new `daer-proxy-protocols`.
    `daer-outbound` drops from ~13k to ~4.7k lines and from 30 dependencies to 13: it is now
    only outbound governance (groups, alive sets, measured latency, probes, filters,
    subscriptions) and no longer pulls `quinn`, `h3`, `rustls`, `x25519-dalek` or `ml-kem` into
    anything that merely wants a health check.
  - **ADR-0018** — transparent ingress, `splice`, the UDP session table and flow supervision
    moved out of `daer-control` into a new `daer-relay`. `daer-control` decides; `daer-relay`
    carries. The seam is `Decide` and `DatagramRouter`, and neither names a `Verdict`, a group or
    a policy, so adding a routing concept no longer touches the accept loop and the accept loop's
    tests no longer need a configuration.
  - The ingress half is spelled `inbound` in one place everywhere (`inbound::tcp`,
    `inbound::udp`). It previously mixed `inbound` and `ingress_udp` — the packet-direction
    vocabulary and the proxy vocabulary — inside the same crate.
- `OpenDatagram` now returns the dial target **with** the connector (`DatagramLeg`) instead of
  the relay asking twice (`dial_target` then `open_datagram`). The two calls could straddle a
  reload, so a datagram flow could be dialed to a target the rule that opened its leg had never
  chosen.

### Fixed

- **HTTPS through a REALITY + Vision node did not work at all.** A reference node switches its
  downlink to an XTLS **raw copy** — `Direct` — on the first application-data record after the
  inner `ServerHello`, and stops encrypting: Xray's `VisionWriter` then writes through
  `buf.NewWriter(rawConn)`. daer's reader understood `Direct` as "stop unpadding" only, so its
  record layer kept decrypting plain socket bytes and the session died with
  `AES-128-GCM open failed: the record was altered`. `curl http://…` through the node always
  worked and `curl https://…` never did, which is why `daer probe node` (whose e2e tier was a
  plaintext GET) reported the node as fully operational while every real browsing session broke.
  `Tls13Connection` now carries a `raw_read` switch that Vision sets when it parses `Direct`, and
  `poll_read` hands back socket bytes from that point on. Verified against a local reference node
  with a local TLS origin: before, `unexpected eof while reading` on every attempt; after,
  `<!DOCTYPE HTML>` three runs in a row, with `probe node --url https://…` reaching a public site.
  `a_direct_block_asks_the_layer_below_to_stop_decrypting` pins the reporting, with `Continue` and
  `End` as the negative controls.
- **`daer probe node --url https://…` wrote a plaintext request to port 443.** The e2e tier
  hand-built `GET … HTTP/1.1` and wrote it into the tunnel, which is only correct for `http://`.
  For an HTTPS URL the bytes went out in cleartext, the peer reset, and the probe blamed the node;
  against a public site it "passed" only because an edge answered `400`. It now uses the crate's
  own HTTP client through a one-shot `TunnelConnector`, so TLS is negotiated *inside* the tunnel —
  which is what a TLS probe means.
- **The REALITY interop gate was failing for reasons that were the fixture's fault, not the
  transport's.** `tests/reality_interop.rs` pointed the node's `dest` at `www.microsoft.com:443`,
  so the one test able to catch a REALITY/Vision regression depended on Microsoft's uptime and on
  the machine's egress: it failed intermittently with `the peer closed during the handshake` and
  nothing wrong in this crate. It now starts its own TLS 1.3 destination from checked-in fixture
  certificates (`crates/daer-outbound/tests/fixtures/`, a 7-certificate chain chosen so the
  handshake has realistic record sizes — a small one makes the *node* fail its own padding check),
  and the tunnel is asserted end to end against a **local** HTTP origin instead of
  `example.com:80`. Three separate fixture defects were hiding behind that:
  - the node's log was sent to `Stdio::null()`, so every failure that said "the node's own log
    said:" printed an empty string — the one piece of evidence REALITY and Vision need, because
    both fail silently;
  - since Xray v26.4.15 a `freedom` outbound blocks private and reserved addresses by default for
    flows that arrived through a proxy inbound, and blackholes them for 30-90 s. A local origin is
    a private address, so the node accepted the request, logged `blocked target … blackholing
    connection`, and the client timed out with an empty reply — indistinguishable from a broken
    tunnel. The fixture now grants `finalRules: [{action: allow, ip: ["127.0.0.0/8"]}]`, which is
    a fixture permission and not something a production node should do;
  - a hang reported only "the reply must not hang"; it now prints the partial reply and the node's
    log.
  `DAER_REALITY_DEST` still overrides the destination with a real site,
  `DAER_REALITY_SNI` names the SNI when the destination is an address.
- **The shell's data path check called a pass a skip.** `scripts/kernel-check.sh` section 7
  grepped for any `skipped:` line and reported the whole section as a skip, so a box that cannot
  create a second network namespace (the UDP test's stated prerequisite) read as "nothing was
  proven" even though the TCP redirect, the proxy, and the nonce assertion all passed. The two
  paths are now reported separately.
- **A `SIGHUP` killed the daemon.** `reload` was synchronous and called `block_on(...)` to re-run
  the shared configuration loader, but it runs inside `daemon.serve`'s `select!` — inside the
  multi-threaded runtime — so Tokio refused it outright (`Cannot start a runtime from within a
  runtime`). The main task panicked, the process exited, and every in-flight flow died with it,
  on the *first* reload. Awaiting the loader directly is both the fix and the compile-time
  guarantee: `load_resolved` is `async`, so nothing in the reload path can block a worker again.
  `crates/daer-cli/tests/reload.rs` starts the real binary, sends `SIGHUP`, and asserts the
  process is alive *and* that generation 2 was published; it fails against the old code within
  milliseconds. `scripts/kernel-check.sh` section 8 is what runs it, because a skip in a bare
  container is not evidence about a signal handler.
- **An empty configuration was unrunnable.** `Global::default()` had `wan-interface = []` while
  `daer run` refuses an empty list ("cannot know which interface carries proxied traffic") — so
  `printf 'schema = 1\n'` was reported valid by `daer check` and rejected by `daer run`, and both
  `docs/reference/configuration.md` and `daer.example.toml` said the default was `["auto"]`. The
  default is now `["auto"]`, which is what the reference and the example always promised, and
  `the_defaults_are_a_configuration_the_daemon_can_run` pins it.
- **A `[[group]]` named after a builtin outbound silently meant the builtin.** A configuration
  with `[[group]] name = "direct"` whose only node pointed at a dead SOCKS port loaded cleanly,
  `daer route` reported that node as the selected outbound, and the daemon dialled the flow
  *directly* and returned the origin's bytes — the configuration said one thing and the daemon
  did another. `direct`, `block`, `must_rules`, `<OR>`, `<AND>` and `<Control Plane Routing>` are
  now rejected as group names at load time, from one list in `daer-common` that the rule lowering
  also uses, so the two cannot drift apart.

### Removed

- **`dial-mode` from the configuration reference.** It was documented (and in an ADR's key list)
  but never existed in the model, so `deny_unknown_fields` rejected it. `daer` sniffs whenever a
  rule can use a domain; there is no separate knob. The reference now also documents the keys it
  had been omitting (`sniffing-timeout`, `auto-sniff-punt`, `allow-insecure`, all of
  `[global.health-check]` and `[dns.fake-ip]`) and drops `cache-size`, which is spelled
  `max-cache-size`.

## [0.0.5] - 2026-11-05

### Added

- **DRB (daer Rule Binary) rule artifacts ([ADR-0014](docs/adr/0014-drb-rule-binary-and-providers.md), `[INV-DRB-01]`)**.
  `geoip.dat` and `geosite.dat` are Protobuf streams, so loading `geosite:cn` meant running
  varint decoding, string allocation, and a runtime sort and interval merge on every start —
  a CPU burst on exactly the low-power gateways this runs on. A `.drb` artifact carries
  intervals already merged and domain patterns already sorted by kind, behind a 56-byte header
  with magic, format version, and a SHA-256 checksum, so loading performs zero merging and zero
  normalization and a corrupt or truncated file is refused rather than half-loaded.
  `crates/daer-routing/src/drb.rs`, with `IpIndex::from_merged` and
  `DomainIndex::from_composite` building the indexes directly from those sections.
- **`[[rule-provider]]` declarations (`[INV-PROVIDER-01]`)** — a rule set is
  `type = "file"` or `"http"`, `format = "drb"` or `"text"`, with an optional `interval`.
  Rules reach one through `provider(tag)`, or `ip(provider: tag)` / `domain(provider: tag)` to
  take only part of it (`rule-set`/`ruleset` are accepted as aliases). HTTP providers cache
  under `XDG_CACHE_HOME`, so a non-root user needs no `/etc` write to hold a rule set.
- **`geodrb`, a separate binary for the producers** — `compile`, `inspect`, `convert`, `test`.
  `daer` links no geodata reader and no converter, because a runtime that links a converter
  grows a converter.
- **`daer probe`** — tiered active diagnostics. `probe node <name>` reports L3 resolution, L4
  TCP reachability, and L7 protocol handshake separately, so a firewall-dropped SYN and a wrong
  REALITY key are distinguishable instead of both reading as "unreachable"; `probe url` drives
  a request end to end.
- **`daer route <target>`** — `daer route bilibili.com`, `daer route 1.1.1.1`. Routing lookup
  in the vocabulary network engineers already use, without inventing a source IP and port for a
  query that only concerns a destination. The 4-tuple form still works, and `--why` still
  traces every rule and predicate including the shadowed ones.
- **`daer-outbound/tests/reality_interop.rs`** — REALITY + Vision carried end to end against a
  local reference `xray` inbound that the test starts itself. This is the CI gate the path was
  missing: the pre-existing `reality_live.rs` is `#[ignore]` and needs a credentialed public
  node, so nothing in CI exercised the code that the defect below broke. Two negative controls
  make the positive assertion falsifiable: a wrong `pbk` must be refused rather than forwarded
  to the impersonated site, and a server that speaks no REALITY must not be accepted. Skips
  with a stated reason when no `xray` binary is present.

### Changed

- **The CLI is `run`, `check`, `route`, `probe`, `schema`, `version`
  ([ADR-0015](docs/adr/0015-cli-is-four-verbs.md), [ADR-0016](docs/adr/0016-cli-route-and-probe.md))**.
  `dns serve`, `config validate|fmt|example`, `node convert`, and `rule compile|inspect|convert`
  are gone; what they did is either a producer (`geodrb`), a declaration in the configuration
  (`[[subscription]]` fills the node pool), or part of `daer check`. `daer check` resolves
  subscriptions and rule providers, compiles every rule, builds every group, names every node
  and upstream this build cannot use, and exits non-zero — it is the deployment gate, and
  `daer run` starts the resolver itself rather than exposing a second entry point to it.
  `crates/daer-cli/tests/surface.rs` asserts the dependency closure cannot regrow a producer.
- **Every `geoip:`/`geosite:` reference is now an error that names its replacement** rather
  than a silently empty rule set. `dip(geoip:cn)` reports that the `.dat` format is retired and
  that `provider(<tag>)` is what to write.
- **Build profiles trimmed for a workspace with 23 test targets** (`Cargo.toml`). `dev` and
  `test` now use `debug = "line-tables-only"` with `split-debuginfo = "unpacked"`, and
  dependencies carry no debuginfo. Measured effect: a test binary went from 77–192 MB to
  15–25 MB, `target/debug/deps` from 62 GB to 9.3 GB, and rebuilding after touching one library
  from 666 s to 2 s. `file:line` in a panic message and in `RUST_BACKTRACE=1` frames is
  preserved, which is what the debuginfo was being used for.
- **`cargo xtask ci` bounds its parallelism** to `nproc/2` (`DAER_CI_JOBS` overrides). Cargo's
  default starts all 23 test linkers at once, and the wall-clock cost was dominated by their
  contention rather than their work. The suite now runs in 37 s.

### Removed

- `crates/daer-routing/src/dat_reader.rs` — the streaming Protobuf reader for `geoip.dat` and
  `geosite.dat`, replaced by DRB. `daer-geodata` keeps only what `geodrb convert` needs.
- The `dns`, `config`, `node`, and `rule` verbs, and `route explain`/`route nodes`. They remain
  as hidden stubs whose error names the replacement, so an existing script fails with a
  sentence rather than silence.

### Fixed

- **The shipped systemd unit could not use the features it documented** (`install/daer.service`).
  `ExecStartPre` called `daer config validate`, a verb ADR-0015 removed, so the unit's own
  pre-start gate failed and the service never started; it now calls `daer check`. Separately,
  HTTP rule providers cache under `$XDG_CACHE_HOME`/`$HOME/.cache` and that write is
  best-effort, while `ProtectHome=true` makes the path unwritable — so under this unit a
  provider silently lost its cache and the offline-resilience promise in ADR-0014 was
  unreachable. `CacheDirectory=daer` with `DAER_RULE_CACHE_DIR` points the cache at a path the
  sandbox actually grants.
- **REALITY sessions died immediately after authenticating** (`daer-outbound`). A REALITY node
  flushes a legal zero-length `application_data` record right after the handshake;
  `Tls13Connection::poll_read` answered it with `Ready(Ok(()))` and nothing written, which is
  `AsyncRead`'s encoding for end-of-stream. Every proxied connection through every REALITY node
  returned zero bytes while the node's own log showed the request served. The record is now
  skipped and the loop pulls the next one; termination remains the peer's.
- **A converted node was TOML that could not be loaded** (`daer-config`). Two defects,
  both invisible in the printed text and fatal when pasted back: a nested table rendered as
  `[reality]` instead of `[node.reality]`, and `tag` was emitted twice (once from `Node`, once
  from its flattened endpoint), which TOML rejects as a duplicate key. `to_toml_node` now
  serializes a one-element document so `toml` owns the table headers, and validates the node
  before returning it, so a mistyped cipher reports `unknown method 'aes-128-grm'` instead of
  emitting a block that fails later. `from_link` stays parse-only: for a subscription, "well
  formed and unsupported" has to survive to be reported by name.

## [0.0.4] - 2026-11-01

### Added

- **Datapath State Ownership & Lifecycle Management ([ADR-0013](docs/adr/0013-datapath-state-ownership.md), `[INV-DATAPATH-01]`)**:
  - The transparent proxy datapath owns all box-global routing prerequisites upon attach and tears them down on drop.
  - Automatic `fwmark` policy routing rules and `local default` routes across routing table 2023 for IPv4 and IPv6.
  - Automatic per-interface sysctl configuration for `rp_filter` (loose mode `2`) and IP forwarding (`forwarding = 1`), with clean restoration.
  - Link-layer hook autodetection: inspects interface `ARPHRD` link kind to attach `_l2` TC filters for Ethernet and `_l3` filters for point-to-point / tunnel interfaces, preventing packet truncation.
  - Registered UDP transparent ingress listener in `listen_socket_map` (key `1`), enabling transparent UDP packet reception and forwarding.
- **Kernel Observed Facts & Routing Telemetry ([ADR-0013](docs/adr/0013-datapath-state-ownership.md), `[INV-KERNEL-FACTS-01]`)**:
  - Read observed facts from `routing_handoff_map` (`mac`, `dscp`, `pname`, `pid`) into userspace `KernelObserver`.
  - Honest fact matching: `mac(...)`, `dscp(...)`, and `pname(...)` rules match only when observed; unknown process name (`pid = 0`) is reported as unknown rather than empty string.
- **netune 0.0.5 Upgrade**:
  - Pinned `netune` and `netune-trace` to `v0.0.5`.
  - Integrated `DialObserverSink` with `TraceSink` for streaming transport trace export during outbound dials.

## [0.0.3] - 2026-10-30

### Added

- **AnyTLS Outbound Protocol Engine & Multiplexed Session Substrate**:
  - Full support for the modern AnyTLS protocol (`type = "anytls"` in `[[node]]` and `anytls://` link parsing).
  - First-class multi-stream session multiplexing (`AnyTlsSession`), amortizing TLS handshakes across concurrent transparent proxy flows.
  - Native binary frame codec (`Waste`, `Syn`, `Push`, `Fin`, `Settings`, `Alert`, `UpdatePaddingScheme`, `SynAck`, `HeartRequest`, `HeartResponse`).
  - Robust client authentication flight with SHA-256 password hashing and obfuscation padding.
  - Full TCP and UDP datagram support via UDP-over-TCP (UoT) tunneling (`sp.v2.udp-over-tcp.arpa:53`).
  - Automatic session pooling, keep-alive heartbeat maintenance, and zero-allocation stream relaying.
- **Hysteria 2 Outbound Protocol Engine over QUIC**:
  - Full support for the Hysteria 2 protocol (`type = "hysteria2"` in `[[node]]` and `hysteria2://` / `hy2://` URI links).
  - Native QUIC client integration with `SO_MARK` pre-bind enforcement (`[INV-MARK-01]`) preventing routing loops.
  - HTTP/3 authentication flight (`POST https://hysteria/auth`) with random padding and status `233` verification.
  - Bidirectional TCP tunneling with QUIC varint framing (`0x401` request frame, server response parsing).
  - RFC 9221 QUIC datagrams for native low-latency UDP packet relay.
  - Brutal congestion control downlink advertisement (`Hysteria-CC-RX`) and bandwidth hints (`up-mbps`, `down-mbps`).


## [0.0.2] - 2026-10-30

### Added

- **First-Class Structured Outbound Nodes (`[[node]]`)**:
  - Outbound nodes in `config.toml` are now configured as 100% typed structured tables (`type = "vless"`, `"shadowsocks"`, `"trojan"`, `"socks5"`, `"http"`, `"direct"`).
  - Protocol-specific typed fields with strict schema validation (`server`, `port`, `uuid`, `flow`, `reality`, `method`, `password`, `sni`, `allow-insecure`).
  - Direct typed construction of `NodeDialer` and `Property` eliminating intermediary string-link serialization and re-parsing in the datapath.
- **Node Conversion CLI Command (`daer node convert`)**:
  - `daer node convert "<URI>"` parses any outbound link (`vless://`, `ss://`, `trojan://`, `socks5://`, `http://`, `direct://`) and emits validated `[[node]]` TOML blocks.
  - Supports standard input pipes for batch conversion (`cat links.txt | daer node convert`).
- **Resilient Subscription & Health Probe Handling**:
  - Port normalization for subscription URLs (defaulting HTTPS to 443 and HTTP to 80 when port is omitted).
  - VLESS REALITY fingerprint normalization defaulting to `chrome` when omitted in commercial airport links.
  - Graceful handling of unimplemented protocols from subscriptions (e.g. Hysteria2) as warnings rather than aborting startup.
- **Systemd service unit (`install/daer.service`)**:
  - Out-of-the-box system service definition with `Type=simple` and `ExecStartPre=/usr/bin/daer config validate -c /etc/daer/config.toml`.
  - Zero-downtime reload via `ExecReload=/usr/bin/kill -HUP $MAINPID`.
  - Least-privilege sandboxing: drops root privileges and bounds capabilities to `CAP_BPF`, `CAP_NET_ADMIN`, and `CAP_NET_BIND_SERVICE` via `AmbientCapabilities` and `CapabilityBoundingSet`.
  - Hardened isolation flags: `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `ProtectControlGroups=true`, `ProtectKernelTunables=true`, `LockPersonality=true`, `RestrictRealtime=true`, `PrivateTmp=true`, `ConfigurationDirectory=daer`, and `ReadWritePaths=/etc/daer` allowing subscription persistence in `persist.d/`.
  - High-concurrency limits (`LimitNOFILE=1048576`, `LimitNPROC=4096`, `LimitMEMLOCK=infinity`) and OOM killer protection (`OOMScoreAdjust=-100`).
- **Standardized installation target**:
  - `cargo xtask install` installs the `daer` executable (`PREFIX/bin`), eBPF datapath object (`PREFIX/lib/daer`), and systemd unit (`PREFIX/lib/systemd/system`).
- **Resilient eBPF object path resolution**:
  - When `--object` is omitted or points to default `target/ebpf/datapath.o` outside the source tree, `daer run` automatically falls back to standard system search paths (`/usr/lib/daer/datapath.o`, `/usr/local/lib/daer/datapath.o`, `/usr/share/daer/datapath.o`).
- **Engineering management & governance suite**:
  - Root `AGENTS.md` establishing operational guardrails, architectural mental model, and invariant boundaries.
  - Centralized ADR master index in `docs/adr/index.md`.
  - Engineering standards suite in `docs/dev/standards/` covering architecture, invariants, decision records, documentation taxonomy, and markdown style.
  - Reorganized `docs/` according to the Diátaxis information architecture: `tutorials/`, `how-to/`, `reference/`, `explanation/`, `adr/`, and `dev/`. Zero loose files at `docs/` root.

### Removed

- Retired the legacy `url` string field in `[[node]]` and bare URL string arrays in `node`. All static nodes must now be declared as structured tables.

## [0.0.1] - 2026-10-30

### Added

- **Kernel eBPF Datapath**:
  - TC hook eBPF program with dual-slot routing epochs for atomic policy switching ([ADR-0004](docs/adr/0004-routing-epochs.md)).
  - Early packet classification: direct traffic bypasses userspace entirely; proxy traffic is redirected to the transparent ingress port.
  - Provable equivalence verification: kernel policy tables encode rules identically to userspace or explicitly defer with logged reasons ([ADR-0005](docs/adr/0005-kernel-policy-encoding.md)).
- **Transparent Ingress & Relay**:
  - Linux `IP_TRANSPARENT` listener recovering original destination addresses (`SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST`).
  - Zero-loop socket mark evasion ensuring proxy egress connections are never recaptured into the listener.
  - High-throughput TCP relay with `splice(2)` fast path when applicable.
  - Per-peer session tracking for transparent UDP datagram relay.
- **Outbound Dialers & Protocols**:
  - Built-in dialers: Direct, SOCKS5, HTTP CONNECT.
  - Encrypted proxy protocols: Shadowsocks AEAD, Trojan, and VLESS.
  - Native REALITY client with custom minimal TLS 1.3 implementation and XTLS-Vision protocol support ([ADR-0010](docs/adr/0010-reality-client-ownership.md)).
  - Dialer groups supporting health checks, latency tracking, alive-set filtering, and policy selection (min, min-moving-avg, random).
  - Remote subscription fetcher with base64 decoding and persistent disk fallback caching.
- **Integrated DNS Subsystem**:
  - High-performance DNS server supporting UDP and TCP listeners on port 53.
  - Multi-upstream resolution pipeline supporting bare UDP, bare TCP, DNS-over-TLS (DoT), and DNS-over-HTTPS (DoH).
  - In-memory DNS cache with TTL enforcement and routing-aware upstream dispatch.
- **Domain Sniffing**:
  - Early protocol prefix inspection for TLS ClientHello (SNI extraction), HTTP/1.1 request line (`Host` header extraction), and QUIC Initial packets (RFC 9000/9001).
- **Zero-Downtime Hot Reload**:
  - `SIGHUP` signal handler driving generation handover: compiles new routing table, republishes eBPF maps, and swaps generation pointer without dropping active proxy connections.
- **Rule Engine & GeoData**:
  - Fast, allocation-free routing rule evaluation supporting IP CIDRs, port ranges, domains, protocols, and geo tags.
  - Streaming binary reader for `geosite.dat` and `geoip.dat` databases.
- **CLI & Diagnostics**:
  - Unified configuration loader shared across runtime and diagnostics ([ADR-0006](docs/adr/0006-wiring-ownership.md)).
  - Inspection subcommands: `daer config validate`, `daer config fmt`, `daer config schema`, `daer route explain`, `daer route nodes`, and `daer dns check`.
