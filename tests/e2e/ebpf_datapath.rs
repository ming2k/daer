// SPDX-License-Identifier: AGPL-3.0-only

//! In-kernel datapath tests: the Rust harness for `ebpf/kern/tests/bpf_test.c`.
//!
//! ADR-0022. The test programs are self-checking BPF: for every case there is a
//! `pktgen_<case>` that builds a packet, a `setup_<case>` that primes the maps, and a
//! `check_<case>` whose return value is the assertion. This harness loads the compiled
//! test object, discovers those triples from the object itself, and drives each one
//! through `BPF_PROG_TEST_RUN` — the same syscall the previous Go harness used, through
//! `aya` instead of `cilium/ebpf`.
//!
//! # Why the triples are discovered
//!
//! The case list lives in `bpf_test.c`, not here. Enumerating it in Rust would be a
//! second source that goes stale the first time somebody adds a case, and a stale case
//! list is indistinguishable from a passing one. Discovering from the object means a new
//! case runs with no Rust change, and a half-added case (a `check_` with no `pktgen_`)
//! fails loudly.
//!
//! # Privileges
//!
//! `BPF_PROG_TEST_RUN` needs `CAP_BPF`/`CAP_NET_ADMIN`. Without them the harness skips and
//! says so; the privileged CI job runs the same `e2e` binary as root and fails on that line,
//! so a green unprivileged run never implies the kernel tests passed.

use std::collections::BTreeMap;

use aya::Ebpf;
use aya::programs::TestRun;
use aya::programs::tc::SchedClassifier;

use daer_ebpf::RuntimeParam;

/// The compiled test object, built by `cargo xtask ebpf --tests`.
fn object_path() -> Option<std::path::PathBuf> {
    if let Ok(path) = std::env::var("DAER_EBPF_TEST_OBJECT") {
        let path = std::path::PathBuf::from(path);
        return path.is_file().then_some(path);
    }
    let path = crate::common::workspace_path("target/ebpf/datapath_test.bpf.o");
    path.is_file().then_some(path)
}

/// One `pktgen_` / `setup_` / `check_` triple.
struct Case {
    name: String,
}

impl Case {
    /// The program name `aya` uses for this case's `role` program.
    ///
    /// Discovery strips [`CASE_SYMBOL_PREFIX`]; the lookup has to put it back, because the
    /// loader keys programs by symbol exactly as the object spells them.
    fn role(&self, role: &str) -> String {
        format!("{CASE_SYMBOL_PREFIX}{role}_{}", self.name)
    }
}

/// The `test` prefix `bpf_test.c` puts on every case symbol.
///
/// `SEC("classifier/pktgen/<case>")` names the *section*, but the symbol it contains is
/// `int testpktgen_<case>(...)`, and that symbol name — not the section — is the key
/// `aya` stores in `Ebpf::programs()`. Splitting the raw symbol name on the first `_`
/// therefore yields `testpktgen`, matched no role, and the harness discovered **zero** cases
/// and panicked. It has to be stripped before the role is read.
const CASE_SYMBOL_PREFIX: &str = "test";

/// Reads the case list out of the object's program names.
///
/// Returns the cases and, separately, any prefix that appears in only some of the three
/// roles — which is a broken case rather than a case to skip.
fn discover_cases(ebpf: &Ebpf) -> Result<Vec<Case>, String> {
    cases_from_names(ebpf.programs().map(|(name, _)| name))
}

/// [`discover_cases`] over a plain name iterator, so the rule is testable without loading the
/// object into the kernel.
fn cases_from_names<'a>(names: impl Iterator<Item = &'a str>) -> Result<Vec<Case>, String> {
    let mut roles: BTreeMap<String, [bool; 3]> = BTreeMap::new();
    for name in names {
        // The A/B programs are `test_ab_<case>_pktgen`, whose symbol prefix after stripping
        // is `ab_...`: not a role, so they stay out of the triple list on purpose (they are
        // driven by their own cases, not by a `check` program).
        let Some(name) = name.strip_prefix(CASE_SYMBOL_PREFIX) else {
            continue;
        };
        let Some((prefix, case)) = name.split_once('_') else {
            continue;
        };
        let slot = match prefix {
            "pktgen" => 0,
            "setup" => 1,
            "check" => 2,
            _ => continue,
        };
        roles.entry(case.to_owned()).or_default()[slot] = true;
    }

    let mut cases = Vec::new();
    let mut broken = Vec::new();
    for (case, present) in roles {
        if present == [true, true, true] {
            cases.push(Case { name: case });
        } else {
            let missing: Vec<&str> = ["pktgen", "setup", "check"]
                .into_iter()
                .zip(present)
                .filter(|(_, there)| !there)
                .map(|(role, _)| role)
                .collect();
            broken.push(format!("{case} (missing {})", missing.join(", ")));
        }
    }
    if !broken.is_empty() {
        return Err(format!(
            "half-defined datapath cases: {}. Every case needs a pktgen_/setup_/check_ \
             program; a case with only some of them would otherwise be skipped silently.",
            broken.join("; ")
        ));
    }
    Ok(cases)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The regression for the defect that made `kernel-datapath` red on every push: the
    /// object names its programs `testpktgen_<case>`, `testsetup_<case>` and
    /// `testcheck_<case>`, so a role reader that does not strip the `test` prefix finds zero
    /// triples and the privileged job fails with "the test object was built without the case
    /// programs" even though it was built correctly.
    ///
    /// The names below are copied from `llvm-objdump -t target/ebpf/datapath_test.bpf.o`, so a
    /// second rename in the C source fails here in the fast job instead of in the root-only
    /// one.
    #[test]
    fn the_compiled_symbol_spelling_is_discovered_as_a_triple() {
        for case in ["dport_match", "wan_egress_dhcpv4_broadcast_passthrough"] {
            for role in ["pktgen", "setup", "check"] {
                let symbol = format!("test{role}_{case}");
                assert_eq!(
                    Case {
                        name: case.to_owned()
                    }
                    .role(role),
                    symbol,
                    "the role lookup must reproduce the symbol it discovered"
                );
            }
            let names = ["pktgen", "setup", "check"].map(|role| format!("test{role}_{case}"));
            let cases = cases_from_names(names.iter().map(String::as_str))
                .expect("a complete triple is a case");
            assert_eq!(
                cases
                    .iter()
                    .map(|case| case.name.as_str())
                    .collect::<Vec<_>>(),
                [case],
                "the object's own spelling must be discovered, not skipped"
            );
        }
    }

    #[test]
    fn the_unprefixed_spelling_is_not_a_case() {
        // The negative control for the test above: without the `test` prefix the role word
        // is never reached, which is exactly the state the harness was in.
        let names = [
            "pktgen_dport_match",
            "setup_dport_match",
            "check_dport_match",
        ];
        assert!(
            cases_from_names(names.into_iter())
                .expect("no half-cases")
                .is_empty(),
            "an unprefixed name is not what the object contains"
        );
    }

    #[test]
    fn the_ab_programs_are_not_mistaken_for_case_roles() {
        // `test_ab_<case>_pktgen` is an A/B program, not one third of a triple: stripping
        // the prefix leaves `ab_...`, whose role word is not one of the three.
        let symbol = "test_ab_lan_ingress_udp_block_rule_pktgen";
        let name = symbol
            .strip_prefix(CASE_SYMBOL_PREFIX)
            .expect("carries the prefix");
        let (prefix, _) = name.split_once('_').expect("separator");
        assert!(
            !["pktgen", "setup", "check"].contains(&prefix),
            "an A/B program was classified as a case role: {symbol}"
        );
    }
}

/// Loads every program into the kernel and primes the maps `LoadAndAssign` would have primed.
///
/// `aya`'s `Ebpf::load` parses and relocates but leaves two things to the caller that the
/// reference harness (`bpf2go`'s `LoadAndAssign`) does for it:
///
/// 1. **`BPF_PROG_LOAD`** — `test_run` needs a program fd, so each program is loaded here.
/// 2. **Map initialisers** — `bpf_test.c` declares `entry_call_map`'s tail-call target in its
///    `.values` initialiser, and `lpm_array_map` is an `ARRAY_OF_MAPS` whose slots must hold a
///    live inner trie before the datapath can look one up. Neither is written by `Ebpf::load`.
///
/// Missing either is invisible until a privileged run: without the tail-call target a case's
/// `setup` program falls off the end of the tail call, `routing_meta_map` stays zero, and every
/// `check` that expects a redirect sees `DAER_TC_CONTINUE` instead.
fn prepare(ebpf: &mut Ebpf) -> Result<(), String> {
    // Every program is loaded first. `fill_lpm_slots` takes `lpm_array_map` out of the object
    // for the duration of the insertion, and a program that references a map the object no
    // longer holds is rejected by the verifier with `fd N is not pointing to valid bpf_map` —
    // which is what the A/B programs hit when the order was the other way round.
    load_every_program(ebpf)?;
    mark_all_outbounds_alive(ebpf)?;
    fill_tail_call_target(ebpf)?;
    fill_lpm_slots(ebpf)
}

/// The `PROG_ARRAY` `bpf_test.c` uses to drive a case's `setup` program through the datapath.
///
/// It is test-object-only, so it is not in `daer_ebpf::names::map::ALL` — the production
/// datapath has no tail calls at all. The name is pinned here because
/// [`fill_tail_call_target`] must write it, and a rename in the C has to fail loudly.
const ENTRY_CALL_MAP: &str = "entry_call_map";

/// Points `entry_call_map[0]` at the datapath entry the object's `.values` initialiser names.
///
/// The initialiser is an ELF `.maps` value, not a relocation `aya` applies: it carries the
/// *symbol address* of `tproxy_wan_egress_l2`, and only the loader can turn that into a program
/// fd. The name is pinned rather than discovered because it is what `bpf_test.c` writes, and a
/// silent change to it must fail this gate instead of quietly disabling 29 cases.
fn fill_tail_call_target(ebpf: &mut Ebpf) -> Result<(), String> {
    use aya::maps::ProgramArray;
    let entry = "tproxy_wan_egress_l2";
    let target = ebpf
        .program_mut(entry)
        .ok_or_else(|| format!("the test object has no {entry} program to tail-call into"))?;
    let classifier: &mut SchedClassifier = target
        .try_into()
        .map_err(|e: aya::programs::ProgramError| format!("{entry} is not a tc classifier: {e}"))?;
    // `prepare` loads every program before this runs, so the entry is normally already loaded;
    // the eager load stays for the case where this is called on its own.
    if classifier.fd().is_err() {
        classifier
            .load()
            .map_err(|e| format!("{entry} was rejected by the verifier: {e}"))?;
    }
    let fd = classifier
        .fd()
        .map_err(|e| format!("{entry} has no program fd after loading: {e}"))?
        .try_clone()
        .map_err(|e| format!("cannot clone the {entry} program fd: {e}"))?;

    let map = ebpf
        .map_mut(ENTRY_CALL_MAP)
        .ok_or_else(|| format!("missing {ENTRY_CALL_MAP}"))?;
    let mut array: ProgramArray<_> = ProgramArray::try_from(map).map_err(|e| e.to_string())?;
    // `0` is `BPF_ANY`: create or replace.
    array
        .set(0, &fd, 0)
        .map_err(|e| format!("cannot point entry_call_map[0] at {entry}: {e}"))
}

/// Gives every `lpm_array_map` slot the object's own `lpm_trie_template` trie.
///
/// `route_match_lpm` does `bpf_map_lookup_elem(&lpm_array_map, &index)` and treats a `NULL` as
/// `-EFAULT`, so an unfilled slot makes every `ipset(...)`/`source_ipset(...)` case fail before
/// it can match.
///
/// # Why the template map, not a fresh trie
///
/// `bpf_test.c`'s `setup` programs write their prefixes into **`lpm_trie_template`**, the object's
/// `BPF_MAP_TYPE_LPM_TRIE` template. The reference harness stored that very map in
/// `lpm_array_map[0]`, so the entries a `setup` program wrote were the entries
/// `route_match_lpm` found. A freshly created trie is a *different* map: inserting it compiles
/// and loads, and then every lookup is a miss.
fn fill_lpm_slots(ebpf: &mut Ebpf) -> Result<(), String> {
    use aya::maps::{ArrayOfMaps, MapData};

    let template = daer_ebpf::names::map::LPM_TRIE_TEMPLATE;
    let name = daer_ebpf::names::map::LPM_ARRAY;

    // `outer` is taken out of the object so the template can be borrowed from it at the same
    // time: an `ArrayOfMaps` holds the outer handle mutably, and `set` needs the inner handle's
    // fd. The kernel keeps its own reference to the inner map, so the template stays writable
    // through the object afterwards — which is what the `setup` programs rely on.
    let outer_map = ebpf
        .take_map(name)
        .ok_or_else(|| format!("missing {name}"))?;
    let mut outer = ArrayOfMaps::<MapData, MapData>::try_from(outer_map)
        .map_err(|e| format!("{name} is not an array of maps: {e}"))?;

    let inner = ebpf
        .map_mut(template)
        .ok_or_else(|| format!("missing {template}"))?;
    let inner = match inner {
        aya::maps::Map::LpmTrie(data) => data,
        _ => {
            return Err(format!(
                "{template} is not the LPM trie the cases write into"
            ));
        }
    };

    // `MAX_LPM_NUM` from the C: `ROUTING_EPOCH_SLOT_NUM * MAX_MATCH_SET_LEN + 8`. Every slot is
    // filled because a case may address any of them, and an empty slot is an `-EFAULT` verdict
    // rather than a miss.
    let slots = 2 * u32::try_from(daer_ebpf::abi::MAX_MATCH_SET_LEN).expect("fits a u32") + 8;
    for index in 0..slots {
        outer
            .set(index, inner, 0)
            .map_err(|e| format!("cannot store {template} in {name}[{index}]: {e}"))?;
    }
    Ok(())
}

/// Loads every program in the object, so each is addressable by `test_run`.
fn load_every_program(ebpf: &mut Ebpf) -> Result<(), String> {
    let names: Vec<String> = ebpf.programs().map(|(name, _)| name.to_owned()).collect();
    for name in names {
        let program = ebpf
            .program_mut(&name)
            .ok_or_else(|| format!("missing program {name}"))?;
        let Ok(classifier) = TryInto::<&mut SchedClassifier>::try_into(program) else {
            // Not every program is a tc classifier (the A/B helpers are not driven by a case),
            // so only the ones a case can run are required to load here.
            continue;
        };
        // Already loaded by `fill_tail_call_target`; `load` would report `AlreadyLoaded`.
        if classifier.fd().is_ok() {
            continue;
        }
        classifier
            .load()
            .map_err(|e| format!("{name} was rejected by the verifier: {e}"))?;
    }
    Ok(())
}

/// `markAllOutboundsAlive`: an ARRAY map defaults to 0 ("not alive"), so a case that
/// routes to a user-defined outbound would get `DAER_TC_DROP` before exercising anything.
fn mark_all_outbounds_alive(ebpf: &mut Ebpf) -> Result<(), String> {
    use aya::maps::Array;
    let map = ebpf
        .map_mut(daer_ebpf::names::map::OUTBOUND_CONNECTIVITY)
        .ok_or("missing outbound_connectivity_map")?;
    let mut array: Array<_, u32> = Array::try_from(map).map_err(|e| e.to_string())?;
    // The C indexes this map as `outbound * L4ProtoType_max + proto`; 256 outbounds and
    // 6 protocol slots is the bound the datapath itself uses.
    for key in 0..(256 * 6) {
        array.set(key, 1, 0).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// The number of `routing_map` slots a case may use.
///
/// The most rule-intensive case uses 5 slots. Iterating the full `MAX_MATCH_SET_LEN`
/// (1024) makes every zeroed slot look like a `MatchType_DomainSet` entry, and a case
/// whose fallback is not `must` then performs ~1022 extra domain lookups — minutes of
/// wall clock for no extra coverage.
const TEST_MAX_MATCH_SET_LEN: u32 = 5;

/// Clears the routing tables between cases, so a previous case's slots cannot make a
/// later one pass.
fn reset_routing(ebpf: &mut Ebpf) -> Result<(), String> {
    use aya::maps::Array;
    let meta = ebpf
        .map_mut(daer_ebpf::names::map::ROUTING_META)
        .ok_or("missing routing_meta_map")?;
    let mut meta: Array<_, u32> = Array::try_from(meta).map_err(|e| e.to_string())?;
    meta.set(0, TEST_MAX_MATCH_SET_LEN, 0)
        .map_err(|e| e.to_string())?;

    let routing = ebpf
        .map_mut(daer_ebpf::names::map::ROUTING)
        .ok_or("missing routing_map")?;
    // `routing_map` is a `BPF_MAP_TYPE_ARRAY` in `ebpf/kern/src/state.h`, so it is addressed by
    // `Array`, not `HashMap`: a `HashMap` conversion is rejected with `invalid map type 2`
    // (2 == `BPF_MAP_TYPE_ARRAY`) before a single case runs. `MATCH_SET_SIZE` is a
    // compile-time constant, so the value is a fixed-size array rather than a `Vec` — aya's
    // map values must be `Pod`.
    let mut routing: Array<_, [u8; daer_ebpf::abi::MATCH_SET_SIZE]> =
        Array::try_from(routing).map_err(|e| e.to_string())?;
    for slot in 0..TEST_MAX_MATCH_SET_LEN {
        routing
            .set(slot, [0u8; daer_ebpf::abi::MATCH_SET_SIZE], 0)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// What one `BPF_PROG_TEST_RUN` invocation produced.
struct Ran {
    /// The program's return code.
    status: u32,
    /// The packet as the program left it, truncated to what the kernel wrote back.
    data: Vec<u8>,
    /// The skb context as the program left it, truncated to what the kernel wrote back.
    ctx: Vec<u8>,
}

/// Runs one already-loaded program over `(data, ctx)`.
///
/// `data_out` is sized `data.len() + 256 + 2` because the kernel writes back the packet
/// plus headroom; `aya` requires the buffer to be at least that large.
///
/// Loading is [`prepare`]'s job, not this function's: `BPF_PROG_TEST_RUN` needs a program fd,
/// and `aya`'s `Ebpf::load` does not create one, so the object would otherwise fail every case
/// with `the program is not loaded`.
///
/// The write-back buffers are returned rather than discarded. `pktgen` builds the packet,
/// `setup` primes the maps **and may rewrite that packet**, and `check` then asserts on the
/// bytes and the skb context (`skb->cb[0] == TPROXY_MARK`) it is handed. Dropping the write-back
/// made `check` read a zeroed packet and return `DAER_TC_DROP` for every case — the same
/// pipeline the reference harness (`bpf_test.go`, `runBpfProgram`) threads through all three
/// programs.
fn run(ebpf: &mut Ebpf, name: &str, data: &[u8], ctx: &[u8]) -> Result<Ran, String> {
    // `prepare` is what creates the program fds; running before it returns `NotLoaded` for
    // every case, which is exactly the failure this harness was in.
    let program = ebpf
        .program_mut(name)
        .ok_or_else(|| format!("missing program {name}"))?;
    let classifier: &mut SchedClassifier = program
        .try_into()
        .map_err(|e: aya::programs::ProgramError| format!("{name} is not a tc classifier: {e}"))?;
    classifier
        .fd()
        .map_err(|e| format!("{name} was not loaded by prepare(): {e}"))?;

    let mut data_out = vec![0u8; data.len() + 256 + 2];
    let mut ctx_out = vec![0u8; ctx.len()];
    let result = classifier
        .test_run(aya::programs::TestRunOptions {
            data_in: Some(data),
            data_out: Some(&mut data_out),
            ctx_in: Some(ctx),
            ctx_out: Some(&mut ctx_out),
            repeat: 1,
            ..Default::default()
        })
        .map_err(|e| format!("{name} failed to run: {e}"))?;

    // The kernel reports how much of each buffer it wrote. Using it keeps the packet the
    // program actually produced: a `pktgen` that shrinks the skb (`bpf_skb_change_tail` to the
    // 42-byte minimal UDP packet) otherwise hands `check` a buffer of trailing zeros that are
    // not part of the skb. A reported length of zero means the kernel did not fill the buffer,
    // so the input length is the only safe bound there.
    let data_len = match usize::try_from(result.data_size_out) {
        Ok(0) | Err(_) => data.len(),
        Ok(len) => len.min(data_out.len()),
    };
    let ctx_len = match usize::try_from(result.ctx_size_out) {
        Ok(0) | Err(_) => ctx.len(),
        Ok(len) => len.min(ctx_out.len()),
    };
    data_out.truncate(data_len);
    ctx_out.truncate(ctx_len);

    Ok(Ran {
        status: result.return_value,
        data: data_out,
        ctx: ctx_out,
    })
}

/// The packet buffer size the previous harness used: 4096 minus the skb headroom.
const DATA_LEN: usize = 4096 - 256 - 320;
const CTX_LEN: usize = 256;

fn run_case(ebpf: &mut Ebpf, case: &Case) -> Result<(), String> {
    reset_routing(ebpf)?;

    let (mut data, mut ctx) = (vec![0u8; DATA_LEN], vec![0u8; CTX_LEN]);

    // `pktgen` writes the packet; `setup` reads it and may adjust it (DSCP, the fast-path
    // tail), so its write-back replaces the buffer rather than being thrown away.
    let built = run(ebpf, &case.role("pktgen"), &data, &ctx)?;
    if built.status != 0 {
        return Err(format!(
            "pktgen_{} returned {}, expected 0 (the packet could not be built)",
            case.name, built.status
        ));
    }
    data = built.data;
    ctx = built.ctx;

    let primed = run(ebpf, &case.role("setup"), &data, &ctx)?;
    data = primed.data;
    ctx = primed.ctx;

    let status = primed.status;
    let mut with_status = status.to_ne_bytes().to_vec();
    with_status.extend_from_slice(&data);

    let verdict = run(ebpf, &case.role("check"), &with_status, &ctx)?;
    if verdict.status != 0 {
        return Err(format!(
            "check_{} returned {}, expected 0 (the datapath verdict was wrong)",
            case.name, verdict.status
        ));
    }
    Ok(())
}

/// Why a load failed, as far as this harness cares.
enum LoadOutcome {
    Loaded(Ebpf),
    /// The kernel refused a map or program for want of a capability. Not a datapath
    /// bug, so the test skips and says which capability it needed.
    NoPrivilege(String),
}

/// Loads the test object through the same path production uses.
///
/// A privilege failure is separated from every other failure on purpose: on a machine
/// with `unprivileged_bpf_disabled=2` or without `CAP_BPF`, *every* map creation fails,
/// and reporting that as "the datapath is broken" is the kind of unfalsifiable red that
/// makes people stop reading the output. The privileged CI job runs this as root and fails
/// on the skip, so the suite cannot pass without having run.
fn load_test_object(path: &std::path::Path) -> LoadOutcome {
    match daer_ebpf::load_path(path, &param()) {
        Ok(ebpf) => LoadOutcome::Loaded(ebpf),
        Err(error) => {
            // `MapError` does not implement `Error::source()`, so its `Display` drops the
            // `io::Error` that carries the errno; `Debug` keeps it. That is why this
            // matches on the debug rendering rather than on the message.
            let text = format!("{error:?}");
            if text.contains("PermissionDenied")
                || text.contains("Operation not permitted")
                || text.contains("EPERM")
            {
                LoadOutcome::NoPrivilege(text)
            } else {
                panic!("the test object must load: {error}")
            }
        }
    }
}

/// Prints the skip reason and returns, for the `LoadOutcome::NoPrivilege` case.
fn skip_without_privilege(reason: &str) {
    eprintln!(
        "skipping: the kernel refused the test object for want of a capability.\n  {reason}\n\
         Run the `e2e` test binary as root with `--include-ignored --nocapture`."
    );
}

fn param() -> RuntimeParam {
    RuntimeParam {
        control_plane_pid: std::process::id(),
        device_ifindex: 1,
        netns_id: 0,
        peer_mac: [0x02, 0, 0, 0, 0, 0x01],
        padding_after_mac: [0, 0],
        use_redirect_peer: false,
        has_bpf_get_current_task: true,
        datapath_generation: 41,
        socket_mark: 0x0200,
    }
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN; run the e2e binary as root"]
fn every_datapath_case_passes() {
    let Some(path) = object_path() else {
        eprintln!(
            "skipped: target/ebpf/datapath_test.bpf.o is missing; run `cargo xtask ebpf --tests`"
        );
        return;
    };

    let mut ebpf = match load_test_object(&path) {
        LoadOutcome::Loaded(ebpf) => ebpf,
        LoadOutcome::NoPrivilege(reason) => return skip_without_privilege(&reason),
    };

    let cases = discover_cases(&ebpf).unwrap_or_else(|error| panic!("{error}"));
    assert!(
        !cases.is_empty(),
        "no pktgen_/setup_/check_ triples found in {}; the test object was built without \
         the case programs",
        path.display()
    );
    eprintln!("discovered {} datapath cases", cases.len());

    prepare(&mut ebpf).unwrap_or_else(|error| panic!("{error}"));

    let mut failures = Vec::new();
    for case in &cases {
        // `bpf_printk` goes to `trace_pipe`, not to the test's stderr. The reference harness
        // drained it after every case, which is how a failing `check` named the field it
        // disagreed with; without it the only signal is the verdict number.
        let _ = drain_trace_pipe();
        if let Err(error) = run_case(&mut ebpf, case) {
            let trace = drain_trace_pipe();
            failures.push(if trace.trim().is_empty() {
                error
            } else {
                format!("{error}\n    datapath trace:\n{trace}")
            });
        }
    }

    assert!(
        failures.is_empty(),
        "{} of {} datapath cases failed:\n  {}",
        failures.len(),
        cases.len(),
        failures.join("\n  ")
    );
}

/// Reads and clears whatever the datapath wrote to `trace_pipe` since the last call.
///
/// `bpf_printk` in `bpf_test.h` is the self-checking C's only diagnostic: it names the field a
/// `check` disagreed with (`status_code(7) != 0`, `skb->cb[0] != TPROXY_MARK`, …). The
/// reference harness read it after every case; the Rust one did not, so a failing case reported
/// a bare verdict. A missing `trace_pipe` (no `tracefs`, or a tracefs mount without permission)
/// yields an empty string rather than failing the case: the verdict is the assertion, the trace
/// is context.
fn drain_trace_pipe() -> String {
    use std::io::Read as _;

    // `trace_pipe` blocks on `read(2)` until the next event, which would hang the gate after
    // the last case; `O_NONBLOCK` makes an empty pipe report `EAGAIN` instead. The previous
    // version opened it blocking and the kernel-datapath job sat there until its timeout.
    // SAFETY: `open(2)` takes a NUL-terminated path and plain flags; the returned fd is owned
    // by `File` below.
    let fd = unsafe {
        libc::open(
            c"/sys/kernel/tracing/trace_pipe".as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return String::new();
    }
    // SAFETY: `fd` was just returned by `open` and is not owned anywhere else.
    let mut file = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fd) };

    let mut collected = String::new();
    let mut buffer = [0u8; 8192];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => collected.push_str(&String::from_utf8_lossy(&buffer[..read])),
            // `EAGAIN` is the normal "no more events right now" answer.
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(_) => break,
        }
    }
    collected
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn every_case_is_complete() {
    let Some(path) = object_path() else {
        eprintln!("skipped: run `cargo xtask ebpf --tests` to build the test object");
        return;
    };
    let ebpf = match load_test_object(&path) {
        LoadOutcome::Loaded(ebpf) => ebpf,
        LoadOutcome::NoPrivilege(reason) => return skip_without_privilege(&reason),
    };
    if let Err(error) = discover_cases(&ebpf) {
        panic!("{error}");
    }
}
