// SPDX-License-Identifier: AGPL-3.0-only

//! Checks the compiled datapath object against the names and ABI this crate
//! references.
//!
//! The object is built by `cargo xtask ebpf`. Without it
//! these tests skip rather than fail, so `cargo test` stays usable on a machine
//! that has no kernel headers.

use std::collections::HashSet;
use std::path::PathBuf;

use aya_obj::Object;

fn object_path() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("DAER_EBPF_OBJECT") {
        let path = PathBuf::from(path);
        return path.is_file().then_some(path);
    }
    let path = crate::common::workspace_path("target/ebpf/datapath.bpf.o");
    path.is_file().then_some(path)
}

fn parsed_object() -> Option<Object> {
    let path = object_path()?;
    let bytes = std::fs::read(&path).expect("reads the compiled object");
    // No rewriting step: the loader hands these bytes to `aya` unchanged (ADR-0020),
    // and so does this test.
    Some(Object::parse(&bytes).expect("the compiled object is a valid eBPF ELF"))
}

/// Every program's section is one `aya` parses natively, with no rewriting.
///
/// This is the ADR-0020 red line: the C source spells sections the way `aya` wants
/// (`classifier/<name>`, `cgroup/<hook>`), so the loader has nothing to normalize. If
/// this fails, someone reintroduced a spelling that needs repair — and the previous
/// repair step is what dropped every program's `func_info` and made the kernel reject
/// the load.
#[test]
fn every_program_section_is_one_aya_parses() {
    let Some(path) = object_path() else {
        eprintln!("skipping: run `cargo xtask ebpf` to build target/ebpf/datapath.bpf.o");
        return;
    };
    let bytes = std::fs::read(&path).expect("reads the compiled object");
    let object = Object::parse(&bytes).expect("the compiled object is a valid eBPF ELF");
    for name in daer_ebpf::names::program::ALL {
        let program = object
            .programs
            .get(name)
            .unwrap_or_else(|| panic!("missing program {name}"));
        // Parsing succeeded, which is the property under test: `ProgramSection::from_str`
        // rejects `tc/<name>` and unknown `sk_skb/` spellings outright.
        let _ = program.section;
    }
}

#[test]
fn object_contains_every_map_we_reference() {
    let Some(object) = parsed_object() else {
        eprintln!("skipping: run `cargo xtask ebpf` to build target/ebpf/datapath.bpf.o");
        return;
    };
    for name in daer_ebpf::names::map::ALL {
        assert!(object.maps.contains_key(name), "missing map {name}");
    }
}

#[test]
fn the_listener_map_is_a_sockmap_with_fd_sized_values() {
    let Some(object) = parsed_object() else {
        eprintln!("skipping: run `cargo xtask ebpf` to build target/ebpf/datapath.bpf.o");
        return;
    };
    let map = &object.maps[daer_ebpf::names::map::LISTEN_SOCKET];
    assert_eq!(
        map.map_type(),
        aya_obj::generated::bpf_map_type::BPF_MAP_TYPE_SOCKMAP as u32,
        "listen_socket_map must stay a SOCKMAP; bpf_sk_assign looks sockets up there"
    );
    assert_eq!(map.key_size(), 4, "SOCKMAP keys are family u32 values");
    assert_eq!(
        map.value_size(),
        4,
        "SOCKMAP values are socket fds (`int`), not u64; aya and the kernel both reject an 8-byte value"
    );
    assert_eq!(
        map.max_entries(),
        4,
        "listen_socket_map needs one slot per (protocol, family): tcp4, udp4, tcp6, udp6"
    );
}

/// The routing tables are ARRAYs, and the privileged harness must address them that way.
///
/// The falsifier for the `invalid map type 2` failure in the kernel-datapath job: the harness
/// converted `routing_map` with `HashMap::try_from`, `aya` rejected it before any case ran, and
/// all 57 cases reported the same error. A `HashMap` view of an ARRAY cannot work (the kernel
/// would return `EINVAL` for a key above `max_entries`, and the keys are dense), so the type is
/// pinned here where the check needs no `CAP_BPF` and fails fast.
#[test]
fn the_routing_tables_are_arrays_the_harness_can_address() {
    let Some(object) = parsed_object() else {
        eprintln!("skipping: run `cargo xtask ebpf` to build target/ebpf/datapath.bpf.o");
        return;
    };
    for name in [
        daer_ebpf::names::map::ROUTING,
        daer_ebpf::names::map::ROUTING_META,
        daer_ebpf::names::map::ACTIVE_ROUTING_EPOCH,
    ] {
        let map = &object.maps[name];
        assert_eq!(
            map.map_type(),
            aya_obj::generated::bpf_map_type::BPF_MAP_TYPE_ARRAY as u32,
            "{name} must stay BPF_MAP_TYPE_ARRAY; the control plane and the datapath both \
             index it densely by `slot * MAX_MATCH_SET_LEN + index`"
        );
        assert_eq!(map.key_size(), 4, "{name} is keyed by a u32 slot/index");
    }
    // The value width the harness spells as `[u8; MATCH_SET_SIZE]`: if the C struct grows, the
    // privileged test would otherwise fail with an `InvalidValueSize` that names no cause.
    assert_eq!(
        object.maps[daer_ebpf::names::map::ROUTING].value_size(),
        u32::try_from(daer_ebpf::abi::MATCH_SET_SIZE).expect("a match set fits a map value"),
        "routing_map values must stay MATCH_SET_SIZE bytes"
    );
}

/// The mark assertion in the C self-checks must read `cb[0]` the way the datapath does.
///
/// `set_tproxy_cb` writes `TPROXY_MARK | (kind << 28)` — the listener kind rides in the high
/// nibble — and `tproxy_daer0peer_ingress` reads it back as `(cb0 & 0x0fffffff)`. The checks in
/// `bpf_test.h` compared the whole word and rejected every redirect the datapath produced, which
/// is 20 of 57 cases. A source check keeps the two in step: the mask is the contract.
#[test]
fn the_datapath_self_checks_mask_the_listener_kind_out_of_the_mark() {
    let checks = std::fs::read_to_string(crate::common::workspace_path(
        "ebpf/kern/tests/helpers/check.h",
    ))
    .expect("the C self-checks are readable");
    let redirect =
        std::fs::read_to_string(crate::common::workspace_path("ebpf/kern/src/redirect.h"))
            .expect("the tproxy tag writer is readable");

    // The writer puts the kind in the high nibble, so the mask is not optional.
    assert!(
        redirect.contains("TPROXY_MARK | (kind << 28)"),
        "set_tproxy_cb no longer packs the listener kind into cb[0]; this check needs revisiting"
    );
    assert!(
        !checks.contains("skb->cb[0] != TPROXY_MARK"),
        "a self-check compares the whole cb[0]: the high nibble is the listener kind, so this \
         rejects every redirect"
    );
    assert!(
        checks.contains("(skb->cb[0] & 0x0fffffff) != TPROXY_MARK"),
        "no self-check masks cb[0] before comparing it with TPROXY_MARK"
    );
}

#[test]
fn flow_state_maps_use_lru_eviction() {
    // Regression test for routing_handoff_map exhaustion (ENOBUFS on UDP :53 after long
    // uptime): flow-keyed state maps without a userspace janitor MUST use kernel-managed
    // LRU eviction rather than BPF_MAP_TYPE_HASH, which hard-fails with -E2BIG once full.
    let Some(object) = parsed_object() else {
        eprintln!("skipping: run `cargo xtask ebpf` to build target/ebpf/datapath.bpf.o");
        return;
    };
    for name in [
        daer_ebpf::names::map::ROUTING_HANDOFF,
        daer_ebpf::names::map::REDIRECT_TRACK,
        daer_ebpf::names::map::CONN_STATE,
        daer_ebpf::names::map::COOKIE_PID,
    ] {
        let map = &object.maps[name];
        assert_eq!(
            map.map_type(),
            aya_obj::generated::bpf_map_type::BPF_MAP_TYPE_LRU_HASH as u32,
            "{name} must be BPF_MAP_TYPE_LRU_HASH so long-running daemons never exhaust the map"
        );
        assert_eq!(
            map.map_flags() & aya_obj::generated::BPF_F_NO_PREALLOC,
            0,
            "{name} must not set BPF_F_NO_PREALLOC on an LRU hash map"
        );
    }
}

#[test]
fn object_contains_every_program_we_reference() {
    let Some(object) = parsed_object() else {
        eprintln!("skipping: run `cargo xtask ebpf` to build target/ebpf/datapath.bpf.o");
        return;
    };
    for name in daer_ebpf::names::program::ALL {
        assert!(object.programs.contains_key(name), "missing program {name}");
        let prog = &object.programs[name];
        let func = &object.functions[&prog.function_key()];
        assert!(
            !func.func_info.func_info.is_empty(),
            "program {name} lost its BTF func_info"
        );
    }
}

/// The invariant the kernel enforces at `BPF_PROG_LOAD` time.
///
/// `check_btf_func()` in `kernel/bpf/check_btf.c` rejects a program whose first
/// `func_info` record is not at instruction offset 0:
///
/// ```text
/// nonzero insn_off 3 for the first func info record
/// ```
///
/// That is exactly the failure this test exists to catch, and it can only be
/// observed *after* aya links `.text` callees into the program: the linker appends
/// each callee's instructions (starting at instruction `N > 0`) and then appends
/// that callee's `func_info` rebased to `N`. If the program's own `func_info` was
/// dropped during parsing, the first surviving record is the callee's at `N`, and
/// the kernel refuses the load with `EINVAL`.
///
/// Dropping it is what happens when the ELF section names and the `.BTF` string
/// table disagree: aya keys `btf_ext.func_info` by the name it reads out of `.BTF`,
/// then looks it up by the *ELF* section name. Renaming only the ELF sections
/// leaves the lookup empty and silently loses the entry.
///
/// The check runs unprivileged because it stops just short of the syscall: it
/// reproduces aya's own relocation step (`relocate_calls`, fed the same
/// `text_sections` set that `aya::bpf` builds) and then asserts the invariant.
fn assert_programs_survive_call_relocation(object: &mut Object, source: &str) {
    // Mirrors aya::bpf: every section that holds a function is a "text" section.
    let text_sections: HashSet<usize> = object
        .functions
        .keys()
        .map(|(section_index, _)| *section_index)
        .collect();
    // Map relocations need real fds, so only the call relocation runs here; that is
    // the step that corrupts `func_info`.
    object
        .relocate_calls(&text_sections)
        .unwrap_or_else(|error| panic!("{source}: call relocation failed: {error}"));

    for name in daer_ebpf::names::program::ALL {
        let Some(program) = object.programs.get(name) else {
            panic!("{source}: missing program {name}");
        };
        let function = &object.functions[&program.function_key()];
        let records = &function.func_info.func_info;

        assert!(
            !records.is_empty(),
            "{source}: program {name} has no func_info, so the kernel will reject the load \
             with \"nonzero insn_off ... for the first func info record\""
        );
        assert_eq!(
            records[0].insn_off, 0,
            "{source}: program {name} has its first func_info at instruction {} instead of 0; \
             the kernel rejects this with EINVAL",
            records[0].insn_off
        );
    }
}

#[test]
fn every_program_keeps_a_verifier_legal_func_info_after_linking() {
    let Some(mut object) = parsed_object() else {
        eprintln!("skipping: run `cargo xtask ebpf` to build target/ebpf/datapath.bpf.o");
        return;
    };
    assert_programs_survive_call_relocation(&mut object, "compiled object");
}

#[test]
fn object_is_licensed_for_the_kernel() {
    let Some(object) = parsed_object() else {
        eprintln!("skipping: run `cargo xtask ebpf` to build target/ebpf/datapath.bpf.o");
        return;
    };
    // GPL-compatible helpers (bpf_loop, bpf_get_current_task) require this.
    let license = object.license.to_string_lossy();
    assert!(license.contains("GPL"), "unexpected license: {license}");
}

#[test]
fn param_layout_is_what_the_c_struct_expects() {
    // Kept next to the object checks: both guard the same boundary.
    assert_eq!(std::mem::size_of::<daer_ebpf::RuntimeParam>(), 28);
    let param = daer_ebpf::RuntimeParam::default();
    assert_eq!(param.as_bytes().len(), 28);
}

#[test]
fn datapath_translation_unit_contains_no_logic_and_single_scratch_map() {
    // ADR-0024: `datapath.bpf.c` is strictly the include list + license + assertions.
    let tu = std::fs::read_to_string(crate::common::workspace_path("ebpf/kern/datapath.bpf.c"))
        .expect("datapath.bpf.c is readable");
    for (idx, raw) in tu.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("//") || line.starts_with("#include") {
            continue;
        }
        assert!(
            line.starts_with("char __license[] SEC(\"license\")"),
            "datapath.bpf.c:{} contains unexpected non-include logic (ADR-0024): {line}",
            idx + 1
        );
    }

    // Only one per-CPU scratch map (`percpu_scratch_map`) may exist in the production object.
    let Some(object) = parsed_object() else {
        eprintln!("skipping map check: run `cargo xtask ebpf` to build target/ebpf/datapath.bpf.o");
        return;
    };
    let percpu_arrays: Vec<&str> = object
        .maps
        .iter()
        .filter(
            |(_, map)| map.map_type() == 6, /* BPF_MAP_TYPE_PERCPU_ARRAY */
        )
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(
        percpu_arrays,
        vec![daer_ebpf::names::map::PERCPU_SCRATCH],
        "expected a single unified per-CPU scratch map"
    );
}

#[test]
fn core_relocations_are_present_and_apply_to_host_btf() {
    let Some(mut object) = parsed_object() else {
        eprintln!("skipping: run `cargo xtask ebpf` to build target/ebpf/datapath.bpf.o");
        return;
    };

    // Guard against accidentally dropping `__attribute__((preserve_access_index))` from
    // `task_struct`/`mm_struct` in minimal `vmlinux.h`: `cgroup.h` relies on CO-RE for
    // `BPF_CORE_READ(task, mm, arg_start)`.
    let btf = object
        .btf
        .as_ref()
        .expect("datapath object must carry .BTF");
    assert!(
        btf.id_by_type_name_kind("task_struct", aya_obj::btf::BtfKind::Struct)
            .is_ok(),
        "missing task_struct in .BTF"
    );
    assert!(
        btf.id_by_type_name_kind("mm_struct", aya_obj::btf::BtfKind::Struct)
            .is_ok(),
        "missing mm_struct in .BTF"
    );

    assert!(
        object.btf_ext.is_some(),
        "datapath object must carry .BTF.ext"
    );

    if std::path::Path::new("/sys/kernel/btf/vmlinux").is_file() {
        let sock_create = object
            .programs
            .get(daer_ebpf::names::program::WAN_CG_SOCK_CREATE)
            .expect("cgroup/sock_create program");
        let fn_key = sock_create.function_key();
        let before_insns: Vec<(u8, i16, i32)> = object.functions[&fn_key]
            .instructions
            .iter()
            .map(|i| (i.code, i.off, i.imm))
            .collect();

        let host_btf = aya_obj::btf::Btf::from_sys_fs().expect("host /sys/kernel/btf/vmlinux");
        object
            .relocate_btf(&host_btf)
            .expect("CO-RE relocation against host kernel BTF must succeed");

        // Falsifier: in minimal `vmlinux.h`, `task_struct::mm` and `mm_struct::arg_start`
        // sit at offset 0, whereas on every real Linux kernel their offsets are nonzero.
        // If `preserve_access_index` were accidentally removed, `relocate_btf` would be a
        // no-op and the instruction stream would stay byte-identical.
        let after_insns: Vec<(u8, i16, i32)> = object.functions[&fn_key]
            .instructions
            .iter()
            .map(|i| (i.code, i.off, i.imm))
            .collect();
        assert_ne!(
            before_insns, after_insns,
            "CO-RE relocation against host BTF did not patch cgroup/sock_create; \
             BPF_CORE_READ(task, mm, arg_start) relocations may have been dropped"
        );
    }
}

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("daer-ebpf-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn datapath_compiles_for_big_endian_bpfeb() {
    if std::process::Command::new("clang")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("skipping: clang not installed");
        return;
    }

    let tmp = ScratchDir::new("bpfeb");
    let out = tmp.0.join("datapath_be.bpf.o");
    let kern = crate::common::workspace_path("ebpf/kern");
    let output = std::process::Command::new("clang")
        .args([
            "-O2",
            "-g",
            "-Wall",
            "-Werror",
            "-Wno-missing-declarations",
            "-target",
            "bpfeb",
            "-D__TARGET_ARCH_x86",
            "-DMAX_MATCH_SET_LEN=1024",
            "-I",
        ])
        .arg(&kern)
        .arg("-c")
        .arg(kern.join("datapath.bpf.c"))
        .arg("-o")
        .arg(&out)
        .output()
        .expect("run clang -target bpfeb");
    assert!(
        output.status.success(),
        "big-endian bpfeb compile failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn datapath_compiles_against_host_btf_vmlinux_dump() {
    let vmlinux_btf = std::path::Path::new("/sys/kernel/btf/vmlinux");
    if !vmlinux_btf.is_file()
        || std::process::Command::new("bpftool")
            .arg("--version")
            .output()
            .is_err()
        || std::process::Command::new("clang")
            .arg("--version")
            .output()
            .is_err()
    {
        eprintln!("skipping: requires clang, bpftool, and /sys/kernel/btf/vmlinux");
        return;
    }

    let tmp = ScratchDir::new("host-btf");
    let root = &tmp.0;
    std::fs::create_dir_all(root.join("headers")).expect("headers dir");
    std::fs::create_dir_all(root.join("src")).expect("src dir");

    let kern = crate::common::workspace_path("ebpf/kern");
    for entry in std::fs::read_dir(&kern).expect("read ebpf/kern").flatten() {
        let p = entry.path();
        if p.is_file() {
            std::fs::copy(&p, root.join(entry.file_name())).expect("copy root file");
        }
    }
    for sub in ["headers", "src"] {
        for entry in std::fs::read_dir(kern.join(sub))
            .expect("read subdir")
            .flatten()
        {
            let p = entry.path();
            if p.is_file() {
                std::fs::copy(&p, root.join(sub).join(entry.file_name())).expect("copy sub file");
            }
        }
    }

    let dump = std::process::Command::new("bpftool")
        .args([
            "btf",
            "dump",
            "file",
            "/sys/kernel/btf/vmlinux",
            "format",
            "c",
        ])
        .output()
        .expect("run bpftool btf dump");
    assert!(
        dump.status.success(),
        "bpftool btf dump failed:\n{}",
        String::from_utf8_lossy(&dump.stderr)
    );
    std::fs::write(root.join("headers/vmlinux.h"), &dump.stdout).expect("write dumped vmlinux.h");

    let out = root.join("datapath_host_btf.bpf.o");
    let compile = std::process::Command::new("clang")
        .args([
            "-O2",
            "-g",
            "-Wall",
            "-Werror",
            "-Wno-missing-declarations",
            "-target",
            "bpf",
            "-D__TARGET_ARCH_x86",
            "-DMAX_MATCH_SET_LEN=1024",
            "-I",
        ])
        .arg(root)
        .arg("-c")
        .arg(root.join("datapath.bpf.c"))
        .arg("-o")
        .arg(&out)
        .output()
        .expect("run clang against host BTF vmlinux.h");
    assert!(
        compile.status.success(),
        "compile against host BTF vmlinux.h failed:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );
}
