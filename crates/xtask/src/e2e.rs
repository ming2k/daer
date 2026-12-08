// SPDX-License-Identifier: AGPL-3.0-only

//! `cargo xtask e2e` — build as the invoking user, run privileged E2E gates via `sudo`.
//!
//! Building as root leaves root-owned artifacts under `target/` and executes build scripts with
//! unnecessary privilege. This task separates the two halves:
//!
//! 1. Build `daer`, the eBPF datapath object(s), and the `daer-tests` `e2e` binary as the normal
//!    user, resolving the exact executable path from Cargo's JSON output.
//! 2. Execute **only** the compiled `e2e` binary with `sudo` (or directly when already `uid 0`),
//!    streaming output live and failing if any `skipped: ` line appears (ADR-0007).
//!
//! The `ingress` gate runs inside an ephemeral `unshare --net --mount --propagation private`
//! namespace with private `/run/netns` and `/run/daer` tmpfs mounts, a namespace-local `sysfs`
//! with the host's `cgroup2` hierarchy mounted at `/sys/fs/cgroup`, and a synthetic Ethernet
//! default route (`e2e-wan0`). That isolates the tests from host firewalls (such as an active
//! `nftables` `input` drop policy that would otherwise drop synthetic `tproxy` UDP veth traffic),
//! prevents mutation of host sysctls/routes/tables, and avoids conflicting with a running
//! `daer.service`.
//!
//! The filter lists mirror `.github/workflows/ci.yml`; `gate_filters_match_ci_workflow` enforces
//! parity so local privileged runs and CI never drift.

use std::io::{BufRead, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

/// Privileged kernel datapath tests (mirrors the `kernel-datapath` CI job).
pub const KERNEL_TESTS: &[&str] = &[
    "ebpf_kernel::the_object_loads_and_verifies",
    "ebpf_kernel::a_tcx_program_attaches_to_loopback",
    "ebpf_kernel::cgroup_hooks_attach_to_the_unified_hierarchy",
    "ebpf_datapath::every_datapath_case_passes",
];

/// Privileged ingress tests (mirrors the `e2e-ingress` CI job).
pub const INGRESS_TESTS: &[&str] = &[
    "control_transparent::",
    "control_transparent_udp4::",
    "control_transparent_udp6::",
    "control_netns_lifecycle::",
    "cli_reload::",
    "cli_live::",
    "control_dhcp::",
];

/// Bootstrap shell run inside `unshare --net --mount --propagation private` for the ingress gate.
///
/// Kept minimal and self-contained:
/// - mounts a fresh `sysfs` so `/sys/class/net` reflects the isolated netns (for `daer0` checks);
/// - mounts `cgroup2` at `/sys/fs/cgroup` so `daer` can attach its 6 `pname` cgroup hooks;
/// - mounts private `tmpfs` at `/run/netns` and `/run/daer` so host namespaces and any running
///   `daer.service` lock are completely isolated;
/// - brings up `lo` and a dummy Ethernet WAN with a default route so `wan-interface = "auto"`
///   resolves deterministically;
/// - `exec "$@"` replaces the shell with the compiled `e2e` test binary.
const INGRESS_SANDBOX_BOOTSTRAP: &str = "\
set -eu
mount -t sysfs sysfs /sys
mount -t cgroup2 none /sys/fs/cgroup
mkdir -p /run/netns /run/daer
mount -t tmpfs -o mode=0755 tmpfs /run/netns
mount -t tmpfs -o mode=0700 tmpfs /run/daer
ip link set lo up
ip link add e2e-wan0 type dummy
ip link set e2e-wan0 up
ip addr add 192.0.2.2/24 dev e2e-wan0
ip route add default via 192.0.2.1 dev e2e-wan0
exec \"$@\"
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    Kernel,
    Ingress,
    All,
    Help,
}

/// Parses `cargo xtask e2e [kernel|ingress|all]`.
pub fn parse_args(args: &[String]) -> Result<Gate, String> {
    match args {
        [] => Ok(Gate::All),
        [one] => match one.as_str() {
            "kernel" => Ok(Gate::Kernel),
            "ingress" => Ok(Gate::Ingress),
            "all" => Ok(Gate::All),
            "-h" | "--help" | "help" => Ok(Gate::Help),
            other => Err(format!("unknown e2e gate {other:?}\n\n{}", usage())),
        },
        _ => Err(format!("expected at most one gate argument\n\n{}", usage())),
    }
}

fn usage() -> &'static str {
    "Usage: cargo xtask e2e [kernel|ingress|all]\n\n\
     Gates:\n\
     \x20 kernel   Verifier, TCX, cgroup v2 pname hooks, and in-kernel datapath cases\n\
     \x20 ingress  Transparent TCP/UDP4/UDP6, private netns lifecycle, DHCP, cli_live, SIGHUP\n\
     \x20          (runs inside an isolated net+mount namespace; safe alongside host firewalls\n\
     \x20          and an active daer.service)\n\
     \x20 all      Run both kernel and ingress gates in order (default)"
}

/// Builds prerequisites as the current user and executes the requested privileged gate(s).
pub fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let gate = parse_args(args)?;
    if gate == Gate::Help {
        println!("{}", usage());
        return Ok(());
    }

    // 1. Build prerequisites unprivileged.
    match gate {
        Gate::Kernel => {
            println!("==> building datapath objects (production + test)");
            super::build_ebpf(true);
        }
        Gate::Ingress => {
            println!("==> building daer binary and datapath object");
            run_cargo(
                root,
                &["build", "-p", "daer-cli", "--bin", "daer", "--locked"],
            )?;
            super::build_ebpf(false);
        }
        Gate::All | Gate::Help => {
            println!("==> building daer binary and datapath objects (production + test)");
            run_cargo(
                root,
                &["build", "-p", "daer-cli", "--bin", "daer", "--locked"],
            )?;
            super::build_ebpf(true);
        }
    }

    println!("==> building daer-tests e2e binary");
    let e2e_bin = build_e2e_binary(root)?;
    println!("    e2e binary: {}", e2e_bin.display());

    // Prime sudo once up front so the user is prompted before test output starts streaming.
    if !is_root() {
        let status = Command::new("sudo")
            .arg("-v")
            .status()
            .map_err(|e| format!("failed to invoke sudo: {e}"))?;
        if !status.success() {
            return Err("sudo authentication failed".to_owned());
        }
    }

    // 2. Run the requested privileged gate(s).
    if matches!(gate, Gate::Kernel | Gate::All) {
        run_privileged_gate("kernel datapath", &e2e_bin, true, false, KERNEL_TESTS)?;
    }
    if matches!(gate, Gate::Ingress | Gate::All) {
        run_privileged_gate("e2e ingress", &e2e_bin, false, true, INGRESS_TESTS)?;
    }

    println!("==> privileged e2e gate passed");
    Ok(())
}

fn run_cargo(root: &Path, args: &[&str]) -> Result<(), String> {
    let status = Command::new("cargo")
        .current_dir(root)
        .args(args)
        .status()
        .map_err(|e| format!("failed to run cargo {}: {e}", args.join(" ")))?;
    if !status.success() {
        return Err(format!("cargo {} failed ({status})", args.join(" ")));
    }
    Ok(())
}

fn build_e2e_binary(root: &Path) -> Result<PathBuf, String> {
    let output = Command::new("cargo")
        .current_dir(root)
        .args([
            "test",
            "-p",
            "daer-tests",
            "--test",
            "e2e",
            "--no-run",
            "--locked",
            "--message-format=json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("failed to build e2e test binary: {e}"))?;

    if !output.status.success() {
        return Err(format!(
            "cargo test -p daer-tests --test e2e --no-run failed ({})",
            output.status
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let path = extract_e2e_executable(&stdout)
        .ok_or_else(|| "could not locate `e2e` test executable in cargo JSON output".to_owned())?;
    if !path.is_file() {
        return Err(format!(
            "resolved e2e binary does not exist: {}",
            path.display()
        ));
    }
    Ok(path)
}

/// Extracts the `executable` path for the `e2e` test binary from `cargo --message-format=json`.
fn extract_e2e_executable(cargo_json: &str) -> Option<PathBuf> {
    let mut last = None;
    for line in cargo_json.lines() {
        if !line.contains("\"compiler-artifact\"") {
            continue;
        }
        if let Some(exec) = extract_json_string_field(line, "executable") {
            last = Some(PathBuf::from(exec));
        }
    }
    last
}

/// Minimal JSON string-field extractor for Cargo's single-line JSON messages (no extra crate).
fn extract_json_string_field(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":");
    let start = line.find(&needle)? + needle.len();
    let rest = line[start..].trim_start();
    let mut chars = rest.chars();
    if chars.next()? != '"' {
        return None;
    }
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

fn is_root() -> bool {
    #[cfg(unix)]
    {
        Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .is_some_and(|s| s.trim() == "0")
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn line_reports_skip(line: &str) -> bool {
    line.contains("skipped: ")
}

fn run_privileged_gate(
    label: &str,
    binary: &Path,
    include_ignored: bool,
    isolated_ingress: bool,
    filters: &[&str],
) -> Result<(), String> {
    println!("==> running privileged {label} gate");

    let mut command = if is_root() {
        if isolated_ingress {
            let mut cmd = Command::new("unshare");
            cmd.env("DAER_NETNS_TEST", "1");
            cmd.args([
                "--net",
                "--mount",
                "--propagation",
                "private",
                "sh",
                "-c",
                INGRESS_SANDBOX_BOOTSTRAP,
                "_",
            ]);
            cmd.arg(binary);
            cmd
        } else {
            Command::new(binary)
        }
    } else {
        let mut cmd = Command::new("sudo");
        if isolated_ingress {
            cmd.env("DAER_NETNS_TEST", "1");
            cmd.arg("--preserve-env=DAER_NETNS_TEST");
            cmd.args([
                "unshare",
                "--net",
                "--mount",
                "--propagation",
                "private",
                "sh",
                "-c",
                INGRESS_SANDBOX_BOOTSTRAP,
                "_",
            ]);
        }
        cmd.arg(binary);
        cmd
    };

    if include_ignored {
        command.arg("--include-ignored");
    }
    command.args(["--nocapture", "--test-threads=1"]);
    command.args(filters);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = command
        .spawn()
        .map_err(|e| format!("failed to launch privileged {label} gate: {e}"))?;
    let stdout = child.stdout.take().ok_or("child stdout missing")?;
    let stderr = child.stderr.take().ok_or("child stderr missing")?;
    let saw_skip = AtomicBool::new(false);

    let status = std::thread::scope(|scope| -> Result<std::process::ExitStatus, String> {
        let skip_ref = &saw_skip;
        let out_thread = scope.spawn(move || {
            let mut out = std::io::stdout().lock();
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if line_reports_skip(&line) {
                    skip_ref.store(true, Ordering::Relaxed);
                }
                let _ = writeln!(out, "{line}");
            }
        });
        let err_thread = scope.spawn(move || {
            let mut err = std::io::stderr().lock();
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if line_reports_skip(&line) {
                    skip_ref.store(true, Ordering::Relaxed);
                }
                let _ = writeln!(err, "{line}");
            }
        });

        let status = child
            .wait()
            .map_err(|e| format!("failed waiting for {label} gate: {e}"))?;
        let _ = out_thread.join();
        let _ = err_thread.join();
        Ok(status)
    })?;

    if !status.success() {
        return Err(format!("privileged {label} gate failed ({status})"));
    }
    if saw_skip.load(Ordering::Relaxed) {
        return Err(format!(
            "privileged {label} gate printed `skipped: `; a skipped test is not coverage (ADR-0007)"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_selects_expected_gate_and_rejects_unknown() {
        assert_eq!(parse_args(&[]), Ok(Gate::All));
        assert_eq!(parse_args(&["kernel".into()]), Ok(Gate::Kernel));
        assert_eq!(parse_args(&["ingress".into()]), Ok(Gate::Ingress));
        assert_eq!(parse_args(&["all".into()]), Ok(Gate::All));
        assert_eq!(parse_args(&["--help".into()]), Ok(Gate::Help));
        assert!(parse_args(&["bogus".into()]).is_err());
        assert!(parse_args(&["kernel".into(), "ingress".into()]).is_err());
    }

    #[test]
    fn extract_e2e_executable_reads_cargo_json_artifact_line() {
        let sample = concat!(
            "{\"reason\":\"compiler-artifact\",\"executable\":null}\n",
            "{\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"e2e\"},\"executable\":\"/tmp/target/debug/deps/e2e-abc123\"}\n",
            "{\"reason\":\"build-finished\",\"success\":true}\n",
        );
        assert_eq!(
            extract_e2e_executable(sample),
            Some(PathBuf::from("/tmp/target/debug/deps/e2e-abc123"))
        );
        assert_eq!(
            extract_e2e_executable("{\"reason\":\"build-finished\"}"),
            None
        );
    }

    #[test]
    fn skip_detector_flags_skipped_lines_and_ignores_normal_output() {
        assert!(line_reports_skip("skipped: missing CAP_BPF"));
        assert!(line_reports_skip("test foo ... skipped: no xray"));
        assert!(!line_reports_skip("test foo ... ok"));
    }

    #[test]
    fn ingress_sandbox_mounts_sysfs_cgroup2_and_private_run_dirs() {
        for required in [
            "mount -t sysfs sysfs /sys",
            "mount -t cgroup2 none /sys/fs/cgroup",
            "mount -t tmpfs -o mode=0755 tmpfs /run/netns",
            "mount -t tmpfs -o mode=0700 tmpfs /run/daer",
            "ip link add e2e-wan0 type dummy",
            "exec \"$@\"",
        ] {
            assert!(
                INGRESS_SANDBOX_BOOTSTRAP.contains(required),
                "ingress sandbox bootstrap omits {required:?}"
            );
        }
    }

    #[test]
    fn gate_filters_match_ci_workflow() {
        let ci_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .join(".github/workflows/ci.yml");
        let ci = std::fs::read_to_string(&ci_path).expect("read ci.yml");
        for filter in KERNEL_TESTS.iter().chain(INGRESS_TESTS.iter()) {
            assert!(
                ci.contains(filter),
                "xtask e2e filter {filter:?} is missing from .github/workflows/ci.yml; \
                 keep local and CI gates in sync"
            );
        }
    }
}
