// SPDX-License-Identifier: AGPL-3.0-only

//! `cargo xtask dist` — turn a built tree into the artifacts a release publishes.
//!
//! One staged tree, three artifacts:
//!
//! | Artifact | For | Install |
//! | --- | --- | --- |
//! | `daer-<version>-<arch>-linux-gnu.tar.gz` | any distribution | `tar -C / -xzf …` |
//! | `daer_<version>_<deb_arch>.deb` | Debian, Ubuntu | `dpkg -i …` |
//! | `daer-datapath-<version>.tar.gz` | a kernel whose BTF differs from the bundled object | `build-object.sh` |
//!
//! # Why the file list is not repeated here
//!
//! The installed set is [`super::install_layout`]'s, and `packaging/daer.plan.toml` already
//! calls it. This task adds only the **distribution** files the plan also adds (example
//! config, JSON schema, the empty rule directory) and a release README, so a binary that
//! drops out of the install set fails in the same place for every producer. The test below
//! pins the two lists against the plan.
//!
//! # Why `tar` and `ar` are written in Rust
//!
//! `dpkg-deb` and `tar` are missing from minimal CI images and from a developer's laptop
//! often enough that a release job would start failing for reasons unrelated to the release.
//! Writing ustar and `ar` is a few score lines each; the formats are frozen. `gzip` is still
//! an external tool: writing a compressor would be a real dependency's worth of code, and
//! `gzip -n` (no name, no timestamp) is what makes the archives byte-identical between the
//! two architecture jobs.
//!
//! # Determinism
//!
//! Every member is written with `mtime = SOURCE_DATE_EPOCH` (default 0), `uid = gid = 0`,
//! `uname = gname = root`, sorted by path, and compressed with `gzip -n`. Two builds of the
//! same commit therefore produce the same bytes, which is what lets `SHA256SUMS` in a release
//! body mean something.

use std::env;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The paths a package adds on top of the install set.
///
/// `(path relative to the archive root, mode, source)` where `None` means an empty directory.
/// This mirrors `packaging/daer.plan.toml`'s staging step; `the_distribution_files_match_the_
/// package_plan` keeps the two from drifting.
const DISTRIBUTION_FILES: &[(&str, u32, Option<&str>)] = &[
    ("etc/daer/example.toml", 0o644, Some("daer.example.toml")),
    (
        "usr/share/daer/daer.schema.json",
        0o644,
        Some("daer.schema.json"),
    ),
    ("var/lib/daer/rules", 0o755, None),
];

/// The configuration a fresh install starts from.
///
/// Deliberately not `daer.example.toml`: the example fetches rule providers, so a daemon
/// started from it needs the network before it can serve. Same shape `cargo xtask preflight`
/// and the package plan use.
const DEFAULT_CONFIG: &str = "\
# daer transparent proxy configuration.
# See /etc/daer/example.toml for the annotated reference.

schema = 6

wan-interface = \"auto\"
";

/// The operator-facing note shipped inside both archives.
///
/// It restates the three paths a first install needs. `the_release_readme_names_the_installed
/// _paths` fails when the install set moves and this text does not.
const RELEASE_README: &str = "\
# daer — release install

## What is in this archive

    usr/bin/daer                    the daemon and the inspection CLI
    usr/bin/daer-drb                the .rules -> .drb producer
    usr/lib/daer/datapath.bpf.o     the eBPF datapath object
    usr/lib/systemd/system/daer.service
    etc/daer/config.toml            the installed configuration (0640)
    etc/daer/example.toml           the annotated reference
    usr/share/daer/daer.schema.json
    var/lib/daer/rules/             operator-managed .drb / .rules files

## Install

Extract at the root; every path is already absolute to `/`:

    sudo tar -C / -xzf daer-<version>-<arch>-linux-gnu.tar.gz

or install the Debian package:

    sudo dpkg -i daer_<version>_<arch>.deb

Then:

1. Enable host forwarding and relax reverse-path filtering. daer checks these and never
   changes them:

       net.ipv4.ip_forward = 1
       net.ipv4.conf.all.forwarding = 1
       net.ipv4.conf.all.rp_filter = 0
       net.ipv4.conf.all.arp_filter = 0

2. Write your routing policy into /etc/daer/config.toml.
3. Validate it, and the object, without touching the kernel:

       sudo daer check -c /etc/daer/config.toml --host

4. Start the service:

       sudo systemctl enable --now daer

`daer run` needs `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON` and `CAP_SYS_ADMIN` (the unit
carries them), a Linux 6.6+ kernel, and a cgroup v2 unified hierarchy.

## The datapath object and your kernel

`usr/lib/daer/datapath.bpf.o` is compiled from the BTF headers vendored in the source tree.
If your kernel's struct layout differs, the verifier refuses the object and `daer check
--object` says so. Rebuild it on the target host from the matching `daer-datapath-<version>`
archive with `build-object.sh`, which dumps your own `/sys/kernel/btf/vmlinux`.
";

/// The datapath rebuild entry point shipped in the source archive.
const BUILD_OBJECT_SH: &str = r#"#!/bin/sh
# Rebuild datapath.bpf.o against the running kernel's BTF.
#
#   ./build-object.sh [output.o]
#
# Needs clang and bpftool. The committed headers are a snapshot of one kernel; the object
# baked from them only loads where the layouts it uses agree, so a host whose verifier
# rejects the packaged object rebuilds it here instead.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
out=${1:-"$here/datapath.bpf.o"}

case "$(uname -m)" in
    x86_64) bpf_arch=x86 ;;
    aarch64 | arm64) bpf_arch=arm64 ;;
    riscv64) bpf_arch=riscv ;;
    ppc64le | powerpc64) bpf_arch=powerpc ;;
    loongarch64) bpf_arch=loongarch ;;
    *)
        echo "unsupported architecture: $(uname -m)" >&2
        exit 1
        ;;
esac

command -v bpftool >/dev/null 2>&1 || { echo "bpftool is required" >&2; exit 1; }
command -v clang >/dev/null 2>&1 || { echo "clang is required" >&2; exit 1; }

mkdir -p "$here/headers"
bpftool btf dump file /sys/kernel/btf/vmlinux format c > "$here/headers/vmlinux.h"

clang -O2 -g -Wall -Werror -Wno-missing-declarations \
    -target bpf \
    -D__TARGET_ARCH_"$bpf_arch" \
    -DMAX_MATCH_SET_LEN="${MAX_MATCH_SET_LEN:-1024}" \
    -I "$here" \
    -c "$here/datapath.bpf.c" \
    -o "$out"

echo "built $out for $bpf_arch ($(uname -r))"
"#;

/// Builds every release artifact under `out_dir` and returns the paths written.
///
/// # Errors
///
/// Returns a message naming the missing input, the failing tool or the rejected archive. A
/// release job that cannot produce a verified artifact must fail here rather than publish a
/// half-filled release.
pub fn run(root: &Path, out_dir: &Path, version: &str) -> Result<Vec<PathBuf>, String> {
    let target_arch = env::consts::ARCH;
    let deb_arch = deb_arch(target_arch)?;
    let stage = out_dir.join(format!("stage-{target_arch}"));

    fs::create_dir_all(out_dir)
        .map_err(|error| format!("cannot create {}: {error}", out_dir.display()))?;
    if stage.exists() {
        fs::remove_dir_all(&stage)
            .map_err(|error| format!("cannot clear {}: {error}", stage.display()))?;
    }

    // The install set first, then the distribution files: the same order the package plan
    // uses, so a missing binary fails before anything is packaged.
    super::install_layout(root, "/usr", &stage)?;
    stage_distribution_files(root, &stage)?;
    stage_readme(&stage, version, target_arch)?;

    let mut written = Vec::new();

    // 1. The portable archive: `tar -C / -xzf` is the whole install.
    let tarball = out_dir.join(archive_name(version, target_arch));
    let members = collect(&stage)?;
    let tar = build_tar(&members, "")?;
    fs::write(&tarball, gzip(&tar)?)
        .map_err(|error| format!("cannot write {}: {error}", tarball.display()))?;
    written.push(tarball);

    // 2. The Debian package: the same tree plus the control metadata.
    let control = control_file(version, deb_arch);
    let conffiles = CONFFILES.join("\n") + "\n";
    // `dpkg` reads the control members by name (`./control`), and its own `dpkg-deb` writes
    // exactly that spelling. The data archive uses the members' `./`-prefixed names verbatim,
    // which is also what `dpkg-deb --contents` prints.
    let control_tar = build_tar(
        &[
            Member::file("./control", 0o644, control.as_bytes()),
            Member::file("./conffiles", 0o644, conffiles.as_bytes()),
        ],
        "",
    )?;
    let data_tar = build_tar(&members, "")?;
    let deb = out_dir.join(deb_name(version, deb_arch));
    let bytes = ar(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar.gz", gzip(&control_tar)?),
        ("data.tar.gz", gzip(&data_tar)?),
    ])?;
    fs::write(&deb, bytes).map_err(|error| format!("cannot write {}: {error}", deb.display()))?;
    written.push(deb);

    // 3. The datapath source, for a kernel whose BTF disagrees with the vendored snapshot.
    let source = out_dir.join(datapath_source_name(version));
    let source_tar = build_tar(&datapath_source_members(root, version)?, "")?;
    fs::write(&source, gzip(&source_tar)?)
        .map_err(|error| format!("cannot write {}: {error}", source.display()))?;
    written.push(source);

    // The staged tree is an input, not a product: leaving it in the output directory makes
    // `ls dist` ambiguous and doubles what an upload step has to exclude.
    if let Err(error) = fs::remove_dir_all(&stage) {
        eprintln!(
            "warning: cannot remove the staging tree {}: {error}",
            stage.display()
        );
    }

    // The artifacts are published, so they must be world-readable whatever the builder's
    // umask is; a release ran under `umask 077` would otherwise ship 0600 files.
    for path in &written {
        set_mode(path, 0o644)?;
    }
    Ok(written)
}

/// The configuration paths dpkg must treat as operator data on upgrade.
const CONFFILES: &[&str] = &["/etc/daer/config.toml"];

/// The archive name a release publishes.
fn archive_name(version: &str, arch: &str) -> String {
    format!("daer-{version}-{arch}-linux-gnu.tar.gz")
}

/// The Debian package name a release publishes.
fn deb_name(version: &str, deb_arch: &str) -> String {
    format!("daer_{version}_{deb_arch}.deb")
}

fn datapath_source_name(version: &str) -> String {
    format!("daer-datapath-{version}-src.tar.gz")
}

/// Maps the Rust target architecture to the Debian one.
///
/// A mismatch here is silent: `dpkg` would install an amd64 package on arm64 and the binary
/// would fail with "exec format error" after the fact. Unknown architectures are refused
/// rather than approximated.
fn deb_arch(arch: &str) -> Result<&'static str, String> {
    match arch {
        "x86_64" => Ok("amd64"),
        "aarch64" => Ok("arm64"),
        "riscv64" => Ok("riscv64"),
        other => Err(format!(
            "{other} has no Debian architecture mapping; add it here or ship the tarball only"
        )),
    }
}

/// The `DEBIAN/control` body.
fn control_file(version: &str, deb_arch: &str) -> String {
    format!(
        "\
Package: daer
Version: {version}
Architecture: {deb_arch}
Maintainer: daer maintainers <noreply@example.invalid>
Section: net
Priority: optional
Depends: libc6 (>= 2.35), iproute2
Recommends: systemd, nftables
Homepage: https://github.com/ming2k/daer
Description: eBPF transparent proxy for Linux with a Rust userspace
 daer intercepts traffic with an eBPF TCX datapath, routes each flow through
 IP and domain rule sets, and relays it through the configured outbound.
 .
 It is a single system-wide gateway: there is no per-application proxy
 configuration and no PAC file. The daemon needs Linux 6.6+, a cgroup v2
 unified hierarchy, and CAP_BPF, CAP_NET_ADMIN, CAP_PERFMON and CAP_SYS_ADMIN,
 all carried by the installed systemd unit.
"
    )
}

/// Copies [`DISTRIBUTION_FILES`] into the staged tree.
fn stage_distribution_files(root: &Path, stage: &Path) -> Result<(), String> {
    for (relative, mode, source) in DISTRIBUTION_FILES {
        let destination = stage.join(relative);
        match source {
            Some(source) => {
                let from = root.join(source);
                let bytes = fs::read(&from)
                    .map_err(|error| format!("cannot read {}: {error}", from.display()))?;
                write_file(&destination, &bytes, *mode)?;
            }
            None => {
                fs::create_dir_all(&destination)
                    .map_err(|error| format!("cannot create {}: {error}", destination.display()))?;
                set_mode(&destination, *mode)?;
            }
        }
    }
    // The installed configuration is operator data from the moment it exists; the plan
    // installs it 0640 and lists it as a backup, and dpkg must see the same file.
    write_file(
        &stage.join("etc/daer/config.toml"),
        DEFAULT_CONFIG.as_bytes(),
        0o640,
    )
}

fn stage_readme(stage: &Path, version: &str, arch: &str) -> Result<(), String> {
    let text = RELEASE_README
        .replace("<version>", version)
        .replace("<arch>", arch);
    write_file(
        &stage.join("usr/share/doc/daer/README.release.md"),
        text.as_bytes(),
        0o644,
    )
}

/// The datapath source tree and its rebuild script, for the `daer-datapath` archive.
fn datapath_source_members(root: &Path, _version: &str) -> Result<Vec<Member>, String> {
    let mut members = vec![Member::file(
        "./build-object.sh",
        0o755,
        BUILD_OBJECT_SH.as_bytes(),
    )];
    members.extend(collect(&root.join("ebpf/kern"))?);
    // The archive root holds the C tree, so `build-object.sh` and `datapath.bpf.c` sit
    // beside each other and the script's `-I "$here"` resolves the committed headers.
    for member in &mut members {
        if let Some(rest) = member.name.strip_prefix("./kern/") {
            member.name = format!("./{rest}");
        }
    }
    Ok(members)
}

fn write_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    }
    fs::write(path, bytes).map_err(|error| format!("cannot write {}: {error}", path.display()))?;
    set_mode(path, mode)
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|error| format!("cannot set mode {mode:o} on {}: {error}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

/// One archive member.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Member {
    /// The name inside the archive, including its `./` prefix.
    name: String,
    mode: u32,
    kind: Kind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    File(Vec<u8>),
    Directory,
}

impl Member {
    fn file(name: &str, mode: u32, bytes: &[u8]) -> Self {
        Self {
            name: name.to_owned(),
            mode,
            kind: Kind::File(bytes.to_vec()),
        }
    }

    fn directory(name: &str, mode: u32) -> Self {
        Self {
            name: name.to_owned(),
            mode,
            kind: Kind::Directory,
        }
    }
}

/// Reads a staged tree as archive members, sorted by path.
///
/// Sorting is what makes the archive deterministic; `read_dir` order is filesystem-defined.
fn collect(root: &Path) -> Result<Vec<Member>, String> {
    let mut members = Vec::new();
    walk(root, root, &mut members)?;
    members.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(members)
}

fn walk(root: &Path, directory: &Path, members: &mut Vec<Member>) -> Result<(), String> {
    let entries = fs::read_dir(directory)
        .map_err(|error| format!("cannot read {}: {error}", directory.display()))?;
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            // The Debian control directory is metadata for `dpkg`, never an installed path.
            path.file_name().is_none_or(|name| name != "DEBIAN")
        })
        .collect();
    paths.sort();
    for path in paths {
        let relative = path
            .strip_prefix(root)
            .map_err(|error| format!("{} is outside {}: {error}", path.display(), root.display()))?
            .to_string_lossy()
            .replace('\\', "/");
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| format!("cannot stat {}: {error}", path.display()))?;
        use std::os::unix::fs::PermissionsExt;
        // A directory's archived mode must not be the build machine's umask. `create_dir_all`
        // inherits it, so a release built under `umask 077` would ship `drwx------ ./etc` and
        // `tar -C / -xzf` would then chmod the *host's* `/etc` to 0700. Directory entries are
        // therefore normalised; a file's mode is the mode the install step chose.
        let mode = if metadata.is_dir() {
            0o755
        } else {
            metadata.permissions().mode() & 0o777
        };
        if metadata.is_dir() {
            members.push(Member::directory(&format!("./{relative}"), mode));
            walk(root, &path, members)?;
        } else if metadata.is_file() {
            let bytes = fs::read(&path)
                .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
            members.push(Member::file(&format!("./{relative}"), mode, &bytes));
        } else {
            return Err(format!(
                "{} is neither a file nor a directory; a release archive cannot carry it",
                path.display()
            ));
        }
    }
    Ok(())
}

/// The archive timestamp, from `SOURCE_DATE_EPOCH` when a reproducible build sets it.
fn epoch() -> u64 {
    env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

/// Writes a ustar archive.
///
/// `prefix` is prepended to every member name, which is how the Debian data archive spells
/// its entries (`./usr/bin/daer`) while the tarball spells its own without it.
fn build_tar(members: &[Member], prefix: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for member in members {
        let name = format!("{prefix}{}", member.name);
        let (typeflag, data): (u8, &[u8]) = match &member.kind {
            Kind::File(bytes) => (b'0', bytes),
            Kind::Directory => (b'5', &[]),
        };
        // A directory entry conventionally ends in `/`, and `tar` compares the name that way
        // when it merges an entry with a parent it already extracted.
        let name = if typeflag == b'5' && !name.ends_with('/') {
            format!("{name}/")
        } else {
            name
        };
        write_header(&mut out, &name, member.mode, data.len() as u64, typeflag)?;
        out.extend_from_slice(data);
        let padding = (512 - data.len() % 512) % 512;
        out.extend(std::iter::repeat_n(0u8, padding));
    }
    // Two zero blocks terminate an archive; tar readers stop at the first.
    out.extend(std::iter::repeat_n(0u8, 1024));
    Ok(out)
}

fn write_header(
    out: &mut Vec<u8>,
    name: &str,
    mode: u32,
    size: u64,
    typeflag: u8,
) -> Result<(), String> {
    let bytes = name.as_bytes();
    // Keep one encoding: a name that does not fit ustar's 100-byte field would need the
    // prefix field, and a truncated name is a silently misplaced file.
    if bytes.len() > 100 {
        return Err(format!(
            "archive path {name:?} is longer than ustar's 100-byte field"
        ));
    }
    let mut header = [0u8; 512];
    header[..bytes.len()].copy_from_slice(bytes);
    write_octal(&mut header[100..108], u64::from(mode));
    write_octal(&mut header[108..116], 0);
    write_octal(&mut header[116..124], 0);
    write_octal(&mut header[124..136], size);
    write_octal(&mut header[136..148], epoch());
    header[156] = typeflag;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    header[265..269].copy_from_slice(b"root");
    header[297..301].copy_from_slice(b"root");
    // The checksum is computed with its own field read as spaces.
    header[148..156].fill(b' ');
    let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    write_octal(&mut header[148..155], u64::from(checksum));
    header[155] = b' ';
    out.extend_from_slice(&header);
    Ok(())
}

/// Writes `value` as octal into a tar numeric field: zero-padded digits plus a NUL.
fn write_octal(field: &mut [u8], value: u64) {
    let digits = field.len() - 1;
    let text = format!("{value:0digits$o}");
    let text = if text.len() > digits {
        // Out of range: tar's own convention is to saturate rather than wrap.
        "7".repeat(digits)
    } else {
        text
    };
    field[..digits].copy_from_slice(text.as_bytes());
    field[digits] = 0;
}

/// Writes a `ar` archive, the container a `.deb` is.
fn ar(members: &[(&str, Vec<u8>)]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    out.extend_from_slice(b"!<arch>\n");
    for (name, data) in members {
        let header = format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            name,
            epoch(),
            0,
            0,
            "100644",
            data.len()
        );
        if header.len() != 60 {
            return Err(format!("ar member header for {name:?} is not 60 bytes"));
        }
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    Ok(out)
}

/// Compresses with `gzip -n`, so no name or timestamp enters the archive.
fn gzip(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut child = Command::new("gzip")
        .args(["-9", "-n", "-c"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("cannot run gzip (is it installed?): {error}"))?;
    let mut stdin = child.stdin.take().ok_or("gzip stdin is unavailable")?;
    // A scoped thread, not `spawn`: the input is a borrow of the caller's slice, and the
    // write has to run concurrently with the read below or a large member fills one pipe
    // while `gzip` fills the other.
    std::thread::scope(|scope| -> Result<Vec<u8>, String> {
        let writer = scope.spawn(move || {
            stdin
                .write_all(data)
                .map_err(|error| format!("cannot write to gzip: {error}"))
        });
        let output = child
            .wait_with_output()
            .map_err(|error| format!("gzip did not finish: {error}"))?;
        writer
            .join()
            .map_err(|_| "the gzip writer thread panicked".to_owned())??;
        if !output.status.success() {
            return Err(format!(
                "gzip failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Ok(output.stdout)
    })
}

/// Reads the workspace version, so an artifact cannot be named for a version the binary is
/// not. `cargo xtask dist` runs from the workspace, and `CARGO_PKG_VERSION` of this crate is
/// `workspace.package.version`.
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// A human summary of what `run` wrote.
#[must_use]
pub fn summary(written: &[PathBuf]) -> String {
    let mut out = String::new();
    for path in written {
        let size = fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
        out.push_str(&format!("{:<44} {:>10} bytes\n", path.display(), size));
    }
    out
}

/// Every archive member name, for the tests that pin the file set.
#[cfg(test)]
fn names(members: &[Member]) -> std::collections::BTreeSet<String> {
    members
        .iter()
        .map(|member| member.name.trim_start_matches("./").to_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_debian_architecture_is_never_guessed() {
        assert_eq!(deb_arch("x86_64"), Ok("amd64"));
        assert_eq!(deb_arch("aarch64"), Ok("arm64"));
        assert!(deb_arch("mips").is_err());
    }

    #[test]
    fn the_artifact_names_carry_the_version_and_the_architecture() {
        assert_eq!(
            archive_name("0.1.5", "x86_64"),
            "daer-0.1.5-x86_64-linux-gnu.tar.gz"
        );
        assert_eq!(deb_name("0.1.5", "amd64"), "daer_0.1.5_amd64.deb");
        assert_eq!(
            datapath_source_name("0.1.5"),
            "daer-datapath-0.1.5-src.tar.gz"
        );
    }

    #[test]
    fn the_control_file_declares_the_glibc_floor_the_binary_needs() {
        let control = control_file("1.2.3", "amd64");
        assert!(control.contains("Package: daer"));
        assert!(control.contains("Version: 1.2.3"));
        assert!(control.contains("Architecture: amd64"));
        // The release runners are Ubuntu 22.04 (glibc 2.35); a package that promised less
        // would install and then fail with "GLIBC_2.39 not found".
        assert!(control.contains("libc6 (>= 2.35)"), "{control}");
    }

    #[test]
    fn the_installed_configuration_is_a_dpkg_conffile() {
        // An upgrade must not silently overwrite the operator's routing policy.
        assert_eq!(CONFFILES, ["/etc/daer/config.toml"]);
    }

    #[test]
    fn the_release_readme_names_the_installed_paths() {
        // These are `install_layout`'s paths; a move that misses this text leaves an
        // operator following instructions that no longer resolve.
        for needle in [
            "usr/bin/daer",
            "usr/lib/daer/datapath.bpf.o",
            "usr/lib/systemd/system/daer.service",
            "etc/daer/config.toml",
        ] {
            assert!(RELEASE_README.contains(needle), "readme omits {needle}");
        }
    }

    #[test]
    fn the_datapath_script_uses_the_compiler_flags_the_build_task_uses() {
        for flag in [
            "-target bpf",
            "-D__TARGET_ARCH_",
            "-DMAX_MATCH_SET_LEN=",
            "-Werror",
        ] {
            assert!(
                BUILD_OBJECT_SH.contains(flag),
                "build-object.sh omits {flag}, so a rebuilt object is not the one CI verified"
            );
        }
        assert!(
            BUILD_OBJECT_SH.contains("/sys/kernel/btf/vmlinux"),
            "the script must dump the running kernel's BTF"
        );
    }

    #[test]
    fn a_tar_header_has_the_fields_a_reader_expects() {
        let tar = build_tar(&[Member::file("./usr/bin/daer", 0o755, b"hello")], "").unwrap();
        assert_eq!(tar.len(), 512 + 512 + 1024);
        assert_eq!(&tar[..14], b"./usr/bin/daer");
        assert_eq!(&tar[100..108], b"0000755\0");
        assert_eq!(&tar[108..116], b"0000000\0");
        assert_eq!(&tar[124..136], b"00000000005\0");
        assert_eq!(tar[156], b'0');
        assert_eq!(&tar[257..263], b"ustar\0");
        assert_eq!(&tar[263..265], b"00");
        // Checksum: octal digits, NUL, space.
        assert_eq!(tar[155], b' ');
        let checksum = std::str::from_utf8(&tar[148..154]).unwrap();
        let checksum = u32::from_str_radix(checksum, 8).expect("octal checksum");
        let mut copy = tar[..512].to_vec();
        copy[148..156].fill(b' ');
        let expected: u32 = copy.iter().map(|byte| u32::from(*byte)).sum();
        assert_eq!(checksum, expected);
        assert_eq!(&tar[512..517], b"hello");
    }

    #[test]
    fn a_directory_entry_ends_in_a_slash() {
        let tar = build_tar(&[Member::directory("./var/lib/daer/rules", 0o755)], "").unwrap();
        assert_eq!(&tar[..22], b"./var/lib/daer/rules/\0");
        assert_eq!(tar[156], b'5');
        assert_eq!(&tar[124..136], b"00000000000\0");
    }

    #[test]
    fn an_over_long_path_is_refused_rather_than_truncated() {
        let name = format!("./{}/file", "d".repeat(100));
        let error = build_tar(&[Member::file(&name, 0o644, b"x")], "").unwrap_err();
        assert!(error.contains("100-byte"), "{error}");
    }

    #[test]
    fn an_ar_archive_has_the_header_a_deb_reader_expects() {
        let bytes = ar(&[
            ("debian-binary", b"2.0\n".to_vec()),
            ("control.tar.gz", b"c".to_vec()),
        ])
        .unwrap();
        assert_eq!(&bytes[..8], b"!<arch>\n");
        assert_eq!(&bytes[8..24], b"debian-binary   ");
        assert_eq!(&bytes[66..68], b"`\n");
        assert_eq!(&bytes[68..72], b"2.0\n");
        // A member of odd length is padded so the next header starts on an even offset.
        let second = 68 + 4;
        assert_eq!(&bytes[second..second + 14], b"control.tar.gz");
    }

    #[test]
    fn the_staged_tree_is_what_the_archive_contains() {
        let root = workspace_root_for_tests();
        let out = std::env::temp_dir().join(format!(
            "daer-dist-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let stage = out.join("stage");
        // The install inputs must exist; the test proves the *archive* set, not the build.
        if !root.join("target/release/daer").is_file() {
            eprintln!("skipping: run `cargo build --release` first");
            return;
        }
        super::super::install_layout(&root, "/usr", &stage).expect("install layout");
        stage_distribution_files(&root, &stage).expect("distribution files");
        stage_readme(&stage, "0.0.0", "x86_64").expect("readme");
        let members = collect(&stage).expect("collect");
        let found = names(&members);
        for expected in [
            "usr/bin/daer",
            "usr/bin/daer-drb",
            "usr/lib/daer/datapath.bpf.o",
            "usr/lib/systemd/system/daer.service",
            "etc/daer/config.toml",
            "etc/daer/example.toml",
            "usr/share/daer/daer.schema.json",
            "usr/share/doc/daer/README.release.md",
            "var/lib/daer/rules",
        ] {
            assert!(
                found.contains(expected),
                "archive omits {expected}: {found:?}"
            );
        }
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn the_distribution_files_match_the_package_plan() {
        // Two producers of one release must not disagree about what a package contains. The
        // plan is the older list; this task is the new one. Both are read here.
        let root = workspace_root_for_tests();
        let plan = fs::read_to_string(root.join("packaging/daer.plan.toml"))
            .expect("read the package plan");
        for (relative, _, _) in DISTRIBUTION_FILES {
            assert!(
                plan.contains(relative),
                "packaging/daer.plan.toml does not install {relative}, so the deb and the \
                 package plan now ship different trees"
            );
        }
    }

    fn workspace_root_for_tests() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("crates/xtask is two levels below the workspace root")
            .to_path_buf()
    }
}
