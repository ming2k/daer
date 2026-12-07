// SPDX-License-Identifier: AGPL-3.0-only

//! The test architecture is itself a test: no ignored test without an owner, no crate-local
//! external test directory, no production dependency on the dev-only test-support crate, and
//! both harness layers selected in CI.
//!
//! This replaces the former `cargo xtask test --audit`. Keeping it here means it runs under
//! the same nextest invocation as every other integration test, and it cannot quietly stop
//! being part of CI.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::common::{cargo_metadata, workspace_path, workspace_root};

const CI_WORKFLOW: &str = ".github/workflows/ci.yml";

#[test]
fn the_test_support_crate_is_dev_only() {
    let metadata = cargo_metadata();
    let mut offenders = Vec::new();
    for package in metadata["packages"].as_array().into_iter().flatten() {
        let name = package["name"].as_str().unwrap_or("<unnamed>");
        for dependency in package["dependencies"].as_array().into_iter().flatten() {
            let dependency_name = dependency["name"].as_str().unwrap_or_default();
            if dependency_name != "test-support" {
                continue;
            }
            // `kind` is null for a normal dependency and "dev" for a dev-dependency.
            if dependency["kind"].is_null() {
                offenders.push(name.to_owned());
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "test-support must be a dev-dependency only; normal dependents: {offenders:?}"
    );
}

#[test]
fn every_external_test_lives_in_the_workspace_harness() {
    let crates = workspace_path("crates");
    let mut offenders = Vec::new();
    for entry in fs::read_dir(&crates).expect("workspace crates are readable") {
        let crate_dir = entry.expect("crate entry").path();
        if crate_dir.join("tests").is_dir() {
            offenders.push(crate_dir.join("tests").display().to_string());
        }
    }
    assert!(
        offenders.is_empty(),
        "crate-local external tests belong in tests/integration or tests/e2e: {offenders:?}"
    );
}

#[test]
fn the_harness_has_exactly_the_integration_and_e2e_targets() {
    let metadata = cargo_metadata();
    let root = workspace_root();
    let mut found = BTreeSet::new();
    for package in metadata["packages"].as_array().into_iter().flatten() {
        let manifest = Path::new(package["manifest_path"].as_str().unwrap_or_default());
        if manifest != root.join("Cargo.toml") {
            continue;
        }
        for target in package["targets"].as_array().into_iter().flatten() {
            let is_test = target["kind"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|kind| kind.as_str() == Some("test"));
            if is_test && let Some(name) = target["name"].as_str() {
                found.insert(name.to_owned());
            }
        }
    }
    let expected: BTreeSet<String> = ["e2e".to_owned(), "integration".to_owned()]
        .into_iter()
        .collect();
    assert_eq!(
        found, expected,
        "the root harness must expose exactly the integration and e2e test binaries"
    );
}

#[test]
fn every_ignored_test_names_its_prerequisite() {
    let mut failures = Vec::new();
    let mut files = rust_files(&workspace_path("crates"));
    files.extend(rust_files(&workspace_path("tests")));
    for file in files {
        let text = fs::read_to_string(&file).expect("source is UTF-8");
        for (line_number, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if !trimmed.starts_with("#[ignore") {
                continue;
            }
            let location = format!(
                "{}:{}",
                file.strip_prefix(workspace_root())
                    .unwrap_or(&file)
                    .display(),
                line_number + 1
            );
            match reason(trimmed) {
                None => failures.push(format!("{location}: `#[ignore]` has no reason")),
                Some(reason) if reason.trim().len() < 12 => failures.push(format!(
                    "{location}: `#[ignore = \"{reason}\"]` is too short to name a prerequisite"
                )),
                Some(_) => {}
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn ci_runs_both_harness_layers() {
    let workflow =
        fs::read_to_string(workspace_path(CI_WORKFLOW)).expect("CI workflow is readable");
    for needle in ["binary(integration)", "binary(e2e)"] {
        assert!(
            workflow.contains(needle),
            "CI does not run nextest filter `{needle}`; the layer is not gated"
        );
    }
}

/// The artifact layer has a gate, and it runs on every push.
///
/// `packaging/` and the datapath compile were only ever exercised by the release workflow, on
/// a tag (INC-0002): a packager that could not produce a working archive was discovered by the
/// release rather than by the merge. The `package` job is the mechanism that makes "a release
/// can be built" a claim CI checks, so its absence must fail a test rather than a review.
#[test]
fn ci_builds_and_verifies_the_release_artifacts() {
    let workflow =
        fs::read_to_string(workspace_path(CI_WORKFLOW)).expect("CI workflow is readable");
    for needle in [
        "package:",
        "-- dist",
        "tar -C /tmp/install -xzf",
        "/tmp/install/usr/bin/daer check",
        "usr/lib/daer/datapath.bpf.o",
    ] {
        assert!(
            workflow.contains(needle),
            "the `package` CI job does not contain {needle:?}; the artifact layer is ungated"
        );
    }
    let release = fs::read_to_string(workspace_path(".github/workflows/release.yml"))
        .expect("the release workflow is readable");
    for needle in ["tags: [\"v*\"]", "-- dist", "softprops/action-gh-release"] {
        assert!(
            release.contains(needle),
            "the release workflow does not contain {needle:?}"
        );
    }
}

/// A program driven by `BPF_PROG_TEST_RUN` must be loaded first, and its write-back must be
/// threaded through the case, and the harness must say so.
///
/// Two defects only a privileged runner could see, both in this file:
///
/// * `Ebpf::load` parses and relocates the object but leaves `BPF_PROG_LOAD` to
///   `Program::load`, so `test_run` failed with `the program is not loaded` for all 57 cases;
/// * `test_run` writes the modified packet and skb context back into the output buffers, and
///   the harness discarded them. `pktgen` builds the packet, `setup` primes the maps, and
///   `check` asserts on both — so every `check` read a zeroed packet and returned
///   `DAER_TC_DROP`.
///
/// The gate below reads the harness. It is a source check rather than a test of `aya`, because
/// the property is about how this workspace drives the API and the failure mode is invisible
/// without `CAP_BPF`.
#[test]
fn the_datapath_harness_loads_and_threads_each_program() {
    let path = workspace_path("tests/e2e/ebpf_datapath.rs");
    let text = fs::read_to_string(&path).expect("the datapath harness is readable");

    let mut function = String::new();
    let mut function_name = String::from("<file scope>");
    let mut load_offenders = Vec::new();
    let mut thread_offenders = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("fn ") || trimmed.starts_with("pub fn ") {
            check_driver(&function_name, &function, &mut load_offenders);
            function.clear();
            function_name = trimmed
                .trim_start_matches("pub ")
                .trim_start_matches("fn ")
                .split(['(', '<'])
                .next()
                .unwrap_or("<unnamed>")
                .to_owned();
        }
        // Comments are dropped, not scanned: a doc comment above `run` explains `test_run`,
        // and attributing that sentence to the previous function is how the first version of
        // this check blamed `reset_routing`.
        if !trimmed.starts_with("//") {
            function.push_str(line);
            function.push('\n');
        }
    }
    check_driver(&function_name, &function, &mut load_offenders);

    // The write-back property is about the *case driver*: whoever calls `run` must feed the
    // returned packet and context to the next program. `run_case` is that caller.
    let driver = text
        .split("fn run_case(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("run_case is the case driver");
    for needle in ["built.data", "primed.data", "primed.ctx"] {
        assert!(
            driver.contains(needle),
            "`run_case` does not use `{needle}`: the program's write-back is being discarded, \
             so `check` asserts on a zeroed packet"
        );
    }

    // The two map initialisers `aya` does not write for the caller. Both were missing at once
    // and only showed up as `check returned 2` on a privileged runner: `entry_call_map`'s
    // tail-call target leaves `setup` unable to reach the datapath, and an unfilled
    // `lpm_array_map` slot is `-EFAULT` inside `route_match_lpm`.
    for needle in ["fill_tail_call_target", "fill_lpm_slots"] {
        assert!(
            text.contains(needle) && text.contains("prepare("),
            "the harness does not prime the maps `LoadAndAssign` used to prime ({needle})"
        );
    }
    assert!(
        text.contains("entry_call_map"),
        "no tail-call target is written; 29 cases silently stop redirecting"
    );

    // `trace_pipe` blocks on `read(2)` until the next event. Opening it without `O_NONBLOCK`
    // hung the kernel-datapath job until its 40-minute timeout, which reads as an infrastructure
    // failure rather than a harness bug.
    if text.contains("trace_pipe") {
        assert!(
            text.contains("O_NONBLOCK"),
            "`trace_pipe` is opened blocking; the drain hangs the privileged gate after the \
             last case"
        );
    }

    // The negative control: a driver that ignores the write-back must be detectable, or the
    // assertion above is satisfied by any text at all.
    if !driver.contains("built.data") {
        thread_offenders.push("run_case");
    }

    assert!(
        load_offenders.is_empty(),
        "these functions call `test_run` without loading the program first: {load_offenders:?}"
    );
    assert!(
        thread_offenders.is_empty(),
        "these functions discard the test-run write-back: {thread_offenders:?}"
    );

    // The negative control for the load check: it must flag a body that drives a program
    // without loading it, otherwise a green result above proves nothing.
    let mut control = Vec::new();
    check_driver(
        "control",
        "fn control() { classifier.test_run(options)?; }",
        &mut control,
    );
    assert_eq!(control, ["control"], "the check cannot fail");
}

/// Records `name` when `body` calls `test_run` in a function that neither loads a program nor
/// documents that loading is [`prepare`]'s job.
///
/// The second limb is what keeps the rule honest after the refactor: `run` no longer calls
/// `Program::load` itself, because loading every program up front is what makes the tail-call
/// target storable, so the *file* has to provide a load path that `test_run` can rely on. A
/// harness that drops both is the defect this gate exists for.
fn check_driver(name: &str, body: &str, offenders: &mut Vec<String>) {
    if body.contains("test_run") && !body.contains(".load()") && !body.contains("prepare(") {
        offenders.push(name.to_owned());
    }
}

fn reason(line: &str) -> Option<&str> {
    let (_, rest) = line.split_once('=')?;
    let rest = rest.trim_start().strip_prefix('"')?;
    let (reason, _) = rest.split_once('"')?;
    Some(reason)
}

fn rust_files(directory: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    collect(directory, &mut out);
    out
}

fn collect(directory: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, out);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            out.push(path);
        }
    }
}

/// A convenience used by other modules that need the per-package metadata map.
#[allow(dead_code)]
pub fn packages_by_name() -> BTreeMap<String, serde_json::Value> {
    let metadata = cargo_metadata();
    let mut packages = BTreeMap::new();
    for package in metadata["packages"].as_array().into_iter().flatten() {
        if let Some(name) = package["name"].as_str() {
            packages.insert(name.to_owned(), package.clone());
        }
    }
    packages
}
