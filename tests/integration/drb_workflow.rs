// SPDX-License-Identifier: AGPL-3.0-only

//! The producer's public workflow: compile `.rules` to a DRB artifact, inspect it, decompile it,
//! and read it back through the routing crate ([INV-DRB-01]).
//!
//! The binary is the contract an operator builds against, so this test drives
//! `daer-drb` itself rather than only the library functions. The falsifier is a round trip that
//! reports success while the artifact's counts, name, or decompiled rules disagree with the
//! source.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("daer-drb-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("creates temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn drb_cmd() -> Command {
    Command::new(crate::common::daer_drb())
}

#[test]
fn compile_inspect_decompile_and_test_workflow() {
    let temp_dir = TempDir::new("compile-test");
    let rules_path = temp_dir.path().join("test.rules");
    let drb_path = temp_dir.path().join("test.drb");
    let decompile_path = temp_dir.path().join("decompiled.rules");

    let rule_content = r#"
---
name: my-test-rules
---

# IP directives
192.168.1.0/24
10.0.0.0/8
172.16.1.10..172.16.1.20

# Domain patterns
=login.example.com
example.com
.sub.corp.local
"#;

    fs::write(&rules_path, rule_content).expect("rules written");

    // 1. daer-drb compile
    let compile_status = drb_cmd()
        .args([
            "compile",
            rules_path.to_str().unwrap(),
            "-o",
            drb_path.to_str().unwrap(),
        ])
        .status()
        .expect("runs daer-drb compile");
    assert!(compile_status.success(), "compile must succeed");

    // 2. daer-drb inspect
    let inspect_out = drb_cmd()
        .args(["inspect", drb_path.to_str().unwrap()])
        .output()
        .expect("runs daer-drb inspect");
    assert!(inspect_out.status.success(), "inspect must succeed");
    let inspect_str = String::from_utf8(inspect_out.stdout).expect("utf8 inspect");
    assert!(inspect_str.contains("name:             my-test-rules"));
    assert!(inspect_str.contains("version:          2"));
    assert!(inspect_str.contains("v4 intervals:     3"));

    // 3. daer-drb decompile
    let decompile_status = drb_cmd()
        .args([
            "decompile",
            drb_path.to_str().unwrap(),
            "-o",
            decompile_path.to_str().unwrap(),
        ])
        .status()
        .expect("runs daer-drb decompile");
    assert!(decompile_status.success(), "decompile must succeed");

    // Re-compile decompiled rules; binary bytes must match 100% (deterministic build)
    let recompile_drb = temp_dir.path().join("recompile.drb");
    let recomp_status = drb_cmd()
        .args([
            "compile",
            decompile_path.to_str().unwrap(),
            "-o",
            recompile_drb.to_str().unwrap(),
        ])
        .status()
        .expect("recompiles");
    assert!(recomp_status.success());
    let orig_bytes = fs::read(&drb_path).unwrap();
    let recomp_bytes = fs::read(&recompile_drb).unwrap();
    assert_eq!(
        orig_bytes, recomp_bytes,
        "decompile -> compile must be an exact fixed point"
    );

    // 4. daer-drb test - IP matches
    let test_ip = drb_cmd()
        .args(["test", drb_path.to_str().unwrap(), "192.168.1.100"])
        .output()
        .expect("runs test IP");
    assert!(test_ip.status.success(), "IP 192.168.1.100 should match");

    let test_range = drb_cmd()
        .args(["test", drb_path.to_str().unwrap(), "172.16.1.15"])
        .output()
        .expect("runs test range");
    assert!(test_range.status.success(), "IP 172.16.1.15 should match");

    // 5. daer-drb test - IP does not match
    let test_ip_fail = drb_cmd()
        .args(["test", drb_path.to_str().unwrap(), "172.16.2.1"])
        .output()
        .expect("runs test IP fail");
    assert!(!test_ip_fail.status.success(), "IP 172.16.2.1 should fail");

    // 6. daer-drb test - Domain full match
    let test_dom_full = drb_cmd()
        .args(["test", drb_path.to_str().unwrap(), "login.example.com"])
        .output()
        .expect("runs test domain full");
    assert!(test_dom_full.status.success());

    // 7. daer-drb test - Domain suffix match
    let test_dom_suffix = drb_cmd()
        .args(["test", drb_path.to_str().unwrap(), "api.example.com"])
        .output()
        .expect("runs test domain suffix");
    assert!(test_dom_suffix.status.success());

    // 8. daer-drb test - Domain subdomains-only suffix
    let test_sub_ok = drb_cmd()
        .args(["test", drb_path.to_str().unwrap(), "a.sub.corp.local"])
        .output()
        .expect("runs test sub domain");
    assert!(test_sub_ok.status.success());

    let test_sub_bare = drb_cmd()
        .args(["test", drb_path.to_str().unwrap(), "sub.corp.local"])
        .output()
        .expect("runs test sub bare domain");
    assert!(
        !test_sub_bare.status.success(),
        "bare domain should not match SubdomainsOnly suffix"
    );
}

/// Extracts `<!-- drb-spec: <kind> -->` annotated fenced code blocks from a Markdown file.
fn extract_spec_blocks(markdown: &str) -> Vec<(String, String)> {
    let mut blocks = Vec::new();
    let mut pending_kind: Option<String> = None;
    let mut active_kind: Option<String> = None;
    let mut buf = String::new();

    for line in markdown.lines() {
        let trimmed = line.trim();
        if active_kind.is_none() {
            if let Some(rest) = trimmed
                .strip_prefix("<!-- drb-spec:")
                .and_then(|s| s.strip_suffix("-->"))
            {
                assert!(
                    pending_kind.is_none(),
                    "consecutive drb-spec markers without a fenced code block"
                );
                pending_kind = Some(rest.trim().to_owned());
                continue;
            }
            if trimmed.starts_with("```") {
                if let Some(kind) = pending_kind.take() {
                    active_kind = Some(kind);
                    buf.clear();
                }
                continue;
            }
            if !trimmed.is_empty() && pending_kind.is_some() {
                panic!(
                    "drb-spec marker {:?} must immediately precede a fenced code block, found: {line:?}",
                    pending_kind.as_deref()
                );
            }
        } else if trimmed.starts_with("```") {
            let kind = active_kind.take().expect("active kind");
            blocks.push((kind, std::mem::take(&mut buf)));
        } else {
            buf.push_str(line);
            buf.push('\n');
        }
    }

    assert!(
        active_kind.is_none(),
        "unclosed fenced code block in rule-format.md"
    );
    assert!(
        pending_kind.is_none(),
        "trailing drb-spec marker with no code block"
    );
    blocks
}

/// Anti-drift gate for `docs/reference/rule-format.md`.
///
/// Falsifier: a CRS v3 grammar change, DRB v2 binary change, or `daer-drb` CLI change that
/// leaves the published reference out of sync with the actual parser, codec, or binary.
#[test]
fn rule_format_reference_matches_implementation() {
    let root = crate::common::workspace_root();
    let doc_path = root.join("docs/reference/rule-format.md");
    let markdown = fs::read_to_string(&doc_path).expect("docs/reference/rule-format.md must exist");

    // 1. Contract constants and CLI verbs stay pinned to code.
    let magic = std::str::from_utf8(daer_routing::DRB_MAGIC).expect("UTF-8 DRB magic");
    assert!(
        markdown.contains(&format!("`{magic}`")),
        "rule-format.md must document DRB_MAGIC (`{magic}`)"
    );
    assert!(
        markdown.contains(&format!("`{}`", daer_routing::DRB_VERSION)),
        "rule-format.md must document DRB_VERSION (`{}`)",
        daer_routing::DRB_VERSION
    );
    assert!(
        markdown.contains(&format!("`{}`", daer_routing::DRB_HEADER_SIZE)),
        "rule-format.md must document DRB_HEADER_SIZE (`{}`)",
        daer_routing::DRB_HEADER_SIZE
    );

    let help_out = drb_cmd()
        .arg("--help")
        .output()
        .expect("runs daer-drb --help");
    assert!(help_out.status.success(), "daer-drb --help must succeed");
    let help_str = String::from_utf8(help_out.stdout).expect("UTF-8 help");
    for verb in ["compile", "decompile", "inspect", "test"] {
        assert!(
            help_str.contains(verb),
            "daer-drb --help must expose `{verb}`"
        );
        assert!(
            markdown.contains(&format!("`daer-drb {verb}")),
            "rule-format.md must document `daer-drb {verb}`"
        );
    }

    // 2. Link hygiene and audience firewall: every Markdown link outside code fences must be
    // relative, must not cross into `docs/dev/`, and must resolve to an existing file on disk.
    let doc_dir = doc_path.parent().expect("doc parent dir");
    let mut link_count = 0usize;
    let mut in_fence = false;
    for line in markdown.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let mut rest = line;
        while let Some(open) = rest.find("](") {
            let after = &rest[open + 2..];
            let Some(close) = after.find(')') else {
                break;
            };
            let target = after[..close].trim();
            rest = &after[close + 1..];
            if target.starts_with('#') {
                continue;
            }
            assert!(
                !target.starts_with("file://") && !target.starts_with('/'),
                "rule-format.md contains forbidden absolute link target: {target:?}"
            );
            assert!(
                !target.contains("../dev/") && !target.contains("docs/dev/"),
                "public reference must not link into internal docs/dev/: {target:?}"
            );
            let rel_path = target.split('#').next().unwrap_or(target);
            let resolved = doc_dir.join(rel_path);
            assert!(
                resolved.is_file(),
                "dead relative link {target:?} in docs/reference/rule-format.md (resolved to {})",
                resolved.display()
            );
            link_count += 1;
        }
    }
    assert!(
        link_count >= 5,
        "expected at least 5 relative links in rule-format.md, found {link_count}"
    );

    // 3. Execute every annotated specification block against the real parser and `daer-drb`.
    let temp_dir = TempDir::new("rule-format-spec");
    let blocks = extract_spec_blocks(&markdown);

    let mut valid_count = 0usize;
    let mut invalid_line_count = 0usize;
    let mut invalid_doc_count = 0usize;
    let mut canonical_input: Option<String> = None;
    let mut canonical_output: Option<String> = None;

    for (idx, (kind, content)) in blocks.into_iter().enumerate() {
        match kind.as_str() {
            "valid" => {
                valid_count += 1;
                daer_rule_ast::RuleSet::parse(&content).unwrap_or_else(|err| {
                    panic!("drb-spec: valid block #{idx} failed RuleSet::parse: {err}\n{content}")
                });

                let in_path = temp_dir.path().join(format!("valid-{idx}.rules"));
                let drb_path = temp_dir.path().join(format!("valid-{idx}.drb"));
                let dec_path = temp_dir
                    .path()
                    .join(format!("valid-{idx}.decompiled.rules"));
                let rec_path = temp_dir.path().join(format!("valid-{idx}.recompiled.drb"));
                fs::write(&in_path, &content).unwrap();

                let status = drb_cmd()
                    .args([
                        "compile",
                        in_path.to_str().unwrap(),
                        "-o",
                        drb_path.to_str().unwrap(),
                    ])
                    .status()
                    .unwrap();
                assert!(status.success(), "valid block #{idx} must compile");

                let status = drb_cmd()
                    .args(["inspect", drb_path.to_str().unwrap()])
                    .status()
                    .unwrap();
                assert!(status.success(), "valid block #{idx} must inspect cleanly");

                let status = drb_cmd()
                    .args([
                        "decompile",
                        drb_path.to_str().unwrap(),
                        "-o",
                        dec_path.to_str().unwrap(),
                    ])
                    .status()
                    .unwrap();
                assert!(status.success(), "valid block #{idx} must decompile");

                let status = drb_cmd()
                    .args([
                        "compile",
                        dec_path.to_str().unwrap(),
                        "-o",
                        rec_path.to_str().unwrap(),
                    ])
                    .status()
                    .unwrap();
                assert!(status.success(), "valid block #{idx} must recompile");

                assert_eq!(
                    fs::read(&drb_path).unwrap(),
                    fs::read(&rec_path).unwrap(),
                    "valid block #{idx} must satisfy compile(decompile(drb)) == drb"
                );
            }
            "canonical-input" => {
                assert!(
                    canonical_input.replace(content).is_none(),
                    "expected a single canonical-input block"
                );
            }
            "canonical-output" => {
                assert!(
                    canonical_output.replace(content).is_none(),
                    "expected a single canonical-output block"
                );
            }
            "invalid-lines" => {
                for line in content.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    invalid_line_count += 1;
                    assert!(
                        daer_rule_ast::RuleSet::parse(trimmed).is_err(),
                        "documented invalid CRS line unexpectedly parsed: {trimmed:?}"
                    );
                }
            }
            "invalid-document" => {
                invalid_doc_count += 1;
                assert!(
                    daer_rule_ast::RuleSet::parse(&content).is_err(),
                    "documented invalid CRS document unexpectedly parsed:\n{content}"
                );
            }
            other => panic!("unknown drb-spec marker {other:?} in docs/reference/rule-format.md"),
        }
    }

    assert!(valid_count >= 1, "expected at least 1 valid spec block");
    assert!(
        invalid_line_count >= 15,
        "expected at least 15 invalid-lines examples, found {invalid_line_count}"
    );
    assert!(
        invalid_doc_count >= 4,
        "expected at least 4 invalid-document examples, found {invalid_doc_count}"
    );

    // 4. Canonical input -> compile -> decompile must match canonical output verbatim.
    let input = canonical_input.expect("canonical-input block must exist");
    let expected = canonical_output.expect("canonical-output block must exist");
    let in_path = temp_dir.path().join("canonical.rules");
    let drb_path = temp_dir.path().join("canonical.drb");
    let dec_path = temp_dir.path().join("canonical.decompiled.rules");
    fs::write(&in_path, &input).unwrap();

    assert!(
        drb_cmd()
            .args([
                "compile",
                in_path.to_str().unwrap(),
                "-o",
                drb_path.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success(),
        "canonical-input must compile"
    );
    assert!(
        drb_cmd()
            .args([
                "decompile",
                drb_path.to_str().unwrap(),
                "-o",
                dec_path.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success(),
        "canonical.drb must decompile"
    );
    let actual = fs::read_to_string(&dec_path).unwrap();
    assert_eq!(
        actual, expected,
        "canonical-output in docs/reference/rule-format.md drifted from daer-drb decompile"
    );

    // 5. Verify documented `daer-drb` CLI contracts: stdin/stdout `-`, `--name` precedence,
    // `inspect` output fields, `match` alias, and rejection of corrupted / DRB v1 artifacts.
    // 5a. stdin `-` defaults name to `rules`.
    let stdin_drb = temp_dir.path().join("stdin.drb");
    let mut child = drb_cmd()
        .args(["compile", "-", "-o", stdin_drb.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawns daer-drb compile -");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"1.1.1.1\nexample.com\n")
        .unwrap();
    let stdin_out = child.wait_with_output().unwrap();
    assert!(
        stdin_out.status.success(),
        "compile from stdin must succeed"
    );
    let stdin_summary = String::from_utf8(stdin_out.stdout).unwrap();
    assert!(
        stdin_summary.contains("name:             rules"),
        "stdin compile without frontmatter must default name to 'rules':\n{stdin_summary}"
    );

    // 5b. `--name` overrides frontmatter `name:`.
    let override_drb = temp_dir.path().join("override.drb");
    let override_out = drb_cmd()
        .args([
            "compile",
            in_path.to_str().unwrap(),
            "-o",
            override_drb.to_str().unwrap(),
            "--name",
            "cli-override",
        ])
        .output()
        .unwrap();
    assert!(override_out.status.success(), "--name compile must succeed");
    let override_summary = String::from_utf8(override_out.stdout).unwrap();
    assert!(
        override_summary.contains("name:             cli-override"),
        "--name must override frontmatter name:\n{override_summary}"
    );

    // 5c. `decompile -o -` writes canonical CRS to stdout.
    let stdout_dec = drb_cmd()
        .args(["decompile", drb_path.to_str().unwrap(), "-o", "-"])
        .output()
        .unwrap();
    assert!(
        stdout_dec.status.success(),
        "decompile to stdout must succeed"
    );
    assert_eq!(
        String::from_utf8(stdout_dec.stdout).unwrap(),
        expected,
        "decompile -o - must match file decompile output"
    );

    // 5d. `inspect` prints every documented metadata field.
    let inspect_out = drb_cmd()
        .args(["inspect", drb_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(inspect_out.status.success());
    let inspect_text = String::from_utf8(inspect_out.stdout).unwrap();
    for field in [
        "name:",
        "version:",
        "v4 intervals:",
        "v6 intervals:",
        "domain patterns:",
        "binary size:",
        "sha256:",
    ] {
        assert!(
            inspect_text.contains(field),
            "daer-drb inspect output missing documented field {field:?}:\n{inspect_text}"
        );
    }

    // 5e. `match` alias for `test` exits 0 on hit and non-zero on miss.
    assert!(
        drb_cmd()
            .args(["match", drb_path.to_str().unwrap(), "192.168.1.42"])
            .status()
            .unwrap()
            .success(),
        "`daer-drb match` alias must succeed on matching IP"
    );
    assert!(
        !drb_cmd()
            .args(["match", drb_path.to_str().unwrap(), "203.0.113.1"])
            .status()
            .unwrap()
            .success(),
        "`daer-drb match` alias must fail on non-matching IP"
    );

    // 5f. Corrupted checksum and legacy DRB v1 (`DAER_DRB`) artifacts are rejected.
    let mut corrupted = fs::read(&drb_path).unwrap();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0xff;
    let corrupt_path = temp_dir.path().join("corrupt.drb");
    fs::write(&corrupt_path, &corrupted).unwrap();
    assert!(
        !drb_cmd()
            .args(["inspect", corrupt_path.to_str().unwrap()])
            .status()
            .unwrap()
            .success(),
        "corrupted DRB checksum must be rejected by inspect"
    );

    let v1_path = temp_dir.path().join("legacy-v1.drb");
    let mut v1_bytes = vec![0u8; daer_routing::DRB_HEADER_SIZE];
    v1_bytes[..8].copy_from_slice(b"DAER_DRB");
    fs::write(&v1_path, &v1_bytes).unwrap();
    assert!(
        !drb_cmd()
            .args(["inspect", v1_path.to_str().unwrap()])
            .status()
            .unwrap()
            .success(),
        "legacy DRB v1 magic must be rejected by inspect"
    );
}
