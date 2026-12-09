# Rule Format Reference (CRS v3 and DRB v2)

This document specifies the authoritative text format (**Canonical Rule Source v3**, `.rules`), the compiled binary format (**DRB v2**, `.drb`), and the producer CLI contract (`daer-drb`) for creating custom rule sets consumed by `daer`.

For configuring `[[rule-set]]` providers in `config.toml`, see [Configuration Schema](configuration.md) and [Manage Rule Sets and DRB Artifacts](../how-to/rule-providers.md). For architectural rationale, see [ADR-0031](../adr/0031-drb-v2-and-canonical-rules.md), [ADR-0032](../adr/0032-flat-front-coded-domain-table.md), [ADR-0036](../adr/0036-canonical-rule-source-v2-and-symbolic-syntax.md), [ADR-0039](../adr/0039-remove-rule-attributes.md), and [ADR-0045](../adr/0045-canonical-rule-source-v3-orthogonal-grammar.md).

---

## 1. Canonical Rule Source (CRS v3)

`daer-drb` accepts a single plain-text source format (`.rules`). Every valid `.rules` file is UTF-8 text consisting of an optional frontmatter header followed by zero or more rule lines.

### 1.1 Encoding, Whitespace, and Comments

- **Encoding**: UTF-8. Both LF (`\n`) and CRLF (`\r\n`) line endings are accepted.
- **Whitespace**: Leading and trailing whitespace on every line is ignored. Blank lines are ignored.
- **Comments**:
  - Full-line comments begin with `#` or `//` (after leading whitespace).
  - Inline comments begin with `#` and run to the end of the line (valid in both frontmatter and rule bodies).

### 1.2 Frontmatter Metadata

A rule set may declare its metadata in a YAML-style frontmatter block at the top of the file, delimited by `---` lines:

<!-- drb-spec: valid -->
```text
---
name: company-direct
---

# Network rules
192.168.0.0/16
10.0.0.1
10.0.0.10..10.0.0.20
2001:db8::/32
2001:db8::1

# Domain rules
internal.company.com
.corp.company.com
=vpn.company.com
```

Frontmatter constraints:

- **Position**: Must appear before the first non-empty, non-comment rule line. A `---` line anywhere in the rule body is a syntax error.
- **Allowed keys**: Only `name` is supported. Any other key is rejected at compile time.
- **Value rules**: `name` must be non-empty and may appear at most once.
- **Closing delimiter**: An opening `---` without a matching closing `---` is a syntax error.
- **Name precedence** when compiling with `daer-drb compile`:
  1. Explicit `--name <NAME>` CLI flag (overrides frontmatter).
  2. Frontmatter `name: <NAME>`.
  3. Input file stem (for example `geosite-cn.rules` -> `geosite-cn`), or `rules` when reading from standard input (`-`).

### 1.3 Rule Grammar

CRS v3 is strictly prefix-free for network rules and symbolic for domain rules.

| Category | Syntax | Meaning |
| :--- | :--- | :--- |
| **IPv4 host** | `1.1.1.1` | Single IPv4 address (`[addr, addr]`). |
| **IPv6 host** | `2001:db8::1`, `::1` | Single IPv6 address (`[addr, addr]`). |
| **IPv4 CIDR** | `192.168.1.0/24` | IPv4 subnet; host bits are masked to the network base. |
| **IPv6 CIDR** | `2001:db8::/32` | IPv6 subnet; host bits are masked to the network base. |
| **IP range** | `10.0.0.1..10.0.0.50`<br>`2001:db8::1..2001:db8::ff` | Closed inclusive interval `[start, end]`. Both endpoints must share the same address family and satisfy `start <= end`. Whitespace around `..` is permitted. |
| **Domain suffix** | `example.com` | Matches `example.com` and all subdomains (`*.example.com`). |
| **Subdomain only** | `.example.com` | Matches subdomains (`*.example.com`) only; does **not** match bare `example.com`. |
| **Exact domain** | `=example.com` | Matches `example.com` strictly; does **not** match subdomains. |

### 1.4 Deterministic Lexing and Zero-Fallback Rule

Each non-empty rule line (after stripping comments and trimming) is dispatched strictly in the following order. Once a line matches a network discriminator (steps 1–4), a parse failure immediately aborts compilation—it never falls back to a domain rule.

1. Contains `..` -> **IP range** (`start..end`, single `..` only).
2. Contains `/` -> **CIDR** (`IpNet`).
3. Contains `:` -> **IPv6 host** (`Ipv6Addr`).
4. Matches 4 dot-separated ASCII digit groups (`^\d+\.\d+\.\d+\.\d+$`) -> **IPv4 host** (`Ipv4Addr`, each octet `0..=255`).
5. Starts with `=` -> **Exact domain** (`DomainPattern::Full`).
6. Starts with `.` -> **Subdomain-only domain** (`DomainPattern::Suffix(SubdomainsOnly)`).
7. Otherwise -> **Domain suffix** (`DomainPattern::Suffix(SelfAndSubdomains)`).

### 1.5 Domain Validation and Normalization

All domain patterns are validated and normalized as follows:

- **Case folding**: ASCII uppercase letters are folded to lowercase (`Example.COM` -> `example.com`).
- **Allowed characters**: ASCII lowercase letters (`a-z`), ASCII digits (`0-9`), `.`, `-`, and `_`. Any other character (including `@`, `*`, `^`, whitespace, or non-ASCII bytes) is rejected.
- **RFC 1123 / RFC 3696 compliance**:
  - A domain pattern must not be purely numeric (for example `12345`).
  - The top-level label (TLD) must not be all-numeric (for example `host.123`).

### 1.6 Rejected Syntax (Negative Examples)

The following retired directives, malformed addresses, and unsupported constructs are hard compile-time errors:

<!-- drb-spec: invalid-lines -->
```text
# Retired prefixes (ADR-0036, ADR-0045)
ip: 1.1.1.1
ip: 192.168.1.0/24
full: auth.example.com
suffix: example.com
domain: example.com

# Removed match engines (ADR-0031, ADR-0033)
keyword: tracker
regex: ^ads\..*\.com$

# Retired range and metadata placement (ADR-0045)
10.0.0.1 - 10.0.0.50
name: outside-frontmatter
---

# Malformed network rules (zero-fallback: never degrade into domains)
192.168.1.256
192.168.1.0/33
10.0.0.50..10.0.0.1
10.0.0.1..2001:db8::1
10.0.0.1..10.0.0.2..10.0.0.3
2001:db8:::1

# Invalid domains and removed attribute suffixes (ADR-0039)
example.com @ads
foo.123
12345
.
test^domain.com
```

Invalid frontmatter blocks are likewise rejected:

<!-- drb-spec: invalid-document -->
```text
---
name: first
name: second
---
1.1.1.1
```

<!-- drb-spec: invalid-document -->
```text
---
name: valid-name
author: unknown-key
---
1.1.1.1
```

<!-- drb-spec: invalid-document -->
```text
---
name:
---
1.1.1.1
```

<!-- drb-spec: invalid-document -->
```text
---
name: unclosed
1.1.1.1
```

---

## 2. Canonicalization and Topology Semantics

### 2.1 Canonical Form

Parsing a `.rules` file normalizes it before encoding or rendering:

- **IP intervals**: Overlapping and adjacent IPv4/IPv6 ranges are sorted and coalesced into disjoint closed intervals.
- **Domains**: Patterns are lowercased, sorted, deduplicated, and during DRB encoding any pattern subsumed by a broader suffix (for example `=api.example.com` when `example.com` is present) is pruned.
- **Canonical rendering** (`daer-drb decompile`):
  1. Emits frontmatter `---\nname: <name>\n---` (when `name` is non-empty) followed by a blank line.
  2. Decomposes each IPv4 interval into minimal standard CIDRs; `/32` hosts are rendered bare without `/32`.
  3. Decomposes each IPv6 interval into minimal standard CIDRs; `/128` hosts are rendered bare without `/128`.
  4. Emits sorted domain patterns (`example.com`, `.corp.internal`, `=auth.other.net`).

For example, this unnormalized input:

<!-- drb-spec: canonical-input -->
```text
---
name: demo # inline comment
---
// Adjacent /24 blocks coalesce into a single /23
192.168.0.0/24
192.168.1.0/24
10.0.0.1/32
2001:db8::1/128
Example.COM
example.com
=API.Example.COM
.Corp.Internal
=Auth.Other.NET
```

decompiling its compiled `.drb` produces this exact canonical CRS v3 output (note that `=API.Example.COM` is pruned because `example.com` already covers it):

<!-- drb-spec: canonical-output -->
```text
---
name: demo
---

10.0.0.1
192.168.0.0/23
2001:db8::1
.corp.internal
example.com
=auth.other.net
```

### 2.2 Pure-IP vs. Composite Rule Sets (`[INV-RULE-TOPOLOGY-01]`)

A single `.rules` / `.drb` file may contain IP rules, domain rules, or both. However, for production routing performance:

- **Pure-IP rule sets** (zero domain patterns) can be lowered directly into the eBPF kernel fast path when placed ahead of domain rules in `[routing]`.
- **Rule sets containing any domain pattern** require domain acquisition (DNS/Fake-IP or sniffing) and defer evaluation to userspace.

Keep high-volume IP sets (such as private subnets or regional GeoIP) in separate pure-IP `.drb` files from domain sets.

---

## 3. DRB v2 Binary Artifact Contract

Compiled `.drb` files follow the DRB v2 binary specification (`[INV-DRB-01]`, `[INV-DRB-02]`):

| Property | Specification |
| :--- | :--- |
| **Magic** | 8 bytes: `DAERDRB2` |
| **Version** | `u32` little-endian: `2` (DRB v1 `DAER_DRB` is rejected) |
| **Header size** | Fixed `128` bytes |
| **Integrity** | SHA-256 checksum over the payload; truncated or corrupted files fail at load time |
| **IP storage** | Pre-sorted, merged, non-adjacent closed intervals (IPv4 and IPv6) |
| **Domain storage** | Front-coded flat table sorted in reversed label order with rank index (ADR-0032) |
| **Zero-mutation load (`[INV-DRB-01]`)** | Decoding performs no interval merging and no pattern normalization |
| **Determinism (`[INV-DRB-02]`)** | Identical canonical rule sets produce byte-for-byte identical `.drb` artifacts; `compile(decompile(drb)) == drb` |

External producers should **not** hand-encode the binary layout. Always produce `.drb` artifacts by emitting CRS v3 `.rules` text and compiling with `daer-drb compile`.

---

## 4. Producer CLI (`daer-drb`) Contract

`daer-drb` exposes four subcommands:

| Command | Purpose | Exit Code |
| :--- | :--- | :--- |
| `daer-drb compile <INPUT> -o <OUTPUT> [--name <NAME>]` | Compiles CRS v3 `.rules` (or `-` for stdin) into DRB v2 `.drb` and prints metadata summary. | `0` on success; non-zero on parse/I/O error. |
| `daer-drb decompile <INPUT> -o <OUTPUT>` | Decodes `.drb` into canonical CRS v3 text (or `-` for stdout). | `0` on success; non-zero on invalid `.drb`/I/O error. |
| `daer-drb inspect <INPUT>` | Verifies magic, version, layout, and SHA-256 checksum; prints `name`, `version`, `v4 intervals`, `v6 intervals`, `domain patterns`, `binary size`, and `sha256`. | `0` if valid; non-zero if corrupted or unsupported. |
| `daer-drb test <INPUT> <TARGET>` (alias: `match`) | Tests whether an IP address or domain matches the `.drb` artifact. | `0` if matched; non-zero if not matched or invalid `.drb`. |

### 4.1 Verification Gate for Custom Rule Pipelines

Any external script or CI pipeline producing `.drb` artifacts should enforce the following gate before publishing:

```bash
set -euo pipefail

# 1. Compile CRS v3 source into DRB v2
daer-drb compile my-rules.rules -o my-rules.drb

# 2. Verify header, layout, and payload SHA-256
daer-drb inspect my-rules.drb

# 3. Prove round-trip determinism: compile(decompile(drb)) == drb
daer-drb decompile my-rules.drb -o /tmp/roundtrip.rules
daer-drb compile /tmp/roundtrip.rules -o /tmp/roundtrip.drb
cmp -s my-rules.drb /tmp/roundtrip.drb

# 4. Assert expected positive and negative matches
daer-drb test my-rules.drb 192.168.1.10
! daer-drb test my-rules.drb 203.0.113.1
```

---

## 5. Drift Prevention

The examples and contract constants in this document are verified automatically by the workspace integration test suite (`tests/integration/drb_workflow.rs`):

- Every `drb-spec: valid` block is parsed, compiled to DRB v2, decompiled, and recompiled to assert byte-for-byte determinism.
- The `drb-spec: canonical-input` / `drb-spec: canonical-output` pair asserts exact canonical rendering after a full DRB compile/decompile round trip.
- Every line in `drb-spec: invalid-lines` and every block in `drb-spec: invalid-document` is asserted to fail `RuleSet::parse`.
- Documented DRB magic, version, header size, and `daer-drb` subcommands are asserted against `daer_routing` constants and the built `daer-drb` binary.
