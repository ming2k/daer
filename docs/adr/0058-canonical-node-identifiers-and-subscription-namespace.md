---
id: ADR-0058
title: "Canonical Unicode-safe kebab-case node IDs and `@<sub_name>:<slug>` subscription namespace"
status: accepted
date: 2026-12-08
scope: [primitives/naming, config/validate, control-plane/subscription, cli/surface]
supersedes: []
superseded_by: []
---

# 0058. Canonical Unicode-safe kebab-case node IDs and `@<sub_name>:<slug>` subscription namespace

- Status: Accepted
- Date: 2026-12-08
- Deciders: daer maintainers
- Related: [ADR-0046](0046-resource-election-model.md), [ADR-0047](0047-runtime-election-control.md),
  [ADR-0057](0057-manual-group-elections-and-cache-fallback.md)

## Context

Subscription nodes were previously named `<sub_name>/<raw_fragment>` (for example,
`superman/Japan VIP 01` or `superman/Website: user.totorofree.com`). In practice this caused four
recurring problems:

1. **Shell friction**: spaces, colons, pipes, and emoji flags forced quoting and escaping in
   `daer elect`, `daer probe`, and shell scripts.
2. **Namespace ambiguity**: hand-written `[[node]]` names and subscription nodes shared the same
   unprefixed space, with `/` acting as an ad-hoc separator rather than a reserved namespace.
3. **Collisions**: external panels routinely emit duplicate or near-duplicate remarks (`US 01` vs
   `US_01`) or empty fragments.
4. **Filter brittleness**: inconsistent casing and punctuation in raw remarks made `name(...)`
   filters fragile.

## Decision

### 1. Single-source canonical naming in `daer-primitives`

Canonical node slugification and subscription namespace formatting/parsing live in Layer 1
(`daer_primitives::node_id`) so `daer-config`, `daer-control`, and `daer-cli` never drift.

### 2. Unicode-safe kebab-case slugification for subscription nodes

Every subscription node remark is normalized deterministically into a shell-safe kebab-case slug:

- ASCII letters are lowercased (`A-Z` -> `a-z`);
- Unicode alphanumeric characters (including CJK, Kana, Hangul) are preserved;
- whitespace, punctuation, symbols, and emojis collapse into a single `-`, with leading and
  trailing `-` stripped;
- an empty slug falls back to `node-<index>` (1-based);
- collisions within the same subscription are disambiguated deterministically in link order by
  appending `-2`, `-3`, ...

### 3. Reserved `@<sub_name>:<slug>` subscription namespace

- Every node produced by `[[subscription]]` is named `@<sub_name>:<slug>` (for example,
  `@superman:japan-vip-01`, `@airport:香港-01-iplc-2x`).
- Hand-written `[[node]].name` and `[[subscription]].name` are validated in `daer-config` to
  forbid whitespace and the reserved namespace characters `@`, `:`, and `/`. A hand-written node
  can therefore never shadow or impersonate a subscription node.

### 4. Ergonomic CLI resolution

- `daer elect <ELECTION> <SELECTOR>` accepts the full canonical ID (`@superman:japan-vip-01`),
  an unambiguous slug without the `@<sub_name>:` prefix (`japan-vip-01`), a unique substring, or
  the 1-based `#` index from `daer elect <ELECTION>`.
- `daer status --nodes --sub <NAME>` and `daer check --nodes --sub <NAME>` match the canonical
  `@<NAME>:` namespace prefix.

## Negative Knowledge & Discarded Alternatives

- **ASCII-only kebab-case**: Rejected. Stripping non-ASCII characters destroys CJK region names
  (`🇭🇰 香港 01` and `🇯🇵 日本 01` would both collapse to `01`), causing unreadable names and
  widespread collisions.
- **Keeping raw fragments as IDs and adding a separate display alias**: Rejected (Occam's razor).
  Maintaining two parallel name spaces complicates `elections.json`, `group` filters, `detour`
  references, and CLI error messages for negligible benefit once Unicode-safe slugs preserve CJK.
- **Forcing strict ASCII kebab-case on existing inline `[[node]].name`**: Rejected as overly
  restrictive for existing inline configs; forbidding whitespace and reserved namespace characters
  (`@`, `:`, `/`) guarantees unambiguous separation while keeping inline configs clean.

## Consequences

- Clean break: subscription node names change from `<sub_name>/<raw>` to `@<sub_name>:<slug>`.
  Existing `default` values or `elections.json` entries referencing the old `<sub_name>/<raw>`
  format fall back cleanly under ADR-0057 (stale cache pruned with warning -> fallback).
- Every node ID across `config.toml`, `elections.json`, `daer elect`, `daer probe`, and
  `daer status` is now whitespace-free, shell-safe, and unambiguously namespaced.
