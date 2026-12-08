---
id: ADR-0057
title: "Manual group elections with configured default, cache fallback, and election-scoped probing"
status: accepted
date: 2026-12-08
scope: [config/model, config/schema, control-plane/elections, cli/surface, outbound/probe]
supersedes: []
superseded_by: []
---

# 0057. Manual group elections with configured default, cache fallback, and election-scoped probing

- Status: Accepted
- Date: 2026-12-08
- Deciders: daer maintainers
- Related: [ADR-0046](0046-resource-election-model.md), [ADR-0047](0047-runtime-election-control.md),
  [ADR-0053](0053-process-scope-and-election-owned-probe.md)

## Context

Under ADR-0046 and ADR-0047, `[[subscription]]` feeds nodes into `[[group]]`, and `[[election]]`
is the routing target. However, `type = "manual"` was previously restricted to a singleton
`node = "..."` input. An operator who wanted a subscription-backed manual selection pool (choose a
node explicitly and never auto-switch) had to declare an automatic policy such as `random` or
`min-moving-avg` and then apply a runtime override.

In addition, operators working with subscriptions needed a direct way to:
- declare a `default` node for a manual group election when no runtime choice has been cached;
- rely on deterministic fallback when a persisted choice disappears after a subscription refresh;
- actively probe all candidates of an election pool using that election's own probe parameters
  before choosing a node with `daer elect`.

## Decision

### 1. `type = "manual"` accepts `group` as well as `node`

A `[[election]]` with `type = "manual"` may name either:
- `node = "<name>"`: a fixed singleton outbound (no runtime switching; `daer elect` rejects
  attempts to switch it to another node); or
- `group = "<name>"`: a multi-candidate manual selection pool that never switches automatically
  and requires no background health probes.

### 2. Optional `default` key (strictly for `manual` + `group`)

`[[election]]` gains an optional `default = "<node>"` field.

- Validation rejects `default` on any non-`manual` election (`random`, `min`, `min-avg10`,
  `min-moving-avg`) and on any `node = "..."` singleton election, preserving Zero Unwired Keys
  (ADR-0006).
- Because a `group` may be populated dynamically by `[[subscription]]`, a `default` name that is
  absent from the resolved candidate pool emits a generation warning and falls back cleanly rather
  than aborting startup.

### 3. Deterministic three-tier selection fallback

For a `manual` + `group` election, effective node resolution follows a strict three-tier chain:

1. **Persisted runtime cache** (`/var/lib/daer/elections.json`, updated by `daer elect`):
   used when the cached node is present in the current candidate pool. If a subscription refresh or
   config reload removes that node, `reconcile_overrides` prunes the stale entry with a warning
   (`election.override.pruned`) and resolution falls through.
2. **Configured `default`**:
   used when present in the current candidate pool. If unset or absent, resolution falls through.
3. **First candidate in the group**:
   the deterministic last-resort candidate when neither cache nor `default` matches.

`daer elect <ELECTION> --reset` clears the persisted cache entry for `<ELECTION>`, restoring
configured behavior (`default` / first candidate for `manual + group`, or the configured automatic
policy for `min*` / `random`).

### 4. Orthogonal CLI verbs and election-scoped active probing

The CLI preserves strict verb separation:

- `daer elect` — inspect elections/candidates and mutate runtime selection (`daer elect`,
  `daer elect <ELECTION>`, `daer elect <ELECTION> <NODE|#>`, `daer elect <ELECTION> --reset`);
- `daer probe election <ELECTION>` — actively probe every candidate in an election's pool using
  that election's configured probe URL and timeout, printing a ranked summary table;
- `daer status` — read-only live runtime snapshot and cached measurements.

## Negative Knowledge & Discarded Alternatives

- **A separate subscription-level node selector**: Rejected. One subscription frequently feeds
  multiple elections (`proxy`, `ai`, `streaming`). Selecting nodes at the subscription layer would
  conflict with ADR-0046 and duplicate state alongside `/var/lib/daer/elections.json`.
- **Forbidding `daer elect` overrides on `min*` / `random` elections**: Rejected. The lowest-latency
  node is not always usable for a specific site (IP blocks, geo-fencing). Keeping temporary pinning
  with `--reset` provides an operational escape hatch without editing `config.toml`.
- **Failing startup when `default` is missing from a subscription group**: Rejected. External
  subscriptions rename or drop nodes without notice; a missing `default` must degrade to the first
  candidate with a visible warning rather than taking the host's network down.

## Consequences

- Operators can model both "manual selection pool with default + persistent cache" and "automatic
  pool with temporary override" cleanly in one unified election model.
- `ElectionIdentity` in `daer-control` exposes `default` alongside `pinned` and `effective`, so
  both human tables and `--json` consumers can distinguish cached choice, configured default, and
  first-candidate fallback.
- `daer probe election <ELECTION>` gives operators a single command to benchmark an election pool
  before pinning a node with `daer elect`.
