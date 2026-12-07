# Configuration Guide

This guide introduces `daer` configuration progressively — from a minimal single file you can run
in minutes, to everyday routing and DNS setups, to advanced protocol layers and multi-file
layouts.

For the exhaustive, field-by-field schema contract, see the
[Configuration Reference](../../reference/configuration.md).

---

## Level 1: Minimal Working Configuration

Start with a single file (`/etc/daer/config.toml`). Every table is optional except `schema`;
unknown keys fail loudly at load time.

```toml
schema = 6
wan-interface = "auto"

[routing]
default = "direct"
```

For a minimal proxy setup (one pool, one election, basic DNS, and common local bypass rules),
copy the repository's starter file `daer.example.toml` (installed to `/etc/daer/example.toml` by
release packages).

Validate without root and without touching host networking:

```bash
daer check -c /etc/daer/config.toml
```

`daer check` runs the exact same loader as `daer run`: it resolves subscriptions and rule sets,
compiles every rule, builds every group and election, and exits with status `78` (`EX_CONFIG`)
on configuration errors.

---

## Level 2: Everyday Setup

Read only the pages you need for your deployment:

| Page | When you need it |
| :--- | :--- |
| [Subscriptions](subscriptions.md) | Pull nodes from a subscription URL with optional offline cache. |
| [Groups and Elections](groups-and-elections.md) | Filter candidate pools and choose automatic latency selection or manual pinning. |
| [Routing](routing.md) | Write `[[routing.rule]]` match expressions, actions, sniffing, and fallback policy. |
| [Rule Sets](rule-sets.md) | Use compiled `.drb` sets (`geosite` / `geoip` / custom lists) locally or over HTTP. |
| [DNS](dns.md) | Configure DoH/DoT/TCP/UDP upstreams, DNS routing, caching, and optional Fake-IP. |
| [File Layout and Includes](file-layout.md) | Split a growing config into `/etc/daer/conf.d/*.toml` modules via `include`. |

---

## Level 3: Protocols, Security, and Host Tuning

Dive in when declaring nodes manually, tuning TLS/REALITY, or operating a gateway:

| Page | What it covers |
| :--- | :--- |
| [Nodes](nodes.md) | Inline `[[node]]` tables, common fields, detour chains, and why `direct` is not a node. |
| [Node Protocols](node-protocols.md) | Complete TOML shapes for VLESS, VMess, Trojan, Shadowsocks, Hysteria 2, AnyTLS, SOCKS5. |
| [TLS and Security](tls-and-security.md) | REALITY, TLS fingerprints, ClientHello fragmentation, certificate pins, `allow-insecure`. |
| [Host and Daemon Settings](host.md) | `wan-interface`, `lan-interface`, timeouts, keepalive, and logging filters. |
| [Complete Examples](examples.md) | End-to-end single-file and modular configurations to copy and adapt. |

---

## Core Design Principles

1. **One concern per table.** Global host settings do not contain rules; rules do not contain
   nodes; nodes do not carry DNS policy.
2. **Types over magic strings.** `wan-interface = "auto"` is a distinct form, not a list element;
   `direct` and `block` are built-in routing actions, not pseudo-nodes.
3. **Orthogonal protocol layers.** `[node.security]`, `[node.transport]`, `[node.tls]`,
   `[node.quic]`, and `[node.obfs]` are separate tables rather than flat flag soup.
4. **Zero unwired keys.** Every accepted key has a live consumer; unknown or obsolete keys are
   rejected at load time.
