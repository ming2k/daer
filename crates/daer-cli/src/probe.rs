// SPDX-License-Identifier: AGPL-3.0-only

//! The `probe` subcommand: online active network diagnostics.
//!
//! Unlike `daer route` (which is offline, static policy evaluation), `daer probe`
//! performs active network I/O to diagnose connectivity issues across layers:
//!
//! 1. DNS Resolution (L3): Can the node's hostname be resolved to an IP?
//! 2. TCP Reachability (L4): Can a TCP handshake succeed with the remote server:port?
//!    (Detects firewall blocks, GFW SYN drops, or dead server ports).
//! 3. Protocol Handshake (L7): Can the proxy protocol (VLESS/SS/Trojan/etc.) authenticate?
//!    (Detects bad credentials, UUID mismatch, REALITY public key errors, TLS handshake failures).
//! 4. End-to-End Internet Access: Can an HTTP request pass through the proxy tunnel?
//!    (Detects proxy relay blockage or upstream ISP drops).
//!
//! # Shape
//!
//! A probe **measures** ([`probe_one`]) and returns a [`NodeReport`]; printing is
//! [`NodeReport::render`]. Keeping the two apart is what lets a whole pool be probed
//! concurrently and still reported in configuration order: forty nodes that answered out of
//! order would otherwise print a report whose ordering depends on the network.
//!
//! # Why phases 1 and 2 use netune with an unmarked socket
//!
//! Phase 1 resolves the node's own hostname and phase 2 performs a bare TCP handshake. Both
//! deliberately use netune's `SystemResolver` and `TcpConnector` with a default
//! `SocketConfig`, not daer's daemon mark or policy: the question is whether the node's
//! address is reachable *outside* daer's policy stack. Using the same connector implementation
//! keeps DNS, socket options and error classification on one seam without applying daer's
//! routing policy. Phases 3 and 4 use netune through `daer-outbound`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::bail;
use daer_config::NodeEndpoint;
use daer_outbound::{DialerOptions, NodeDialer, NodeGraph};
use daer_routing::outbound_name;
use netune::{
    Connector, DnsResolver, SocketConfig, StaticResolver, SystemResolver, Target, TcpConnector,
    TraceCollector,
};

use crate::table::{Align, Style, Table, format_subscription_meta};

/// Formats a host for a netune resolver. IPv6 literals are bracketed before the port is
/// appended; `daer-config` stores them without brackets.
fn resolver_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// Formats an authority for `Target::plain`, bracketing IPv6 literals.
fn authority(host: &str, port: u16) -> String {
    format!("{}:{port}", resolver_host(host))
}

/// Maximum concurrent node probes in batch mode (`--all`, `--sub`, `--file`, `probe election`).
///
/// Bounding concurrency prevents FD exhaustion and SYN-flood throttling on large 200+ node
/// subscriptions while keeping typical 30–50 node pools within one or two timeout windows.
const MAX_CONCURRENT_PROBES: usize = 32;

/// Loads and resolves a configuration file using `so_mark` when the process has `CAP_NET_ADMIN`,
/// so `sudo daer probe` bypasses a running local daemon for subscription/rule-set fetches too.
async fn load_resolved_for_probe(
    config_path: &std::path::Path,
) -> anyhow::Result<daer_control::Resolved> {
    let mut socket_cfg = SocketConfig::default();
    if let Some(mark) = detect_so_mark() {
        socket_cfg = socket_cfg.with_mark(mark);
    }
    daer_control::load_resolved_with_socket_config(
        config_path,
        daer_control::subscription::DEFAULT_TIMEOUT,
        socket_cfg,
    )
    .await
}

/// Converts a decoded subscription body into normalized `Node`s using the exact same
/// `#fragment` -> `percent_decode` -> `SlugDeduplicator` contract as `daer-control`.
fn decode_subscription_nodes(
    decoded: &daer_outbound::subscription::Decoded,
    source_label: &str,
) -> Vec<daer_config::Node> {
    let mut nodes = Vec::new();
    let mut dedup = daer_primitives::node_id::SlugDeduplicator::new();
    for (index, raw_link) in decoded.links.iter().enumerate() {
        let link = daer_outbound::subscription::normalize_link(raw_link);
        let raw_fragment = link
            .split_once('#')
            .map(|(_, frag)| daer_primitives::encoding::percent_decode(frag))
            .unwrap_or_default();
        match daer_config::Node::from_link(&link) {
            Ok(mut node) => {
                if !matches!(node.endpoint, NodeEndpoint::Unsupported { .. }) {
                    let slug = dedup.next_slug(&raw_fragment, index);
                    node.name = Some(slug);
                }
                nodes.push(node);
            }
            // Never echo the raw link: it carries credentials in its userinfo.
            Err(error) => {
                eprintln!("{source_label}: skipping a link this build cannot parse: {error}")
            }
        }
    }
    for rejected in &decoded.rejected {
        eprintln!("{source_label}: skipping unrecognized line: {rejected}");
    }
    nodes
}

/// The URL an end-to-end probe asks for when `--url` is not given.
///
/// `generate_204` answers `204 No Content` with an empty body, so the probe's cost is one
/// round trip and the tunnel is proven without transferring a page.
const DEFAULT_PROBE_URL: &str = "http://cp.cloudflare.com/generate_204";

#[derive(Debug, Clone)]
pub struct ProbeNodeOptions {
    pub node: String,
    pub all: bool,
    /// A subscription file to probe: node links one per line, a base64 body, or SIP008 JSON.
    pub file: Option<std::path::PathBuf>,
    /// A subscription name (from config) or direct subscription URL (`http://`/`https://`).
    pub sub: Option<String>,
    pub config: Option<std::path::PathBuf>,
    pub timeout: Duration,
    pub url: Option<String>,
    /// List nodes without probing connectivity.
    pub list: bool,
    /// Sort batch probe results by latency (fastest operational first).
    pub sort: bool,
    /// Show detailed multi-phase trace for every node in batch mode.
    pub verbose: bool,
    /// Print structured JSON output.
    pub json: bool,
}

#[derive(Debug, Clone)]
pub struct ProbeElectionOptions {
    pub election: String,
    pub config: Option<std::path::PathBuf>,
    pub timeout: Option<Duration>,
    pub url: Option<String>,
    pub list: bool,
    pub sort: bool,
    pub verbose: bool,
    pub json: bool,
}

#[derive(Debug, Clone)]
pub struct ProbeUrlOptions {
    pub url: String,
    pub config: Option<std::path::PathBuf>,
    pub timeout: Duration,
    pub node: Option<String>,
}

/// Where a probe stopped.
///
/// One variant per phase, because "which phase failed" *is* the diagnosis: a TCP timeout is a
/// firewall, a handshake failure is a credential, and an end-to-end failure is a node that
/// authenticates but cannot reach the internet. Collapsing them into one message throws away
/// the only thing this command knows that the operator does not.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Failure {
    /// This build cannot speak the node's protocol at all.
    Unsupported(String),
    /// Phase 1: the node's hostname did not resolve.
    Dns(String),
    /// Phase 2: the node's address did not accept a TCP connection.
    Tcp(String),
    /// Phase 3: the protocol did not authenticate.
    Handshake(String),
    /// Phase 4: the tunnel carried nothing back.
    EndToEnd(String),
}

impl Failure {
    /// The operator-facing sentence explaining what to check.
    fn verdict(&self) -> &'static str {
        match self {
            Self::Unsupported(_) => {
                "this build has no client for that protocol; the node cannot be probed from here"
            }
            Self::Dns(_) => {
                "the node's hostname does not resolve; check the address or the local resolver"
            }
            Self::Tcp(_) => {
                "the server port is unreachable; the IP/port may be firewall-blocked, \
                 GFW-dropped, or the service may be offline"
            }
            Self::Handshake(_) => {
                "the protocol did not authenticate; check the UUID, password, TLS SNI, or \
                 REALITY key"
            }
            Self::EndToEnd(_) => {
                "the tunnel authenticated but carried no reply; the node cannot reach the \
                 probe URL"
            }
        }
    }

    /// The phase name, for the summary line.
    const fn phase(&self) -> &'static str {
        match self {
            Self::Unsupported(_) => "unsupported",
            Self::Dns(_) => "dns",
            Self::Tcp(_) => "tcp",
            Self::Handshake(_) => "handshake",
            Self::EndToEnd(_) => "end-to-end",
        }
    }
}

/// What one probe found, ready to print.
#[derive(Debug, Clone)]
struct NodeReport {
    label: String,
    protocol: String,
    /// `Some` once the endpoint was read; a `direct` node has none.
    endpoint: Option<String>,
    dns_ms: Option<u128>,
    tcp_ms: Option<u128>,
    handshake_ms: Option<u128>,
    e2e_ms: Option<u128>,
    /// The timings collected so far, in phase order.
    trace: Vec<String>,
    outcome: Result<(), Failure>,
}

impl NodeReport {
    /// Prints the detailed multi-phase report, and returns the failure when there was one.
    fn render(&self) -> Result<(), Failure> {
        let style = Style::detect();
        println!(
            "{} {} {}",
            style.bold("probing node:"),
            style.bold_cyan(&self.label),
            style.dim(&format!("[{}]", self.protocol))
        );
        if let Some(endpoint) = &self.endpoint {
            println!("  remote endpoint : {endpoint}");
        }
        for line in &self.trace {
            println!("{line}");
        }
        match &self.outcome {
            Ok(()) => Ok(()),
            Err(failure) => {
                println!("  verdict         : {}", style.red(failure.verdict()));
                Err(failure.clone())
            }
        }
    }

    fn to_json(&self) -> serde_json::Value {
        let (ok, phase, error) = match &self.outcome {
            Ok(()) => (true, None, None),
            Err(failure) => (false, Some(failure.phase()), Some(describe(failure))),
        };
        serde_json::json!({
            "node": self.label,
            "protocol": self.protocol,
            "endpoint": self.endpoint,
            "ok": ok,
            "dns_ms": self.dns_ms,
            "tcp_ms": self.tcp_ms,
            "handshake_ms": self.handshake_ms,
            "e2e_ms": self.e2e_ms,
            "failure_phase": phase,
            "error": error,
        })
    }
}

/// Checks whether this process has `CAP_NET_ADMIN` to apply `daer`'s `SO_MARK`,
/// which lets probe traffic bypass a running local `daer` transparent proxy.
fn detect_so_mark() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        const CAP_NET_ADMIN_BIT: u32 = 12;
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let cap_eff_hex = status
            .lines()
            .find_map(|line| line.strip_prefix("CapEff:"))?
            .trim();
        let cap_eff = u64::from_str_radix(cap_eff_hex, 16).ok()?;
        if (cap_eff & (1u64 << CAP_NET_ADMIN_BIT)) != 0 {
            Some(daer_primitives::consts::DEFAULT_SOCKET_MARK)
        } else {
            None
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Returns true if a local `daer` daemon control socket appears to exist.
fn local_daemon_running() -> bool {
    match std::fs::symlink_metadata(crate::status::SOCKET_PATH) {
        Ok(_) => true,
        Err(err) => err.kind() == std::io::ErrorKind::PermissionDenied,
    }
}

/// Prints a concise hint if probing without `SO_MARK` while a local `daer` daemon is active.
fn maybe_warn_local_daemon(so_mark: Option<u32>, json: bool) {
    if so_mark.is_none() && !json && local_daemon_running() {
        let style = Style::detect();
        eprintln!(
            "{} daer daemon appears to be running ({}); without CAP_NET_ADMIN (e.g. sudo), \
             probe traffic may be intercepted by the local transparent proxy",
            style.yellow("note:"),
            crate::status::SOCKET_PATH
        );
    }
}

/// Refuses a request that names more than one source of nodes.
///
/// `--file sub.txt lisa-us`, `--all --file sub.txt`, `--sub foo --all` and `lisa-us --all`
/// all have a defensible reading, and each reading is *different*. Silently honouring one
/// makes the other argument a no-op the operator believed had taken effect.
fn one_source_at_a_time(options: &ProbeNodeOptions) -> anyhow::Result<()> {
    let positional = !options.node.is_empty();
    let named = [
        positional,
        options.all,
        options.file.is_some(),
        options.sub.is_some(),
    ]
    .into_iter()
    .filter(|chosen| *chosen)
    .count();
    if named <= 1 {
        return Ok(());
    }
    let mut chosen = Vec::new();
    if positional {
        chosen.push(format!("NODE {:?}", options.node));
    }
    if options.all {
        chosen.push("--all".to_owned());
    }
    if options.file.is_some() {
        chosen.push("--file".to_owned());
    }
    if options.sub.is_some() {
        chosen.push("--sub".to_owned());
    }
    anyhow::bail!(
        "{} of these name nodes at once: {}. Pick one: NODE for one node, --all for the \
         configuration's nodes, --sub for a subscription name/URL, --file for a subscription file",
        chosen.len(),
        chosen.join(", ")
    )
}

/// The label of a `direct` / `direct://…` diagnostic request.
///
/// `direct` is a routing verdict, not a configuration node. The probe still accepts the
/// conventional link spelling because "is the local path healthy?" is a useful question, but
/// it never reaches `NodeEndpoint` and never enters the node pool.
fn direct_link_label(value: &str) -> Option<String> {
    if value == outbound_name::DIRECT {
        return Some(outbound_name::DIRECT.to_owned());
    }
    let rest = value.strip_prefix("direct://")?;
    let label = rest
        .split_once('#')
        .map(|(_, fragment)| fragment)
        .filter(|fragment| !fragment.is_empty())
        .unwrap_or(outbound_name::DIRECT);
    Some(label.to_owned())
}

pub async fn probe_node(options: ProbeNodeOptions) -> anyhow::Result<()> {
    one_source_at_a_time(&options)?;

    if let Some(sub) = options.sub.clone() {
        return probe_sub(&sub, &options).await;
    }

    if let Some(file) = options.file.clone() {
        return probe_file(&file, &options).await;
    }

    if options.all || (options.list && options.node.is_empty()) {
        let config_path = crate::resolve_config(options.config.clone()).map_err(|e| {
            anyhow::anyhow!(
                "cannot find configuration file: {e}; specify -c/--config or pass a node URI link or --sub <URL>"
            )
        })?;
        let resolved = load_resolved_for_probe(&config_path).await?;
        if resolved.config.node.is_empty() {
            println!(
                "{}: no nodes declared in configuration",
                config_path.display()
            );
            return Ok(());
        }
        if options.list {
            return render_node_list(
                &resolved.config.node,
                &config_path.display().to_string(),
                None,
                options.json,
            );
        }
        let pool = ProbePool {
            nodes: Arc::new(resolved.config.node.clone()),
        };
        probe_pool(
            &resolved.config.node,
            &options,
            &format!("{} (--all)", config_path.display()),
            Some(pool),
            None,
        )
        .await
    } else if options.node.is_empty() {
        let config_path = crate::resolve_config(options.config.clone()).map_err(|e| {
            anyhow::anyhow!(
                "cannot find configuration file: {e}; specify -c/--config, --sub <URL>, or a node URI link"
            )
        })?;
        let resolved = load_resolved_for_probe(&config_path).await?;
        if resolved.config.node.is_empty() {
            println!(
                "{}: no nodes declared in configuration",
                config_path.display()
            );
            return Ok(());
        }
        render_node_list(
            &resolved.config.node,
            &config_path.display().to_string(),
            None,
            options.json,
        )?;
        if !options.json {
            println!(
                "Hint: run `daer probe node <NAME> -c {}` or add `--all` / `--sub <NAME>` to probe.",
                config_path.display()
            );
        }
        Ok(())
    } else if let Some(label) = direct_link_label(&options.node) {
        let report = NodeReport {
            label,
            protocol: "direct".to_owned(),
            endpoint: None,
            dns_ms: None,
            tcp_ms: None,
            handshake_ms: None,
            e2e_ms: None,
            trace: vec![
                "  endpoint        : local direct interface".to_owned(),
                "  verdict         : ok (direct outbound requires no remote server probe)"
                    .to_owned(),
            ],
            outcome: Ok(()),
        };
        if options.json {
            println!("{}", serde_json::to_string_pretty(&report.to_json())?);
            return Ok(());
        }
        report
            .render()
            .map_err(|failure| anyhow::anyhow!("{failure:?}"))
    } else {
        let (node, index, pool) = resolve_node(&options).await?;
        if options.list {
            return render_node_list(&[node], "node", None, options.json);
        }
        let so_mark = detect_so_mark();
        maybe_warn_local_daemon(so_mark, options.json);
        let report = probe_one(node, index, options.clone(), pool, so_mark).await;
        if options.json {
            println!("{}", serde_json::to_string_pretty(&report.to_json())?);
            return match report.outcome {
                Ok(()) => Ok(()),
                Err(failure) => bail!("{} probe failed: {}", failure.phase(), describe(&failure)),
            };
        }
        report.render().map_err(|failure| {
            anyhow::anyhow!("{} probe failed: {}", failure.phase(), describe(&failure))
        })
    }
}

/// Finds the node `options.node` names: a link, or a name in the configuration.
async fn resolve_node(
    options: &ProbeNodeOptions,
) -> anyhow::Result<(daer_config::Node, Option<usize>, Option<ProbePool>)> {
    if options.node.contains("://") {
        return daer_config::Node::from_link(&options.node)
            .map(|node| (node, None, None))
            .map_err(|e| anyhow::anyhow!("invalid node link {:?}: {e}", options.node));
    }
    let config_path = crate::resolve_config(options.config.clone()).map_err(|e| {
        anyhow::anyhow!(
            "cannot find configuration file: {e}; specify -c/--config or pass a node URI link directly (e.g. vless://...)"
        )
    })?;
    let resolved = load_resolved_for_probe(&config_path).await?;
    let labels: Vec<String> = resolved.config.node.iter().map(|n| n.label()).collect();
    let index = match daer_primitives::node_id::resolve_selector(&options.node, &labels, false) {
        Ok(idx) => idx,
        Err(daer_primitives::node_id::SelectorError::Ambiguous(matches)) => {
            let preview: Vec<&str> = matches.iter().take(8).map(String::as_str).collect();
            bail!(
                "node selector {:?} is ambiguous ({} matches): {}",
                options.node,
                matches.len(),
                preview.join(", ")
            );
        }
        Err(daer_primitives::node_id::SelectorError::NotFound) => {
            bail!(
                "node {:?} not found in {}; available nodes: {}",
                options.node,
                config_path.display(),
                if labels.is_empty() {
                    "<none>".to_string()
                } else {
                    labels.join(", ")
                }
            );
        }
    };
    let pool = ProbePool {
        nodes: Arc::new(resolved.config.node.clone()),
    };
    Ok((resolved.config.node[index].clone(), Some(index), Some(pool)))
}

fn describe(failure: &Failure) -> &str {
    match failure {
        Failure::Unsupported(detail)
        | Failure::Dns(detail)
        | Failure::Tcp(detail)
        | Failure::Handshake(detail)
        | Failure::EndToEnd(detail) => detail,
    }
}

/// The `[protocol]` label a report prints.
fn protocol_name(node: &daer_config::Node) -> &str {
    match &node.endpoint {
        NodeEndpoint::Socks5(_) => "socks5",
        NodeEndpoint::Http(_) => "http",
        NodeEndpoint::Shadowsocks(_) => "shadowsocks",
        NodeEndpoint::Trojan(_) => "trojan",
        NodeEndpoint::AnyTls(_) => "anytls",
        NodeEndpoint::Hysteria2(_) => "hysteria2",
        NodeEndpoint::Vless(_) => "vless",
        NodeEndpoint::Vmess(_) => "vmess",
        NodeEndpoint::Unsupported { scheme, .. } => scheme.as_str(),
    }
}

/// A concise security summary for `--list` output.
fn security_summary(node: &daer_config::Node) -> String {
    match &node.endpoint {
        NodeEndpoint::Vless(v) => match &v.security {
            daer_config::SecurityConfig::None {} => "plaintext".to_owned(),
            daer_config::SecurityConfig::Tls(t) => format!(
                "tls{}",
                t.sni
                    .as_deref()
                    .map(|s| format!(" ({s})"))
                    .unwrap_or_default()
            ),
            daer_config::SecurityConfig::Reality(r) => format!("reality ({})", r.sni),
        },
        NodeEndpoint::Vmess(v) => match &v.security {
            daer_config::SecurityConfig::None {} => "aead".to_owned(),
            daer_config::SecurityConfig::Tls(t) => format!(
                "tls{}",
                t.sni
                    .as_deref()
                    .map(|s| format!(" ({s})"))
                    .unwrap_or_default()
            ),
            daer_config::SecurityConfig::Reality(r) => format!("reality ({})", r.sni),
        },
        NodeEndpoint::Shadowsocks(s) => s.method.to_string(),
        NodeEndpoint::Trojan(t) => format!(
            "tls{}",
            t.tls
                .sni
                .as_deref()
                .map(|s| format!(" ({s})"))
                .unwrap_or_default()
        ),
        NodeEndpoint::AnyTls(a) => format!(
            "tls{}",
            a.tls
                .sni
                .as_deref()
                .map(|s| format!(" ({s})"))
                .unwrap_or_default()
        ),
        NodeEndpoint::Hysteria2(h) => {
            let sni = h
                .tls
                .sni
                .as_deref()
                .map(|s| format!(" ({s})"))
                .unwrap_or_default();
            if h.ports.ranges.len() > 1 || h.ports.ranges.first().is_some_and(|(lo, hi)| lo != hi) {
                format!("quic+tls{sni} [hop]")
            } else {
                format!("quic+tls{sni}")
            }
        }
        NodeEndpoint::Socks5(_) | NodeEndpoint::Http(_) => "plaintext".to_owned(),
        NodeEndpoint::Unsupported { .. } => "unsupported".to_owned(),
    }
}

fn node_endpoint_str(node: &daer_config::Node) -> String {
    match &node.endpoint {
        NodeEndpoint::Socks5(e) => format!("{}:{}", e.server, e.port),
        NodeEndpoint::Http(e) => format!("{}:{}", e.server, e.port),
        NodeEndpoint::Shadowsocks(e) => format!("{}:{}", e.server, e.port),
        NodeEndpoint::Trojan(e) => format!("{}:{}", e.server, e.port),
        NodeEndpoint::AnyTls(e) => format!("{}:{}", e.server, e.port),
        NodeEndpoint::Hysteria2(e) => {
            if let Some(&(lo, hi)) = e.ports.ranges.first()
                && lo != hi
            {
                format!("{}:{lo}-{hi}", e.server)
            } else {
                format!("{}:{}", e.server, e.port())
            }
        }
        NodeEndpoint::Vless(e) => format!("{}:{}", e.server, e.port),
        NodeEndpoint::Vmess(e) => format!("{}:{}", e.server, e.port),
        NodeEndpoint::Unsupported { .. } => "-".to_owned(),
    }
}

/// Prints a formatted node catalog without running active network probes.
fn render_node_list(
    nodes: &[daer_config::Node],
    source: &str,
    meta: Option<&daer_outbound::subscription::SubscriptionMetadata>,
    json: bool,
) -> anyhow::Result<()> {
    if json {
        let items: Vec<serde_json::Value> = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| {
                serde_json::json!({
                    "index": i + 1,
                    "node": n.label(),
                    "subscription": n.subscription,
                    "protocol": protocol_name(n),
                    "endpoint": node_endpoint_str(n),
                    "security": security_summary(n),
                })
            })
            .collect();
        let report = serde_json::json!({
            "schema": 1,
            "kind": "node_list",
            "source": source,
            "count": nodes.len(),
            "nodes": items,
        });
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    let style = Style::detect();
    println!(
        "{} {}",
        style.bold(source),
        style.dim(&format!("({} node(s))", nodes.len()))
    );
    if let Some(summary) = meta.and_then(format_subscription_meta) {
        println!("  {}", style.cyan(&summary));
    }
    println!();

    let mut table = Table::new(["#", "NODE", "PROTO", "ENDPOINT", "SECURITY"]).with_align([
        Align::Right,
        Align::Left,
        Align::Left,
        Align::Left,
        Align::Left,
    ]);
    for (idx, node) in nodes.iter().enumerate() {
        table.push_row([
            (idx + 1).to_string(),
            node.label(),
            protocol_name(node).to_owned(),
            node_endpoint_str(node),
            security_summary(node),
        ]);
    }
    print!("{}", table.render(style));
    Ok(())
}

/// Probes one node. Measures only; [`NodeReport::render`] prints.
async fn probe_one(
    node: daer_config::Node,
    index: Option<usize>,
    options: ProbeNodeOptions,
    pool: Option<ProbePool>,
    so_mark: Option<u32>,
) -> NodeReport {
    let protocol = protocol_name(&node).to_owned();
    let is_udp_only = matches!(node.endpoint, NodeEndpoint::Hysteria2(_));
    let mut report = NodeReport {
        label: node.label(),
        protocol,
        endpoint: None,
        dns_ms: None,
        tcp_ms: None,
        handshake_ms: None,
        e2e_ms: None,
        trace: Vec::new(),
        outcome: Ok(()),
    };

    let (server, port) = match &node.endpoint {
        NodeEndpoint::Socks5(e) => (e.server.as_str(), e.port),
        NodeEndpoint::Http(e) => (e.server.as_str(), e.port),
        NodeEndpoint::Shadowsocks(e) => (e.server.as_str(), e.port),
        NodeEndpoint::Trojan(e) => (e.server.as_str(), e.port),
        NodeEndpoint::AnyTls(e) => (e.server.as_str(), e.port),
        NodeEndpoint::Hysteria2(e) => (e.server.as_str(), e.port()),
        NodeEndpoint::Vless(e) => (e.server.as_str(), e.port),
        NodeEndpoint::Vmess(e) => (e.server.as_str(), e.port),
        NodeEndpoint::Unsupported { scheme, .. } => {
            report.outcome = Err(Failure::Unsupported(format!(
                "unsupported protocol {scheme:?}"
            )));
            return report;
        }
    };
    report.endpoint = (!server.is_empty()).then(|| node_endpoint_str(&node));

    // Target authority for end-to-end probing
    let probe_url_str = options.url.as_deref().unwrap_or(DEFAULT_PROBE_URL);
    let check_url = match daer_outbound::CheckUrl::parse(probe_url_str) {
        Ok(url) => url,
        Err(error) => {
            report.outcome = Err(Failure::EndToEnd(format!(
                "invalid probe URL {probe_url_str:?}: {error}"
            )));
            return report;
        }
    };
    let probe_authority = format!("{}:{}", check_url.host(), check_url.port());

    let detoured = node.detour.is_some();
    if detoured && pool.is_none() {
        report.outcome = Err(Failure::Unsupported(
            "this node declares a detour, but the probe has no node pool to resolve it; \
             probe it from its configuration file"
                .to_owned(),
        ));
        return report;
    }
    if detoured {
        report.trace.push(format!(
            "  server reach    : through detour {:?}",
            node.detour.as_deref().unwrap_or_default()
        ));
    }

    // Phase 1: DNS Resolution
    if !detoured {
        let dns_start = Instant::now();
        let server_clean = server.trim_matches(|c| c == '[' || c == ']');
        let resolver_name = resolver_host(server_clean);
        let addrs: Vec<SocketAddr> = match tokio::time::timeout(
            options.timeout,
            SystemResolver.resolve(&resolver_name, port),
        )
        .await
        {
            Ok(Ok(addrs)) => addrs,
            Ok(Err(error)) => {
                report
                    .trace
                    .push(format!("  dns resolution  : failed ({error})"));
                report.outcome = Err(Failure::Dns(format!(
                    "DNS resolution failed for server '{server}': {error}"
                )));
                return report;
            }
            Err(_) => {
                report.trace.push(format!(
                    "  dns resolution  : timed out after {}s",
                    options.timeout.as_secs()
                ));
                report.outcome = Err(Failure::Dns(format!(
                    "DNS resolution for server '{server}' timed out"
                )));
                return report;
            }
        };
        if addrs.is_empty() {
            report
                .trace
                .push("  dns resolution  : no IP addresses returned".to_owned());
            report.outcome = Err(Failure::Dns(format!(
                "DNS returned no address for '{server}'"
            )));
            return report;
        }
        let dns_ms = dns_start.elapsed().as_millis();
        report.dns_ms = Some(dns_ms);
        let target_addr = addrs[0];
        report.trace.push(format!(
            "  dns resolution  : ok ({target_addr}) in {dns_ms}ms"
        ));

        // Phase 2: L3/L4 TCP Reachability. Skipped for UDP-only protocols (Hysteria2/QUIC),
        // because a UDP-only server does not need to accept TCP on its QUIC port.
        if is_udp_only {
            report
                .trace
                .push("  tcp connect     : skipped (udp/quic protocol)".to_owned());
        } else {
            let resolver = StaticResolver::new().with_host(&resolver_name, target_addr.ip());
            let mut socket_cfg = SocketConfig::default();
            if let Some(mark) = so_mark {
                socket_cfg = socket_cfg.with_mark(mark);
            }
            let connector = TcpConnector::with_resolver(Arc::new(resolver))
                .with_socket_config(socket_cfg)
                .with_connect_timeout(None);
            let target = Target::plain(authority(server_clean, port));
            let tcp_start = Instant::now();
            match tokio::time::timeout(
                options.timeout,
                connector.connect(&target, &TraceCollector::disabled()),
            )
            .await
            {
                Ok(Ok(stream)) => {
                    let tcp_ms = tcp_start.elapsed().as_millis();
                    report.tcp_ms = Some(tcp_ms);
                    drop(stream);
                    report.trace.push(format!(
                        "  tcp connect     : ok in {tcp_ms}ms (L3/L4 reachable)"
                    ));
                }
                Ok(Err(error)) => {
                    report
                        .trace
                        .push(format!("  tcp connect     : failed ({error})"));
                    report.outcome = Err(Failure::Tcp(format!(
                        "TCP connect to {target_addr} failed: {error}"
                    )));
                    return report;
                }
                Err(_) => {
                    report.trace.push(format!(
                        "  tcp connect     : timed out after {}s",
                        options.timeout.as_secs()
                    ));
                    report.outcome = Err(Failure::Tcp(format!(
                        "TCP connect to {target_addr} timed out"
                    )));
                    return report;
                }
            }
        }
    }

    // Phase 3: L7 Protocol Handshake
    let dialer_opts = DialerOptions::new(so_mark, options.timeout);
    let dialer = match pool {
        Some(pool) => {
            let mut graph = match NodeGraph::new(&pool.nodes, dialer_opts) {
                Ok(graph) => graph,
                Err(error) => {
                    report.outcome = Err(Failure::Unsupported(format!(
                        "failed to resolve the detour graph: {error}"
                    )));
                    return report;
                }
            };
            match graph.build(index.expect("a configuration probe carries its node index")) {
                Ok(dialer) => dialer,
                Err(error) => {
                    report.outcome = Err(Failure::Unsupported(format!(
                        "failed to construct node dialer: {error}"
                    )));
                    return report;
                }
            }
        }
        None => match NodeDialer::from_node(&node, dialer_opts) {
            Ok(dialer) => Arc::new(dialer),
            Err(error) => {
                report.outcome = Err(Failure::Unsupported(format!(
                    "failed to construct node dialer: {error}"
                )));
                return report;
            }
        },
    };

    let handshake_start = Instant::now();
    let stream = match tokio::time::timeout(options.timeout, dialer.connect(&probe_authority)).await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(first_error)) => {
            // A single attempt against a node that is far away and on a lossy path fails
            // perhaps half the time — measured identically through `xray` at the same moment —
            // so reporting the first reset as "the node is broken" is a lie about the node.
            // The retry does not blur a bad credential: a REALITY `pbk` mismatch forwards the
            // flow and fails with `the peer is not the REALITY node` on every attempt.
            tokio::time::sleep(Duration::from_millis(300)).await;
            match tokio::time::timeout(options.timeout, dialer.connect(&probe_authority)).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(_)) => {
                    report
                        .trace
                        .push(format!("  handshake       : failed ({first_error})"));
                    report.outcome = Err(Failure::Handshake(format!(
                        "protocol handshake failed: {first_error}"
                    )));
                    return report;
                }
                Err(_) => {
                    report.trace.push(format!(
                        "  handshake       : timed out after {}s",
                        options.timeout.as_secs()
                    ));
                    report.outcome = Err(Failure::Handshake(
                        "protocol handshake timed out on the retry".to_owned(),
                    ));
                    return report;
                }
            }
        }
        Err(_) => {
            report.trace.push(format!(
                "  handshake       : timed out after {}s",
                options.timeout.as_secs()
            ));
            report.outcome = Err(Failure::Handshake(
                "protocol handshake timed out (the server accepted TCP but did not finish the \
                 handshake)"
                    .to_owned(),
            ));
            return report;
        }
    };
    let handshake_ms = handshake_start.elapsed().as_millis();
    report.handshake_ms = Some(handshake_ms);
    report.trace.push(format!(
        "  handshake       : ok in {handshake_ms}ms (protocol authenticated)"
    ));

    // Phase 4: End-to-end HTTP(S) Probe
    //
    // Through netune's HTTP client, not a hand-written `GET` line. The hand-written version was
    // only ever correct for `http://`: an `https://` probe wrote cleartext into port 443, the peer
    // (correctly) reset, and the probe blamed the node. `check_through` hands the established
    // tunnel to the same client the health checker uses, so TLS for an `https://` URL is
    // negotiated *inside* the tunnel, which is what a TLS probe means.
    let checker = daer_outbound::HttpChecker::new(daer_outbound::HttpMethod::Get, options.timeout);
    let e2e_start = Instant::now();
    match checker.check_through(stream, &check_url).await {
        Ok(_) => {
            let e2e_ms = e2e_start.elapsed().as_millis();
            report.e2e_ms = Some(e2e_ms);
            report.trace.push(format!(
                "  e2e probe       : ok in {e2e_ms}ms [{} {}]",
                match check_url.scheme() {
                    daer_outbound::Scheme::Http => "http",
                    daer_outbound::Scheme::Https => "https",
                },
                check_url.host_header()
            ));
            report
                .trace
                .push("  verdict         : node is fully operational".to_owned());
        }
        Err(error) => {
            match &error {
                daer_outbound::CheckError::Timeout => report.trace.push(format!(
                    "  e2e probe       : timed out after {}s",
                    options.timeout.as_secs()
                )),
                other => report
                    .trace
                    .push(format!("  e2e probe       : failed ({other})")),
            }
            report.outcome = Err(Failure::EndToEnd(format!("e2e HTTP probe failed: {error}")));
        }
    }
    report
}

/// Probes `nodes` concurrently and reports them in the order given.
///
/// Concurrency is not an optimisation here, it is the same model the daemon uses: the health
/// scheduler drives every node's probe as one set (`daer_control::health::probe_all`), so a
/// pool of forty costs one probe timeout rather than forty. A `--file` that took forty
/// timeouts would make the command unusable on exactly the pool size it exists for.
///
/// The *report* stays serial in configuration order: the point of the output is which node is
/// which, and ordering by who answered first destroys that.
#[derive(Debug, Clone)]
struct ProbePool {
    nodes: Arc<Vec<daer_config::Node>>,
}

fn concise_error(failure: &Failure) -> String {
    let raw = describe(failure);
    let first_sentence = raw.split(". ").next().unwrap_or(raw);
    let trimmed = first_sentence
        .strip_prefix("tls dial failed (daer.relay.dial_tls): ")
        .or_else(|| {
            first_sentence.strip_prefix("handshake dial failed (daer.relay.dial_handshake): ")
        })
        .or_else(|| first_sentence.strip_prefix("protocol handshake failed: "))
        .unwrap_or(first_sentence);
    const MAX: usize = 60;
    if trimmed.chars().count() > MAX {
        let short: String = trimmed.chars().take(MAX - 1).collect();
        format!("{short}…")
    } else {
        trimmed.to_owned()
    }
}

fn fmt_ms(ms: Option<u128>) -> String {
    ms.map_or_else(|| "-".to_owned(), |v| format!("{v}ms"))
}

async fn probe_pool(
    nodes: &[daer_config::Node],
    options: &ProbeNodeOptions,
    source: &str,
    pool: Option<ProbePool>,
    pool_indices: Option<&[usize]>,
) -> anyhow::Result<()> {
    let so_mark = detect_so_mark();
    maybe_warn_local_daemon(so_mark, options.json);

    let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_PROBES));
    let mut tasks = tokio::task::JoinSet::new();
    for (index, node) in nodes.iter().enumerate() {
        let node = node.clone();
        let options = options.clone();
        let pool = pool.clone();
        let pool_index = pool_indices.map_or(index, |indices| indices[index]);
        let semaphore = Arc::clone(&semaphore);
        tasks.spawn(async move {
            let _permit = semaphore
                .acquire_owned()
                .await
                .expect("probe concurrency semaphore is never closed");
            (
                index,
                probe_one(node, Some(pool_index), options, pool, so_mark).await,
            )
        });
    }

    // `JoinSet` yields in completion order; each task carries its index so the report can be
    // printed in configuration order regardless of who answered first.
    let mut reports: Vec<Option<NodeReport>> = (0..nodes.len()).map(|_| None).collect();
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((index, report)) => reports[index] = Some(report),
            Err(error) => {
                return Err(anyhow::anyhow!(
                    "a probe task failed to run for {source}: {error}"
                ));
            }
        }
    }

    let mut ordered: Vec<NodeReport> = reports.into_iter().flatten().collect();
    if options.sort {
        ordered.sort_by_key(|r| match &r.outcome {
            Ok(()) => (0u8, r.e2e_ms.unwrap_or(u128::MAX)),
            Err(_) => (1u8, u128::MAX),
        });
    }

    let operational = ordered.iter().filter(|r| r.outcome.is_ok()).count();
    let failed: Vec<String> = ordered
        .iter()
        .filter_map(|r| {
            r.outcome
                .as_ref()
                .err()
                .map(|f| format!("{} ({})", r.label, f.phase()))
        })
        .collect();

    if options.json {
        let value = serde_json::json!({
            "schema": 1,
            "kind": "probe",
            "source": source,
            "operational": operational,
            "total": ordered.len(),
            "nodes": ordered.iter().map(NodeReport::to_json).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else if options.verbose {
        for report in &ordered {
            println!();
            let _ = report.render();
        }
        println!();
        println!("{operational} of {} node(s) operational", ordered.len());
    } else {
        let style = Style::detect();
        let mut table = Table::new([
            "#", "NODE", "PROTO", "STATUS", "TCP", "TLS", "E2E", "DETAIL",
        ])
        .with_align([
            Align::Right,
            Align::Left,
            Align::Left,
            Align::Left,
            Align::Right,
            Align::Right,
            Align::Right,
            Align::Left,
        ]);
        for (idx, report) in ordered.iter().enumerate() {
            let (status, detail) = match &report.outcome {
                Ok(()) => (style.green("● ok"), String::new()),
                Err(failure) => (
                    style.red(&format!("✕ {}", failure.phase())),
                    style.dim(&concise_error(failure)),
                ),
            };
            table.push_row([
                (idx + 1).to_string(),
                report.label.clone(),
                report.protocol.clone(),
                status,
                fmt_ms(report.tcp_ms),
                fmt_ms(report.handshake_ms),
                fmt_ms(report.e2e_ms),
                detail,
            ]);
        }
        println!();
        print!("{}", table.render(style));
        let summary = format!("{operational} of {} node(s) operational", ordered.len());
        let fastest = ordered
            .iter()
            .filter(|r| r.outcome.is_ok())
            .min_by_key(|r| r.e2e_ms.unwrap_or(u128::MAX));
        if let Some(best) = fastest {
            println!(
                "{} {}",
                style.green(&summary),
                style.dim(&format!(
                    "(fastest: {} — e2e {})",
                    best.label,
                    fmt_ms(best.e2e_ms)
                ))
            );
        } else {
            println!("{}", style.red(&summary));
        }
        if !failed.is_empty() {
            println!(
                "{}",
                style.dim("Hint: pass `--verbose` (`-v`) for full per-phase diagnostics.")
            );
        }
    }

    if !failed.is_empty() {
        bail!(
            "{} node(s) in {source} failed probe: {}",
            failed.len(),
            failed.join(", ")
        );
    }
    Ok(())
}

/// Probes or lists nodes from a subscription name (in config) or a direct subscription URL.
async fn probe_sub(sub: &str, options: &ProbeNodeOptions) -> anyhow::Result<()> {
    if sub.starts_with("http://") || sub.starts_with("https://") {
        let mut socket_cfg = SocketConfig::default();
        if let Some(mark) = detect_so_mark() {
            socket_cfg = socket_cfg.with_mark(mark);
        }
        let decoded = daer_outbound::subscription::fetch(
            sub,
            daer_control::subscription::DEFAULT_TIMEOUT,
            socket_cfg,
        )
        .await
        .map_err(|error| anyhow::anyhow!("subscription fetch failed: {error}"))?;

        let nodes = decode_subscription_nodes(&decoded, "subscription");
        if nodes.is_empty() {
            bail!(
                "subscription decoded as {:?} but yielded no usable node",
                decoded.format
            );
        }
        if options.list {
            return render_node_list(
                &nodes,
                &format!("subscription [{}]", decoded.format.as_str()),
                Some(&decoded.metadata),
                options.json,
            );
        }
        if !options.json {
            let style = Style::detect();
            println!(
                "{} {}",
                style.bold("subscription"),
                style.dim(&format!(
                    "({} node(s), format {})",
                    nodes.len(),
                    decoded.format.as_str()
                ))
            );
            if let Some(summary) = format_subscription_meta(&decoded.metadata) {
                println!("  {}", style.cyan(&summary));
            }
        }
        return probe_pool(&nodes, options, "subscription", None, None).await;
    }

    // Named subscription declared in config.toml (accepts both `superman` and `@superman`).
    let sub = sub.strip_prefix('@').unwrap_or(sub);
    let config_path = crate::resolve_config(options.config.clone()).map_err(|e| {
        anyhow::anyhow!(
            "cannot find configuration file: {e}; specify -c/--config or pass a direct http(s):// subscription URL"
        )
    })?;
    let resolved = load_resolved_for_probe(&config_path).await?;
    let sub_entry = resolved
        .subscriptions
        .subscriptions
        .iter()
        .find(|s| s.name == sub);
    let mut matching = Vec::new();
    let mut matching_indices = Vec::new();
    for (idx, node) in resolved.config.node.iter().enumerate() {
        if node.subscription.as_deref() == Some(sub) {
            matching.push(node.clone());
            matching_indices.push(idx);
        }
    }
    if matching.is_empty() {
        let known: Vec<&str> = resolved
            .subscriptions
            .subscriptions
            .iter()
            .map(|s| s.name.as_str())
            .collect();
        bail!(
            "subscription {sub:?} has no nodes in {}; declared subscriptions: {}",
            config_path.display(),
            if known.is_empty() {
                "<none>".to_owned()
            } else {
                known.join(", ")
            }
        );
    }
    let meta = sub_entry.map(|s| &s.metadata);
    if options.list {
        return render_node_list(
            &matching,
            &format!("subscription {sub}"),
            meta,
            options.json,
        );
    }
    if !options.json
        && let Some(summary) = meta.and_then(format_subscription_meta)
    {
        let style = Style::detect();
        println!(
            "{} {}",
            style.bold(&format!("subscription {sub}:")),
            style.cyan(&summary)
        );
    }
    let pool = ProbePool {
        nodes: Arc::new(resolved.config.node.clone()),
    };
    probe_pool(
        &matching,
        options,
        &format!("subscription {sub}"),
        Some(pool),
        Some(&matching_indices),
    )
    .await
}

/// Probes every node a subscription file describes.
///
/// The body is decoded by the same [`daer_outbound::subscription::decode`] the daemon uses when
/// it resolves a `[[subscription]]` (INV-LOADER-01), so a list that probes clean here is the
/// list the runtime would build. A link the parser rejects is reported and skipped, never
/// silently dropped: "no usable node" and "half the list was unreadable" lead an operator to
/// opposite conclusions.
async fn probe_file(file: &std::path::Path, options: &ProbeNodeOptions) -> anyhow::Result<()> {
    let body = std::fs::read(file)
        .map_err(|error| anyhow::anyhow!("cannot read {}: {error}", file.display()))?;
    let decoded = daer_outbound::subscription::decode(&body)
        .map_err(|error| anyhow::anyhow!("{}: {error}", file.display()))?;

    let nodes = decode_subscription_nodes(&decoded, &file.display().to_string());

    if nodes.is_empty() {
        bail!(
            "{}: {} bytes decoded as {:?} but yielded no usable node",
            file.display(),
            body.len(),
            decoded.format
        );
    }

    if options.list {
        return render_node_list(
            &nodes,
            &file.display().to_string(),
            Some(&decoded.metadata),
            options.json,
        );
    }

    if !options.json {
        let style = Style::detect();
        println!(
            "{}: {} node(s), format {:?}",
            file.display(),
            nodes.len(),
            decoded.format
        );
        if let Some(summary) = format_subscription_meta(&decoded.metadata) {
            println!("  {}", style.cyan(&summary));
        }
    }

    probe_pool(&nodes, options, &file.display().to_string(), None, None).await
}

pub async fn probe_election(options: ProbeElectionOptions) -> anyhow::Result<()> {
    let config_path = crate::resolve_config(options.config.clone())
        .map_err(|e| anyhow::anyhow!("cannot find configuration file: {e}; specify -c/--config"))?;
    let resolved = load_resolved_for_probe(&config_path).await?;
    let Some(election) = resolved
        .config
        .election
        .iter()
        .find(|e| e.name == options.election)
    else {
        let known: Vec<&str> = resolved
            .config
            .election
            .iter()
            .map(|e| e.name.as_str())
            .collect();
        bail!(
            "election {:?} is not declared in {}; declared elections: {}",
            options.election,
            config_path.display(),
            if known.is_empty() {
                "<none>".to_owned()
            } else {
                known.join(", ")
            }
        );
    };

    let mut matching = Vec::new();
    let mut matching_indices = Vec::new();
    if let Some(group_name) = &election.group {
        let group = resolved
            .config
            .group
            .iter()
            .find(|g| &g.name == group_name)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "election {:?} names unknown group {group_name:?}",
                    election.name
                )
            })?;
        for (idx, node) in resolved.config.node.iter().enumerate() {
            if daer_control::group_mentions_node(group, node) {
                matching.push(node.clone());
                matching_indices.push(idx);
            }
        }
    } else if let Some(node_name) = &election.node {
        for (idx, node) in resolved.config.node.iter().enumerate() {
            if node.label() == *node_name || node.name.as_deref() == Some(node_name.as_str()) {
                matching.push(node.clone());
                matching_indices.push(idx);
                break;
            }
        }
    }

    if matching.is_empty() {
        bail!(
            "election {:?} has no candidate nodes in {}",
            election.name,
            config_path.display()
        );
    }

    let source = format!(
        "election {} [{}]",
        election.name,
        serde_json::to_value(election.kind)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| format!("{:?}", election.kind))
    );

    if options.list {
        return render_node_list(&matching, &source, None, options.json);
    }

    let resolved_probe = election.resolved_probe();
    let timeout = options.timeout.unwrap_or_else(|| {
        resolved_probe
            .timeout
            .as_std()
            .filter(|d| !d.is_zero())
            .unwrap_or(Duration::from_secs(5))
    });
    let url = options.url.or(resolved_probe.url);

    let probe_opts = ProbeNodeOptions {
        node: String::new(),
        all: false,
        file: None,
        sub: None,
        config: options.config,
        timeout,
        url,
        list: false,
        sort: options.sort,
        verbose: options.verbose,
        json: options.json,
    };
    if !options.json {
        let style = Style::detect();
        let default_note = election
            .default
            .as_deref()
            .map(|d| format!(", default={d}"))
            .unwrap_or_default();
        println!(
            "{} {}",
            style.bold(&source),
            style.dim(&format!("({} candidate(s){default_note})", matching.len()))
        );
    }
    let pool = ProbePool {
        nodes: Arc::new(resolved.config.node.clone()),
    };
    probe_pool(
        &matching,
        &probe_opts,
        &source,
        Some(pool),
        Some(&matching_indices),
    )
    .await
}

pub async fn probe_url(options: ProbeUrlOptions) -> anyhow::Result<()> {
    if let Some(node_name) = options.node {
        return probe_node(ProbeNodeOptions {
            node: node_name,
            all: false,
            file: None,
            sub: None,
            config: options.config,
            timeout: options.timeout,
            url: Some(options.url),
            list: false,
            sort: false,
            verbose: false,
            json: false,
        })
        .await;
    }

    let check_url = daer_outbound::CheckUrl::parse(&options.url)
        .map_err(|e| anyhow::anyhow!("invalid check URL {:?}: {e}", options.url))?;

    let host = check_url.host();
    let port = check_url.port();

    println!("probing url: {}", options.url);
    let dns_start = Instant::now();
    let resolver_name = resolver_host(host);
    let addrs: Vec<SocketAddr> = match tokio::time::timeout(
        options.timeout,
        SystemResolver.resolve(&resolver_name, port),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs,
        Ok(Err(err)) => {
            println!("  dns resolution : failed ({err})");
            bail!("DNS resolution failed for '{host}': {err}");
        }
        Err(_) => {
            println!(
                "  dns resolution : timed out after {}s",
                options.timeout.as_secs()
            );
            bail!("DNS resolution for '{host}' timed out");
        }
    };
    if addrs.is_empty() {
        bail!("no IP addresses resolved for '{host}'");
    }
    let dns_ms = dns_start.elapsed().as_millis();
    let target_addr = addrs[0];
    println!("  dns resolution : ok ({target_addr}) in {dns_ms}ms");

    let checker = daer_outbound::HttpChecker::new(daer_outbound::HttpMethod::Head, options.timeout);
    match checker.check(&check_url, target_addr.ip()).await {
        Ok(time_span) => {
            println!("  http probe     : ok (RTT {time_span})");
            println!("  verdict        : reachable");
            Ok(())
        }
        Err(err) => {
            println!("  http probe     : failed ({err})");
            println!("  verdict        : unreachable");
            bail!("HTTP probe failed: {err}");
        }
    }
}
