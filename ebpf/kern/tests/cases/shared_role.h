// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2022-2026, daer contributors

// Combined WAN+LAN shared-interface (single-NIC / router-on-a-stick) tests.

SEC("classifier/pktgen/wan_lan_ingress_fallthrough_to_lan")
int testpktgen_wan_lan_ingress_fallthrough_to_lan(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192, 168, 10, 2), IPV4(1, 1, 1, 1), 24001, 443);
}

SEC("classifier/setup/wan_lan_ingress_fallthrough_to_lan")
int testsetup_wan_lan_ingress_fallthrough_to_lan(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);
	return tproxy_wan_lan_ingress_l2(skb);
}

SEC("classifier/check/wan_lan_ingress_fallthrough_to_lan")
int testcheck_wan_lan_ingress_fallthrough_to_lan(struct __sk_buff *skb)
{
	return check_redirect_with_listener_l4proto(skb, IPPROTO_TCP);
}

SEC("classifier/pktgen/lan_wan_egress_fallthrough_to_wan")
int testpktgen_lan_wan_egress_fallthrough_to_wan(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192, 168, 10, 3), IPV4(1, 1, 1, 1), 24002, 443);
}

SEC("classifier/setup/lan_wan_egress_fallthrough_to_wan")
int testsetup_lan_wan_egress_fallthrough_to_wan(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);
	return tproxy_lan_wan_egress_l2(skb);
}

SEC("classifier/check/lan_wan_egress_fallthrough_to_wan")
int testcheck_lan_wan_egress_fallthrough_to_wan(struct __sk_buff *skb)
{
	return check_redirect_with_listener_l4proto(skb, IPPROTO_TCP);
}

// Negative control: unsupported L4 protocol (GRE) must short-circuit with
// DAER_TC_PASS and never fall through to LAN ingress redirect.
SEC("classifier/pktgen/wan_lan_ingress_unsupported_l4_passthrough")
int testpktgen_wan_lan_ingress_unsupported_l4_passthrough(struct __sk_buff *skb)
{
	struct iphdr *ip;
	void *l4;

	return ab_build_ipv4(skb, IPPROTO_GRE, IPV4(192, 168, 10, 4),
			     IPV4(1, 1, 1, 1), 0, 8, &ip, &l4);
}

SEC("classifier/setup/wan_lan_ingress_unsupported_l4_passthrough")
int testsetup_wan_lan_ingress_unsupported_l4_passthrough(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);
	return tproxy_wan_lan_ingress_l2(skb);
}

SEC("classifier/check/wan_lan_ingress_unsupported_l4_passthrough")
int testcheck_wan_lan_ingress_unsupported_l4_passthrough(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAER_TC_PASS, 0);
}
