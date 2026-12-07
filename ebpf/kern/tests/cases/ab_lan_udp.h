// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2022-2026, daer contributors

struct ab_test_ah_hdr {
	__u8 nexthdr;
	__u8 payload_len;
	__be16 reserved;
	__be32 spi;
	__be32 seq_no;
};

SEC("classifier/ab_test/control_plane_custom_mark")
int test_ab_control_plane_custom_mark(struct __sk_buff *skb)
{
	struct pid_pname *p = NULL;

	skb->mark = 0x100;
	if (pid_is_control_plane(skb, &p))
		return 1;

	skb->mark = 0x200;
	if (!pid_is_control_plane(skb, &p))
		return 2;

	skb->mark = 0x201;
	if (pid_is_control_plane(skb, &p))
		return 3;

	return 0;
}

SEC("classifier/ab_test/ipv6_ah_udp_parse")
int test_ab_ipv6_ah_udp_parse(struct __sk_buff *skb)
{
	const __u32 packet_len = FAST_PATH_PACKET_SIZE;
	const __u32 ah_offset = ETH_HLEN + IP6_HLEN;
	const __u32 udp_offset = ah_offset + sizeof(struct ab_test_ah_hdr);

	if (bpf_skb_change_tail(skb, packet_len, 0))
		return 1;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + packet_len > data_end)
		return 2;

	struct ethhdr *eth = data;
	struct ipv6hdr *ip6 = data + ETH_HLEN;
	struct ab_test_ah_hdr *ah = data + ah_offset;
	struct udphdr *udp = data + udp_offset;

	eth->h_proto = bpf_htons(ETH_P_IPV6);
	set_ipv6_header_dscp(ip6, 0);
	ip6->payload_len = bpf_htons(packet_len - ETH_HLEN - IP6_HLEN);
	ip6->nexthdr = IPPROTO_AH;
	ip6->hop_limit = 64;
	ip6->saddr.in6_u.u6_addr32[3] = bpf_htonl(1);
	ip6->daddr.in6_u.u6_addr32[3] = bpf_htonl(2);

	ah->nexthdr = IPPROTO_UDP;
	ah->payload_len = 1;
	ah->spi = bpf_htonl(1);
	ah->seq_no = bpf_htonl(1);

	udp->source = bpf_htons(23456);
	udp->dest = bpf_htons(34567);
	udp->len = bpf_htons(packet_len - udp_offset);

	struct daer_percpu_scratch *percpu = get_percpu_scratch();
	if (!percpu)
		return 3;
	struct parse_transport_ctx *ctx = &percpu->parse_ctx;
	__builtin_memset(ctx, 0, sizeof(*ctx));

	if (parse_transport(skb, ETH_HLEN, ctx) != 0)
		return 4;
	if (ctx->l4proto != IPPROTO_UDP ||
	    ctx->listener_l4proto != IPPROTO_UDP)
		return 5;
	if (ctx->udph.source != bpf_htons(23456) ||
	    ctx->udph.dest != bpf_htons(34567))
		return 6;

	return 0;
}

#define AB_TEST_HOST_UDP_PORT 54321

SEC("classifier/ab_test/lan_ingress_udp_host_listener_pktgen")
int test_ab_lan_ingress_udp_host_listener_pktgen(struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(skb,
					   IPV4(192,168,0,1), IPV4(1,1,1,1),
					   24567, AB_TEST_HOST_UDP_PORT, 0);
}

SEC("classifier/ab_test/lan_ingress_udp_host_listener")
int test_ab_lan_ingress_udp_host_listener(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, true);
	return do_tproxy_lan_ingress(skb, ETH_HLEN);
}

/* ---------------------------------------------------------------------------
 * LAN-ingress local-service bypass matrix.
 *
 * Before routing, the datapath looks for a host-netns UDP socket matching the
 * packet and passes the packet through when it finds one. These cases pin
 * which combinations may take that path:
 *
 *   - a service bound to the packet's exact destination address is the
 *     NAT-loopback case the bypass exists for;
 *   - a wildcard-bound socket must not swallow traffic addressed elsewhere;
 *   - DNS (:53) must always reach the routing pass, where the router punts it
 *     to the control plane, so a :53 listener never wins.
 *
 * The runner installs a live proxy fallback: a bypassed packet returns
 * DAER_TC_PASS (0), a routed one returns DAER_TC_REDIRECT (7).
 * --------------------------------------------------------------------------- */
#define AB_TEST_SERVICE_UDP_PORT 54322
#define AB_TEST_SERVICE_ADDR IPV4(192, 0, 2, 1)
#define AB_TEST_LAN_SADDR IPV4(192, 168, 0, 1)
#define AB_TEST_OTHER_ADDR IPV4(8, 8, 8, 8)

SEC("classifier/ab_test/lan_ingress_udp_service_remote_pktgen")
int test_ab_lan_ingress_udp_service_remote_pktgen(struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(skb, AB_TEST_LAN_SADDR,
					       AB_TEST_OTHER_ADDR, 25001,
					       AB_TEST_SERVICE_UDP_PORT, 0);
}

SEC("classifier/ab_test/lan_ingress_udp_service_local_pktgen")
int test_ab_lan_ingress_udp_service_local_pktgen(struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(skb, AB_TEST_LAN_SADDR,
					       AB_TEST_SERVICE_ADDR, 25002,
					       AB_TEST_SERVICE_UDP_PORT, 0);
}

/* One packet generator per case, each with its own 5-tuple: the datapath caches
 * routing decisions per flow, so a shared tuple would let one case read the
 * previous case's cached decision. */
SEC("classifier/ab_test/lan_ingress_udp_wildcard_local_service_pktgen")
int test_ab_lan_ingress_udp_wildcard_local_service_pktgen(struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(skb, AB_TEST_LAN_SADDR,
					       AB_TEST_SERVICE_ADDR, 25012,
					       AB_TEST_SERVICE_UDP_PORT, 0);
}

SEC("classifier/ab_test/lan_ingress_udp_block_rule_pktgen")
int test_ab_lan_ingress_udp_block_rule_pktgen(struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(skb, AB_TEST_LAN_SADDR,
					       AB_TEST_SERVICE_ADDR, 25016,
					       AB_TEST_SERVICE_UDP_PORT, 0);
}

SEC("classifier/ab_test/lan_ingress_udp_no_listener_pktgen")
int test_ab_lan_ingress_udp_no_listener_pktgen(struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(skb, AB_TEST_LAN_SADDR,
					       AB_TEST_SERVICE_ADDR, 25013,
					       AB_TEST_SERVICE_UDP_PORT, 0);
}

SEC("classifier/ab_test/lan_ingress_udp_direct_fallback_pktgen")
int test_ab_lan_ingress_udp_direct_fallback_pktgen(struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(skb, AB_TEST_LAN_SADDR,
					       AB_TEST_SERVICE_ADDR, 25014,
					       AB_TEST_SERVICE_UDP_PORT, 0);
}

SEC("classifier/ab_test/lan_ingress_udp_dns_local_pktgen")
int test_ab_lan_ingress_udp_dns_local_pktgen(struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(skb, AB_TEST_LAN_SADDR,
					       AB_TEST_SERVICE_ADDR, 25003, 53, 0);
}

SEC("classifier/ab_test/lan_ingress_udp_dns_remote_pktgen")
int test_ab_lan_ingress_udp_dns_remote_pktgen(struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(skb, AB_TEST_LAN_SADDR,
					       AB_TEST_OTHER_ADDR, 25004, 53, 0);
}

SEC("classifier/ab_test/lan_ingress_udp_local_service_runner")
int test_ab_lan_ingress_udp_local_service_runner(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, true);
	return do_tproxy_lan_ingress(skb, ETH_HLEN);
}

/* Same runner, but the routing decision is "block": this is what a user rule
 * like `l4proto(udp) && dport(9999) -> block` produces. It tells us whether the
 * user's rule is what decides, or whether the datapath pre-empts it. */
SEC("classifier/ab_test/lan_ingress_udp_local_service_block_runner")
int test_ab_lan_ingress_udp_local_service_block_runner(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_BLOCK, true);
	return do_tproxy_lan_ingress(skb, ETH_HLEN);
}

/* Same runner with the shipped default routing fallback (direct): a packet that
 * reaches routing and is routed direct must still be delivered, which is what
 * the bypass used to do implicitly for a wildcard-bound local service. */
SEC("classifier/ab_test/lan_ingress_udp_local_service_direct_runner")
int test_ab_lan_ingress_udp_local_service_direct_runner(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_DIRECT, true);
	return do_tproxy_lan_ingress(skb, ETH_HLEN);
}

/* 2001:db8:1::1 (the service address) and 2001:db8:1::100 (the client). */
#define AB_TEST_SERVICE_ADDR6_0 0x20010db8u
#define AB_TEST_SERVICE_ADDR6_1 0x00010000u
#define AB_TEST_SERVICE_ADDR6_2 0x00000000u
#define AB_TEST_SERVICE_ADDR6_3 0x00000001u
#define AB_TEST_LAN_SADDR6_3 0x00000100u

SEC("classifier/ab_test/lan_ingress_udp6_service_local_pktgen")
int test_ab_lan_ingress_udp6_service_local_pktgen(struct __sk_buff *skb)
{
	return set_ipv6_udp_fastpath_with_dscp(
		skb, AB_TEST_SERVICE_ADDR6_0, AB_TEST_SERVICE_ADDR6_1,
		AB_TEST_SERVICE_ADDR6_2, AB_TEST_LAN_SADDR6_3,
		AB_TEST_SERVICE_ADDR6_0, AB_TEST_SERVICE_ADDR6_1,
		AB_TEST_SERVICE_ADDR6_2, AB_TEST_SERVICE_ADDR6_3, 25005,
		AB_TEST_SERVICE_UDP_PORT, 0);
}

SEC("classifier/ab_test/lan_ingress_udp6_wildcard_local_service_pktgen")
int test_ab_lan_ingress_udp6_wildcard_local_service_pktgen(struct __sk_buff *skb)
{
	return set_ipv6_udp_fastpath_with_dscp(
		skb, AB_TEST_SERVICE_ADDR6_0, AB_TEST_SERVICE_ADDR6_1,
		AB_TEST_SERVICE_ADDR6_2, AB_TEST_LAN_SADDR6_3,
		AB_TEST_SERVICE_ADDR6_0, AB_TEST_SERVICE_ADDR6_1,
		AB_TEST_SERVICE_ADDR6_2, AB_TEST_SERVICE_ADDR6_3, 25015,
		AB_TEST_SERVICE_UDP_PORT, 0);
}

SEC("classifier/ab_test/lan_ingress_udp6_dns_local_pktgen")
int test_ab_lan_ingress_udp6_dns_local_pktgen(struct __sk_buff *skb)
{
	return set_ipv6_udp_fastpath_with_dscp(
		skb, AB_TEST_SERVICE_ADDR6_0, AB_TEST_SERVICE_ADDR6_1,
		AB_TEST_SERVICE_ADDR6_2, AB_TEST_LAN_SADDR6_3,
		AB_TEST_SERVICE_ADDR6_0, AB_TEST_SERVICE_ADDR6_1,
		AB_TEST_SERVICE_ADDR6_2, AB_TEST_SERVICE_ADDR6_3, 25006, 53, 0);
}

