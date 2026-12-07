// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2022-2026, daer contributors

SEC("classifier/pktgen/tcp_non_syn_mark_restore")
int testpktgen_tcp_non_syn_mark_restore(struct __sk_buff *skb)
{
	return set_ipv4_tcp_with_flags(skb,
				       IPV4(192,168,0,1), IPV4(1,1,1,1),
				       19233, 80,
				       false, true, true);
}

SEC("classifier/setup/tcp_non_syn_mark_restore")
int testsetup_tcp_non_syn_mark_restore(struct __sk_buff *skb)
{
	int ret = setup_cached_routing_result(IPV4(192,168,0,1), IPV4(1,1,1,1),
					      19233, 80, 0, TPROXY_MARK);

	if (ret)
		return DAER_TC_DROP;

	return do_tproxy_lan_ingress(skb, 14);
}

SEC("classifier/check/tcp_non_syn_mark_restore")
int testcheck_tcp_non_syn_mark_restore(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAER_TC_PASS, TPROXY_MARK);
}

SEC("classifier/pktgen/tcp_non_syn_cached_proxy_redirect")
int testpktgen_tcp_non_syn_cached_proxy_redirect(struct __sk_buff *skb)
{
	return set_ipv4_tcp_with_flags(skb,
				       IPV4(192,168,0,1), IPV4(8,8,8,8),
				       23456, 443,
				       false, true, false);
}

SEC("classifier/setup/tcp_non_syn_cached_proxy_redirect")
int testsetup_tcp_non_syn_cached_proxy_redirect(struct __sk_buff *skb)
{
	int ret = setup_cached_routing_result(IPV4(192,168,0,1), IPV4(8,8,8,8),
					      23456, 443,
					      OUTBOUND_USER_DEFINED_MIN,
					      TPROXY_MARK);

	if (ret)
		return DAER_TC_DROP;

	return do_tproxy_lan_ingress(skb, 14);
}

SEC("classifier/check/tcp_non_syn_cached_proxy_redirect")
int testcheck_tcp_non_syn_cached_proxy_redirect(struct __sk_buff *skb)
{
	return check_redirect_non_syn_tcp(skb);
}

SEC("classifier/pktgen/tcp_non_syn_stateless_passthrough")
int testpktgen_tcp_non_syn_stateless_passthrough(struct __sk_buff *skb)
{
	return set_ipv4_tcp_with_flags(skb,
				       IPV4(192,168,0,1), IPV4(8,8,4,4),
				       23456, 443,
				       false, true, true);
}

SEC("classifier/setup/tcp_non_syn_stateless_passthrough")
int testsetup_tcp_non_syn_stateless_passthrough(struct __sk_buff *skb)
{
	struct match_set ms = {};
	struct port_range pr = {443, 443};

	ms.port_range = pr;
	ms.not = false;
	ms.type = MatchType_Port;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	set_routing_fallback(OUTBOUND_DIRECT, true);

	return do_tproxy_lan_ingress(skb, 14);
}

SEC("classifier/check/tcp_non_syn_stateless_passthrough")
int testcheck_tcp_non_syn_stateless_passthrough(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAER_TC_PASS, 0);
}

SEC("classifier/pktgen/wan_egress_tcp_non_syn_cached_proxy_redirect")
int testpktgen_wan_egress_tcp_non_syn_cached_proxy_redirect(struct __sk_buff *skb)
{
	return set_ipv4_tcp_with_flags(skb,
				       IPV4(192,168,10,1), IPV4(9,9,9,9),
				       34567, 443,
				       false, true, false);
}

SEC("classifier/setup/wan_egress_tcp_non_syn_cached_proxy_redirect")
int testsetup_wan_egress_tcp_non_syn_cached_proxy_redirect(struct __sk_buff *skb)
{
	int ret = setup_cached_routing_result(IPV4(192,168,10,1), IPV4(9,9,9,9),
					      34567, 443,
					      OUTBOUND_USER_DEFINED_MIN,
					      TPROXY_MARK);

	if (ret)
		return DAER_TC_DROP;

	return do_tproxy_wan_egress(skb, 14, NULL);
}

SEC("classifier/check/wan_egress_tcp_non_syn_cached_proxy_redirect")
int testcheck_wan_egress_tcp_non_syn_cached_proxy_redirect(struct __sk_buff *skb)
{
	struct tuples_key key = {};

	if (check_redirect_non_syn_tcp(skb) != DAER_TC_PASS)
		return DAER_TC_DROP;
	key.sip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,10,1));
	key.dip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(9,9,9,9));
	key.sport = bpf_htons(34567);
	key.dport = bpf_htons(443);
	key.l4proto = IPPROTO_TCP;
	if (bpf_map_lookup_elem(&routing_handoff_map, &key)) {
		bpf_printk("steady TCP routing handoff was written\n");
		return DAER_TC_DROP;
	}
	return DAER_TC_PASS;
}

SEC("classifier/pktgen/wan_egress_tcp_non_syn_stateless_passthrough")
int testpktgen_wan_egress_tcp_non_syn_stateless_passthrough(struct __sk_buff *skb)
{
	return set_ipv4_tcp_with_flags(skb,
				       IPV4(192,168,10,2), IPV4(9,9,9,10),
				       34568, 443,
				       false, true, true);
}

SEC("classifier/setup/wan_egress_tcp_non_syn_stateless_passthrough")
int testsetup_wan_egress_tcp_non_syn_stateless_passthrough(struct __sk_buff *skb)
{
	struct match_set ms = {};
	struct port_range pr = {443, 443};

	ms.port_range = pr;
	ms.not = false;
	ms.type = MatchType_Port;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	set_routing_fallback(OUTBOUND_DIRECT, true);

	return do_tproxy_wan_egress(skb, 14, NULL);
}

SEC("classifier/check/wan_egress_tcp_non_syn_stateless_passthrough")
int testcheck_wan_egress_tcp_non_syn_stateless_passthrough(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAER_TC_CONTINUE, 0);
}

SEC("classifier/pktgen/wan_egress_tcp_syn_redirect_track")
int testpktgen_wan_egress_tcp_syn_redirect_track(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb,
			    IPV4(192,168,10,3), IPV4(9,9,9,11),
			    34569, 443);
}

SEC("classifier/setup/wan_egress_tcp_syn_redirect_track")
int testsetup_wan_egress_tcp_syn_redirect_track(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);
	bpf_tail_call(skb, &entry_call_map, 0);
	return DAER_TC_PASS;
}

SEC("classifier/check/wan_egress_tcp_syn_redirect_track")
int testcheck_wan_egress_tcp_syn_redirect_track(struct __sk_buff *skb)
{
	return check_redirect_with_listener_l4proto_and_track_ipv4(skb,
								   IPPROTO_TCP,
								   1);
}

SEC("classifier/pktgen/wan_egress_udp_redirect_track")
int testpktgen_wan_egress_udp_redirect_track(struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(skb,
					   IPV4(192,168,10,3), IPV4(9,9,9,11),
					   34569, 443, 0);
}

SEC("classifier/setup/wan_egress_udp_redirect_track")
int testsetup_wan_egress_udp_redirect_track(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);
	bpf_tail_call(skb, &entry_call_map, 0);
	return DAER_TC_PASS;
}

SEC("classifier/check/wan_egress_udp_redirect_track")
int testcheck_wan_egress_udp_redirect_track(struct __sk_buff *skb)
{
	struct tuples_key key = {};

	if (check_redirect_with_listener_l4proto_and_track_ipv4(
			skb, IPPROTO_UDP, 1) != DAER_TC_PASS)
		return DAER_TC_DROP;
	key.sip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,10,3));
	key.dip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(9,9,9,11));
	key.sport = bpf_htons(34569);
	key.dport = bpf_htons(443);
	key.l4proto = IPPROTO_UDP;
	if (!bpf_map_lookup_elem(&routing_handoff_map, &key)) {
		bpf_printk("new UDP routing handoff is missing\n");
		return DAER_TC_DROP;
	}
	return DAER_TC_PASS;
}

/* DHCPv4 broadcast: 0.0.0.0:68 -> 255.255.255.255:67.
 *
 * The routing fallback is a proxy, so without the link-local bypass this packet is
 * redirected. That is exactly the incident shape: the deferral gate hands the DHCP
 * request to userspace, where a connected UDP socket cannot broadcast, and the host's
 * lease silently expires. The check requires TCX_NEXT with no mark. */
SEC("classifier/pktgen/wan_egress_dhcpv4_broadcast_passthrough")
int testpktgen_wan_egress_dhcpv4_broadcast_passthrough(struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(skb,
					       IPV4(0,0,0,0),
					       IPV4(255,255,255,255),
					       68, 67, 0);
}

SEC("classifier/setup/wan_egress_dhcpv4_broadcast_passthrough")
int testsetup_wan_egress_dhcpv4_broadcast_passthrough(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);
	bpf_tail_call(skb, &entry_call_map, 0);
	return DAER_TC_PASS;
}

SEC("classifier/check/wan_egress_dhcpv4_broadcast_passthrough")
int testcheck_wan_egress_dhcpv4_broadcast_passthrough(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAER_TC_CONTINUE, 0);
}

/* DHCPv6 client -> All_DHCP_Relay_Agents_and_Servers: [fe80::1]:546 -> [ff02::1:2]:547. */
SEC("classifier/pktgen/wan_egress_dhcpv6_multicast_passthrough")
int testpktgen_wan_egress_dhcpv6_multicast_passthrough(struct __sk_buff *skb)
{
	return set_ipv6_udp_fastpath_with_dscp(skb,
					       0xfe800000, 0, 0, 1,
					       0xff020000, 0, 0, 0x00010002,
					       546, 547, 0);
}

SEC("classifier/setup/wan_egress_dhcpv6_multicast_passthrough")
int testsetup_wan_egress_dhcpv6_multicast_passthrough(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);
	bpf_tail_call(skb, &entry_call_map, 0);
	return DAER_TC_PASS;
}

SEC("classifier/check/wan_egress_dhcpv6_multicast_passthrough")
int testcheck_wan_egress_dhcpv6_multicast_passthrough(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAER_TC_CONTINUE, 0);
}

SEC("classifier/pktgen/wan_egress_udp_expired_state_recreates_handoff")
int testpktgen_wan_egress_udp_expired_state_recreates_handoff(struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(
		skb, IPV4(192,168,11,3), IPV4(9,9,9,12), 34570, 8443, 0);
}

SEC("classifier/setup/wan_egress_udp_expired_state_recreates_handoff")
int testsetup_wan_egress_udp_expired_state_recreates_handoff(
	struct __sk_buff *skb)
{
	struct test_routing_cache_ctx *ctx;
	struct conn_state *state;

	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);
	if (setup_cached_routing_result_for_proto(
			IPV4(192,168,11,3), IPV4(9,9,9,12), 34570, 8443,
			IPPROTO_UDP, OUTBOUND_USER_DEFINED_MIN, TPROXY_MARK))
		return DAER_TC_DROP;
	ctx = bpf_map_lookup_elem(&test_routing_cache_ctx_map, &zero_key);
	if (!ctx)
		return DAER_TC_DROP;
	state = bpf_map_lookup_elem(&conn_state_map, &ctx->key);
	if (!state)
		return DAER_TC_DROP;
	/* Seed a state that is expired by exactly one nanosecond. Test builds
	 * shorten UDP_CONN_STATE_TIMEOUT_NS (see the Makefile) so this stays a
	 * real past timestamp on a freshly booted host: with the production
	 * 300-second backstop the subtraction wraps, and the future-timestamp
	 * guard in udp_conn_state_expired() then keeps the entry alive, which
	 * would silently exercise the existing-state path instead.
	 */
	state->last_seen_ns =
		bpf_ktime_get_ns() - UDP_CONN_STATE_TIMEOUT_NS - 1;
	return do_tproxy_wan_egress(skb, ETH_HLEN, NULL);
}

SEC("classifier/check/wan_egress_udp_expired_state_recreates_handoff")
int testcheck_wan_egress_udp_expired_state_recreates_handoff(
	struct __sk_buff *skb)
{
	struct tuples_key key = {};

	if (check_redirect_with_listener_l4proto(skb, IPPROTO_UDP) != DAER_TC_PASS)
		return DAER_TC_DROP;
	key.sip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,11,3));
	key.dip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(9,9,9,12));
	key.sport = bpf_htons(34570);
	key.dport = bpf_htons(8443);
	key.l4proto = IPPROTO_UDP;
	if (!bpf_map_lookup_elem(&conn_state_map, &key) ||
	    !bpf_map_lookup_elem(&routing_handoff_map, &key))
		return DAER_TC_DROP;
	return DAER_TC_PASS;
}

SEC("classifier/pktgen/tcp_active_idle_state_retained")
int testpktgen_tcp_active_idle_state_retained(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb,
			    IPV4(192,168,20,1), IPV4(10,20,0,1),
			    41000, 443);
}

SEC("classifier/setup/tcp_active_idle_state_retained")
int testsetup_tcp_active_idle_state_retained(struct __sk_buff *skb)
{
	struct conn_state state = {};
	(void)skb;

	state.state = TCP_STATE_ACTIVE;
	state.last_seen_ns = 1;
	if (tcp_conn_state_expired(&state, 120000000002ULL))
		return DAER_TC_DROP;

	state.state = TCP_STATE_CLOSING;
	if (tcp_conn_state_expired(
		    &state, state.last_seen_ns + TCP_CONN_STATE_CLOSING_TIMEOUT_NS))
		return DAER_TC_DROP;
	if (!tcp_conn_state_expired(
		    &state,
		    state.last_seen_ns + TCP_CONN_STATE_CLOSING_TIMEOUT_NS + 1))
		return DAER_TC_DROP;

	return DAER_TC_PASS;
}

SEC("classifier/check/tcp_active_idle_state_retained")
int testcheck_tcp_active_idle_state_retained(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAER_TC_PASS, 0);
}

SEC("classifier/pktgen/tcp_pure_syn_preserves_live_state")
int testpktgen_tcp_pure_syn_preserves_live_state(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb,
			    IPV4(192,168,20,2), IPV4(10,20,0,2),
			    41001, 443);
}

/*
  *: a pure SYN that reuses the tuple of a live ACTIVE flow (an illegal
 * mid-stream SYN the kernel answers with a challenge ACK) must not delete or
 * rewrite that flow's routing decision while the flow still belongs to the
 * current generation. Its liveness is still refreshed, a routingless entry
 * stays replaceable so the historical behavior for genuinely stale state is
 * preserved, and a SYN that cannot name the generation it was routed under
 * re-routes the flow instead of inheriting the cached routing.
 */
SEC("classifier/setup/tcp_pure_syn_preserves_live_state")
int testsetup_tcp_pure_syn_preserves_live_state(struct __sk_buff *skb)
{
	struct tuples_key key = {};
	struct conn_state live_state = {};
	struct conn_state *cur_state;
	struct tcphdr tcph = {};
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;
	__u32 mark = 0;
	__u8 must = 0;
	__u64 now, before, rerouted_before;

	(void)skb;
	key.sip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,20,2));
	key.dip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(10,20,0,2));
	key.sport = bpf_htons(41001);
	key.dport = bpf_htons(443);
	key.l4proto = IPPROTO_TCP;
	now = bpf_ktime_get_ns();
	live_state.state = TCP_STATE_ACTIVE;
	live_state.last_seen_ns = now - 10000000000ULL;
	live_state.meta.data.has_routing = 1;
	live_state.meta.data.outbound = OUTBOUND_USER_DEFINED_MIN;
	live_state.routing_epoch_slot = routing_epoch_slot_encode(0);
	live_state.datapath_generation = PARAM.datapath_generation;
	if (bpf_map_update_elem(&conn_state_map, &key, &live_state, BPF_ANY))
		return DAER_TC_DROP;

	before = ab_read_stat(BPF_STATS_SYN_REBIND_REJECTED);
	rerouted_before =
		ab_read_stat(BPF_STATS_REBIND_REROUTED_AFTER_EPOCH_CHANGE);
	tcph.syn = 1;
	/* Same epoch: a competing SYN must not rewrite the live flow, and its
	 * liveness must still be refreshed. */
	cur_state = mark_tcp_seen(&key, &tcph, false, &outbound, &mark, &must,
				  NULL, 0, NULL, 0,
				  routing_epoch_slot_encode(0));
	if (!cur_state || !cur_state->meta.data.has_routing ||
	    cur_state->state != TCP_STATE_ACTIVE)
		return DAER_TC_DROP;
	if (cur_state->meta.data.outbound != OUTBOUND_USER_DEFINED_MIN)
		return DAER_TC_DROP;
	if (cur_state->last_seen_ns <= bpf_ktime_get_ns() - 10000000000ULL)
		return DAER_TC_DROP;
	if (ab_read_stat(BPF_STATS_SYN_REBIND_REJECTED) != before + 1)
		return DAER_TC_DROP;
	if (ab_read_stat(BPF_STATS_REBIND_REROUTED_AFTER_EPOCH_CHANGE) !=
	    rerouted_before)
		return DAER_TC_DROP;

	/* A routingless entry is still replaceable, and replacing it is not a
	 * generation change: there is no cached decision to replace. */
	if (bpf_map_delete_elem(&conn_state_map, &key))
		return DAER_TC_DROP;
	__builtin_memset(&live_state, 0, sizeof(live_state));
	live_state.state = TCP_STATE_ACTIVE;
	live_state.last_seen_ns = now - 10000000000ULL;
	if (bpf_map_update_elem(&conn_state_map, &key, &live_state, BPF_ANY))
		return DAER_TC_DROP;
	cur_state = mark_tcp_seen(&key, &tcph, false,
				  NULL, NULL, NULL, NULL,
				  0, NULL, 0, ROUTING_EPOCH_SLOT_UNKNOWN);
	if (!cur_state)
		return DAER_TC_DROP;
	if (ab_read_stat(BPF_STATS_SYN_REBIND_REJECTED) != before + 1)
		return DAER_TC_DROP;
	if (ab_read_stat(BPF_STATS_REBIND_REROUTED_AFTER_EPOCH_CHANGE) !=
	    rerouted_before)
		return DAER_TC_DROP;

	/* A SYN that cannot name the generation it was routed under is not
	 * evidence of equality: the live flow's routing is not inherited by
	 * default, and the replacement is counted. This is the same-tuple SYN of
	 * a flow that outlived a rules change, with the packet's generation
	 * unreadable instead of merely different. */
	if (bpf_map_delete_elem(&conn_state_map, &key))
		return DAER_TC_DROP;
	__builtin_memset(&live_state, 0, sizeof(live_state));
	live_state.state = TCP_STATE_ACTIVE;
	live_state.last_seen_ns = now - 10000000000ULL;
	live_state.meta.data.has_routing = 1;
	live_state.meta.data.outbound = OUTBOUND_USER_DEFINED_MIN;
	live_state.routing_epoch_slot = routing_epoch_slot_encode(0);
	live_state.datapath_generation = PARAM.datapath_generation;
	if (bpf_map_update_elem(&conn_state_map, &key, &live_state, BPF_ANY))
		return DAER_TC_DROP;
	cur_state = mark_tcp_seen(&key, &tcph, false,
				  NULL, NULL, NULL, NULL,
				  0, NULL, 0, ROUTING_EPOCH_SLOT_UNKNOWN);
	if (cur_state && cur_state->meta.data.has_routing)
		return DAER_TC_DROP;
	if (ab_read_stat(BPF_STATS_REBIND_REROUTED_AFTER_EPOCH_CHANGE) !=
	    rerouted_before + 1)
		return DAER_TC_DROP;
	if (ab_read_stat(BPF_STATS_SYN_REBIND_REJECTED) != before + 1)
		return DAER_TC_DROP;

	return DAER_TC_PASS;
}

SEC("classifier/check/tcp_pure_syn_preserves_live_state")
int testcheck_tcp_pure_syn_preserves_live_state(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAER_TC_PASS, 0);
}

SEC("classifier/pktgen/lan_tcp_cached_outbound_survives_connectivity_change")
int testpktgen_lan_tcp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	return set_ipv4_tcp_with_flags(skb,
				       IPV4(192,168,20,3), IPV4(10,20,0,3),
				       41002, 443,
				       false, true, false);
}

SEC("classifier/setup/lan_tcp_cached_outbound_survives_connectivity_change")
int testsetup_lan_tcp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;
	int ret;

	ret = setup_cached_routing_result(IPV4(192,168,20,3),
					  IPV4(10,20,0,3), 41002, 443,
					  outbound, TPROXY_MARK);
	if (ret || set_test_outbound_connectivity(outbound, IPPROTO_TCP, 0))
		return DAER_TC_DROP;

	ret = do_tproxy_lan_ingress(skb, ETH_HLEN);
	if (set_test_outbound_connectivity(outbound, IPPROTO_TCP, 1))
		return DAER_TC_DROP;
	return ret;
}

SEC("classifier/check/lan_tcp_cached_outbound_survives_connectivity_change")
int testcheck_lan_tcp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	return check_redirect_non_syn_tcp(skb);
}

SEC("classifier/pktgen/wan_tcp_cached_outbound_survives_connectivity_change")
int testpktgen_wan_tcp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	return set_ipv4_tcp_with_flags(skb,
				       IPV4(192,168,20,4), IPV4(10,20,0,4),
				       41003, 443,
				       false, true, false);
}

SEC("classifier/setup/wan_tcp_cached_outbound_survives_connectivity_change")
int testsetup_wan_tcp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;
	int ret;

	ret = setup_cached_routing_result(IPV4(192,168,20,4),
					  IPV4(10,20,0,4), 41003, 443,
					  outbound, TPROXY_MARK);
	if (ret || set_test_outbound_connectivity(outbound, IPPROTO_TCP, 0))
		return DAER_TC_DROP;

	ret = do_tproxy_wan_egress(skb, ETH_HLEN, NULL);
	if (set_test_outbound_connectivity(outbound, IPPROTO_TCP, 1))
		return DAER_TC_DROP;
	return ret;
}

SEC("classifier/check/wan_tcp_cached_outbound_survives_connectivity_change")
int testcheck_wan_tcp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	return check_redirect_non_syn_tcp(skb);
}

SEC("classifier/pktgen/lan_udp_cached_outbound_survives_connectivity_change")
int testpktgen_lan_udp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(
		skb, IPV4(192,168,20,5), IPV4(10,20,0,5), 41004, 8443, 0);
}

SEC("classifier/setup/lan_udp_cached_outbound_survives_connectivity_change")
int testsetup_lan_udp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;
	int ret;

	ret = setup_cached_routing_result_for_proto(
		IPV4(192,168,20,5), IPV4(10,20,0,5), 41004, 8443,
		IPPROTO_UDP, outbound, TPROXY_MARK);
	if (ret || set_test_outbound_connectivity(outbound, IPPROTO_UDP, 0))
		return DAER_TC_DROP;

	ret = do_tproxy_lan_ingress(skb, ETH_HLEN);
	if (set_test_outbound_connectivity(outbound, IPPROTO_UDP, 1))
		return DAER_TC_DROP;
	return ret;
}

SEC("classifier/check/lan_udp_cached_outbound_survives_connectivity_change")
int testcheck_lan_udp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	return check_redirect_with_listener_l4proto(skb, IPPROTO_UDP);
}

SEC("classifier/pktgen/wan_udp_cached_outbound_survives_connectivity_change")
int testpktgen_wan_udp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(
		skb, IPV4(192,168,20,6), IPV4(10,20,0,6), 41005, 8443, 0);
}

SEC("classifier/setup/wan_udp_cached_outbound_survives_connectivity_change")
int testsetup_wan_udp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;
	int ret;

	ret = setup_cached_routing_result_for_proto(
		IPV4(192,168,20,6), IPV4(10,20,0,6), 41005, 8443,
		IPPROTO_UDP, outbound, TPROXY_MARK);
	if (ret || set_test_outbound_connectivity(outbound, IPPROTO_UDP, 0))
		return DAER_TC_DROP;

	ret = do_tproxy_wan_egress(skb, ETH_HLEN, NULL);
	if (set_test_outbound_connectivity(outbound, IPPROTO_UDP, 1))
		return DAER_TC_DROP;
	return ret;
}

SEC("classifier/check/wan_udp_cached_outbound_survives_connectivity_change")
int testcheck_wan_udp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	struct tuples_key key = {};

	if (check_redirect_with_listener_l4proto_and_track_ipv4(
			skb, IPPROTO_UDP, 1) != DAER_TC_PASS)
		return DAER_TC_DROP;
	key.sip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,20,6));
	key.dip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(10,20,0,6));
	key.sport = bpf_htons(41005);
	key.dport = bpf_htons(8443);
	key.l4proto = IPPROTO_UDP;
	if (bpf_map_lookup_elem(&routing_handoff_map, &key)) {
		bpf_printk("steady UDP routing handoff was written\n");
		return DAER_TC_DROP;
	}
	return DAER_TC_PASS;
}

SEC("classifier/pktgen/wan_tcp_new_outbound_obeys_connectivity_change")
int testpktgen_wan_tcp_new_outbound_obeys_connectivity_change(
	struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb,
			    IPV4(192,168,20,7), IPV4(10,20,0,7),
			    41006, 443);
}

SEC("classifier/setup/wan_tcp_new_outbound_obeys_connectivity_change")
int testsetup_wan_tcp_new_outbound_obeys_connectivity_change(
	struct __sk_buff *skb)
{
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;
	int ret;

	set_routing_fallback(outbound, false);
	if (set_test_outbound_connectivity(outbound, IPPROTO_TCP, 0))
		return DAER_TC_DROP;

	ret = do_tproxy_wan_egress(skb, ETH_HLEN, NULL);
	if (set_test_outbound_connectivity(outbound, IPPROTO_TCP, 1))
		return DAER_TC_DROP;
	return ret;
}

SEC("classifier/check/wan_tcp_new_outbound_obeys_connectivity_change")
int testcheck_wan_tcp_new_outbound_obeys_connectivity_change(
	struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAER_TC_DROP, 0);
}

SEC("classifier/pktgen/wan_udp_new_outbound_obeys_connectivity_change")
int testpktgen_wan_udp_new_outbound_obeys_connectivity_change(
	struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(
		skb, IPV4(192,168,20,8), IPV4(10,20,0,8), 41007, 8443, 0);
}

SEC("classifier/setup/wan_udp_new_outbound_obeys_connectivity_change")
int testsetup_wan_udp_new_outbound_obeys_connectivity_change(
	struct __sk_buff *skb)
{
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;
	int ret;

	set_routing_fallback(outbound, false);
	if (set_test_outbound_connectivity(outbound, IPPROTO_UDP, 0))
		return DAER_TC_DROP;

	ret = do_tproxy_wan_egress(skb, ETH_HLEN, NULL);
	if (set_test_outbound_connectivity(outbound, IPPROTO_UDP, 1))
		return DAER_TC_DROP;
	return ret;
}

SEC("classifier/check/wan_udp_new_outbound_obeys_connectivity_change")
int testcheck_wan_udp_new_outbound_obeys_connectivity_change(
	struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAER_TC_DROP, 0);
}

// Blocked-event rate-limit regression. DAER_EVENT_BLOCKED (type 0) shares
// alive_block_rate_map with the per-outbound DAER_EVENT_BLOCKED_ALIVE
// domains. The reserved EVENT_RATE_KEY_BLOCKED slot must resolve inside the
// ARRAY (previously 0xFFFFFFFF exceeded max_entries, so every lookup
// failed and type-0 emissions were suppressed forever) and each key must
// keep an independent 1s budget.
SEC("classifier/pktgen/blocked_event_rate_limit")
int testpktgen_blocked_event_rate_limit(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 443);
}

SEC("classifier/setup/blocked_event_rate_limit")
int testsetup_blocked_event_rate_limit(struct __sk_buff *skb)
{
	return DAER_TC_PASS;
}

SEC("classifier/check/blocked_event_rate_limit")
int testcheck_blocked_event_rate_limit(struct __sk_buff *skb)
{
	__u32 alive_key = OUTBOUND_USER_DEFINED_MIN;
	__u32 blocked_key = EVENT_RATE_KEY_BLOCKED;
	__u64 now = bpf_ktime_get_ns();
	__u64 zero = 0;
	__u64 *last;

	// The type-0 slot must be resolvable; without it the limiter reports
	// "rate-limited" unconditionally and blocked events never emit.
	last = bpf_map_lookup_elem(&alive_block_rate_map, &blocked_key);
	if (!last) {
		bpf_printk("no alive_block_rate_map slot for blocked events\n");
		return DAER_TC_DROP;
	}

	// Start from a known state: put the alive key inside its 1s window
	// (fresh timestamp) and the type-0 key outside it (timestamp 0, the
	// preallocated ARRAY default; the write also fails when the slot is
	// out of bounds).
	if (bpf_map_update_elem(&alive_block_rate_map, &alive_key, &now,
				BPF_ANY)) {
		bpf_printk("cannot arm alive rate-limit slot\n");
		return DAER_TC_DROP;
	}
	if (bpf_map_update_elem(&alive_block_rate_map, &blocked_key, &zero,
				BPF_ANY)) {
		bpf_printk("cannot clear blocked rate-limit slot\n");
		return DAER_TC_DROP;
	}

	// Per-outbound budget: a second blocked-alive emission for the same
	// outbound within 1s must be suppressed.
	if (!blocked_event_rate_limited(alive_key)) {
		bpf_printk("alive rate-limit slot ignored its 1s window\n");
		return DAER_TC_DROP;
	}

	// Budget independence (alive -> blocked): the fresh alive timestamp
	// above must not throttle the type-0 key, so its first emission after
	// the 1s window is allowed. The test host has been up for at least 1s,
	// so the zeroed timestamp is always outside the window.
	if (blocked_event_rate_limited(blocked_key)) {
		bpf_printk("blocked rate-limit slot suppressed a clean emission\n");
		return DAER_TC_DROP;
	}

	// The type-0 key now honours its own 1s budget.
	if (!blocked_event_rate_limited(blocked_key)) {
		bpf_printk("blocked rate-limit slot ignored its 1s window\n");
		return DAER_TC_DROP;
	}

	// Budget independence (blocked -> alive), value-level: the type-0
	// emission above must not have refreshed the alive slot. The behaviour
	// check below cannot see a refresh - the fresh armed timestamp and a
	// rewritten one both throttle - so compare the stored value directly
	// with the armed timestamp: any write to the alive slot shows up here.
	last = bpf_map_lookup_elem(&alive_block_rate_map, &alive_key);
	if (!last) {
		bpf_printk("alive rate-limit slot vanished\n");
		return DAER_TC_DROP;
	}
	if (*last != now) {
		bpf_printk("blocked emission refreshed the alive rate-limit slot\n");
		return DAER_TC_DROP;
	}

	// Budget independence (blocked -> alive), behaviour-level: the type-0
	// emission above must not have reset the alive key's window.
	if (!blocked_event_rate_limited(alive_key)) {
		bpf_printk("blocked emission reset the alive rate-limit slot\n");
		return DAER_TC_DROP;
	}

	return DAER_TC_PASS;
}

