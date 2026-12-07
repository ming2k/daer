// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2022-2026, daer contributors

SEC("classifier/pktgen/lan_ingress_udp_first_fragment_listener")
int testpktgen_lan_ingress_udp_first_fragment_listener(struct __sk_buff *skb)
{
	return set_ipv4_udp_first_fragment(skb,
					   IPV4(192,168,0,1), IPV4(8,8,8,8),
					   5353, 1053);
}

SEC("classifier/setup/lan_ingress_udp_first_fragment_listener")
int testsetup_lan_ingress_udp_first_fragment_listener(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);
	return do_tproxy_lan_ingress(skb, 14);
}

SEC("classifier/check/lan_ingress_udp_first_fragment_listener")
int testcheck_lan_ingress_udp_first_fragment_listener(struct __sk_buff *skb)
{
	return check_redirect_with_listener_l4proto(skb, IPPROTO_UDP);
}

SEC("classifier/pktgen/lan_ingress_tcp_syn_first_fragment_listener")
int testpktgen_lan_ingress_tcp_syn_first_fragment_listener(struct __sk_buff *skb)
{
	return set_ipv4_tcp_first_fragment_with_flags(skb,
						      IPV4(192,168,0,1), IPV4(1,1,1,1),
						      19233, 443,
						      true, false, false);
}

SEC("classifier/setup/lan_ingress_tcp_syn_first_fragment_listener")
int testsetup_lan_ingress_tcp_syn_first_fragment_listener(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);
	return do_tproxy_lan_ingress(skb, 14);
}

SEC("classifier/check/lan_ingress_tcp_syn_first_fragment_listener")
int testcheck_lan_ingress_tcp_syn_first_fragment_listener(struct __sk_buff *skb)
{
	return check_redirect_with_listener_l4proto(skb, IPPROTO_TCP);
}

SEC("classifier/pktgen/lan_ingress_tcp_dscp_conn_state")
int testpktgen_lan_ingress_tcp_dscp_conn_state(struct __sk_buff *skb)
{
	return set_ipv4_tcp_fastpath_with_dscp(skb,
					   IPV4(192,168,0,1), IPV4(1,1,1,1),
					   19233, 443, 10);
}

SEC("classifier/setup/lan_ingress_tcp_dscp_conn_state")
int testsetup_lan_ingress_tcp_dscp_conn_state(struct __sk_buff *skb)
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

SEC("classifier/check/lan_ingress_tcp_dscp_conn_state")
int testcheck_lan_ingress_tcp_dscp_conn_state(struct __sk_buff *skb)
{
	return check_tcp_conn_state_ipv4_tcp_dscp(skb,
						  DAER_TC_REDIRECT,
						  IPV4(192,168,0,1), IPV4(1,1,1,1),
						  19233, 443,
						  OUTBOUND_USER_DEFINED_MIN,
						  0, 10, true);
}

SEC("classifier/pktgen/routing_epoch_slot_zero_handoff")
int testpktgen_routing_epoch_slot_zero_handoff(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb,
			    IPV4(192,168,0,10), IPV4(1,1,1,1),
			    24560, 443);
}

SEC("classifier/setup/routing_epoch_slot_zero_handoff")
int testsetup_routing_epoch_slot_zero_handoff(struct __sk_buff *skb)
{
	return setup_routing_epoch_lan_ingress(skb, 0);
}

SEC("classifier/check/routing_epoch_slot_zero_handoff")
int testcheck_routing_epoch_slot_zero_handoff(struct __sk_buff *skb)
{
	return check_routing_epoch_lan_ingress(skb, DAER_TC_REDIRECT,
						   IPV4(192,168,0,10), IPV4(1,1,1,1),
						   24560, 443,
						   OUTBOUND_USER_DEFINED_MIN,
						   routing_epoch_slot_encode(0));
}

SEC("classifier/pktgen/routing_epoch_slot_one_handoff")
int testpktgen_routing_epoch_slot_one_handoff(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb,
			    IPV4(192,168,0,11), IPV4(1,1,1,1),
			    24561, 443);
}

SEC("classifier/setup/routing_epoch_slot_one_handoff")
int testsetup_routing_epoch_slot_one_handoff(struct __sk_buff *skb)
{
	return setup_routing_epoch_lan_ingress(skb, 1);
}

SEC("classifier/check/routing_epoch_slot_one_handoff")
int testcheck_routing_epoch_slot_one_handoff(struct __sk_buff *skb)
{
	return check_routing_epoch_lan_ingress(skb, DAER_TC_REDIRECT,
						   IPV4(192,168,0,11), IPV4(1,1,1,1),
						   24561, 443,
						   OUTBOUND_USER_DEFINED_MIN + 1,
						   routing_epoch_slot_encode(1));
}

SEC("classifier/pktgen/routing_epoch_domain_projection_slot_zero")
int testpktgen_routing_epoch_domain_projection_slot_zero(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(198,51,100,20),
			    19233, 443);
}

SEC("classifier/setup/routing_epoch_domain_projection_slot_zero")
int testsetup_routing_epoch_domain_projection_slot_zero(struct __sk_buff *skb)
{
	return setup_routing_epoch_domain_lan_ingress(skb, 0);
}

SEC("classifier/check/routing_epoch_domain_projection_slot_zero")
int testcheck_routing_epoch_domain_projection_slot_zero(struct __sk_buff *skb)
{
	return check_routing_epoch_lan_ingress(
		skb, DAER_TC_REDIRECT, IPV4(192,168,0,1),
		IPV4(198,51,100,20), 19233, 443, OUTBOUND_USER_DEFINED_MIN,
		routing_epoch_slot_encode(0));
}

SEC("classifier/pktgen/routing_epoch_domain_projection_slot_one")
int testpktgen_routing_epoch_domain_projection_slot_one(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(198,51,100,20),
			    19233, 443);
}

SEC("classifier/setup/routing_epoch_domain_projection_slot_one")
int testsetup_routing_epoch_domain_projection_slot_one(struct __sk_buff *skb)
{
	return setup_routing_epoch_domain_lan_ingress(skb, 1);
}

SEC("classifier/check/routing_epoch_domain_projection_slot_one")
int testcheck_routing_epoch_domain_projection_slot_one(struct __sk_buff *skb)
{
	return check_routing_epoch_lan_ingress(
		skb, DAER_TC_REDIRECT, IPV4(192,168,0,1),
		IPV4(198,51,100,20), 19233, 443, OUTBOUND_USER_DEFINED_MIN + 2,
		routing_epoch_slot_encode(1));
}

SEC("classifier/pktgen/lan_ingress_tcp_ipv6_dscp_conn_state")
int testpktgen_lan_ingress_tcp_ipv6_dscp_conn_state(struct __sk_buff *skb)
{
	return set_ipv6_tcp_fastpath_with_dscp(skb,
					   0x20010db8, 0, 0, 0x10,
					   0x26064700, 0, 0, 0x1111,
					   19233, 443, 10);
}

SEC("classifier/setup/lan_ingress_tcp_ipv6_dscp_conn_state")
int testsetup_lan_ingress_tcp_ipv6_dscp_conn_state(struct __sk_buff *skb)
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

SEC("classifier/check/lan_ingress_tcp_ipv6_dscp_conn_state")
int testcheck_lan_ingress_tcp_ipv6_dscp_conn_state(struct __sk_buff *skb)
{
	return check_tcp_conn_state_ipv6_tcp_dscp(skb,
						  DAER_TC_REDIRECT,
						  0x20010db8, 0, 0, 0x10,
						  0x26064700, 0, 0, 0x1111,
						  19233, 443,
						  OUTBOUND_USER_DEFINED_MIN,
						  0, 10, true);
}

SEC("classifier/pktgen/lan_ingress_udp_dscp_conn_state")
int testpktgen_lan_ingress_udp_dscp_conn_state(struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(skb,
					   IPV4(192,168,0,1), IPV4(1,1,1,1),
					   24567, 443, 10);
}

SEC("classifier/setup/lan_ingress_udp_dscp_conn_state")
int testsetup_lan_ingress_udp_dscp_conn_state(struct __sk_buff *skb)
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

SEC("classifier/check/lan_ingress_udp_dscp_conn_state")
int testcheck_lan_ingress_udp_dscp_conn_state(struct __sk_buff *skb)
{
	return check_udp_conn_state_ipv4_udp_dscp(skb,
						  DAER_TC_REDIRECT,
						  IPV4(192,168,0,1), IPV4(1,1,1,1),
						  24567, 443,
						  OUTBOUND_USER_DEFINED_MIN,
						  0, 10, true);
}

SEC("classifier/pktgen/lan_ingress_udp_ipv6_dscp_conn_state")
int testpktgen_lan_ingress_udp_ipv6_dscp_conn_state(struct __sk_buff *skb)
{
	return set_ipv6_udp_fastpath_with_dscp(skb,
					   0x20010db8, 0, 0, 0x10,
					   0x26064700, 0, 0, 0x1111,
					   24567, 443, 10);
}

SEC("classifier/setup/lan_ingress_udp_ipv6_dscp_conn_state")
int testsetup_lan_ingress_udp_ipv6_dscp_conn_state(struct __sk_buff *skb)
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

SEC("classifier/check/lan_ingress_udp_ipv6_dscp_conn_state")
int testcheck_lan_ingress_udp_ipv6_dscp_conn_state(struct __sk_buff *skb)
{
	return check_udp_conn_state_ipv6_udp_dscp(skb,
						  DAER_TC_REDIRECT,
						  0x20010db8, 0, 0, 0x10,
						  0x26064700, 0, 0, 0x1111,
						  24567, 443,
						  OUTBOUND_USER_DEFINED_MIN,
						  0, 10, true);
}

SEC("classifier/pktgen/wan_egress_udp_first_fragment_listener")
int testpktgen_wan_egress_udp_first_fragment_listener(struct __sk_buff *skb)
{
	return set_ipv4_udp_first_fragment(skb,
					   IPV4(127,0,0,1), IPV4(8,8,4,4),
					   45678, 2053);
}

SEC("classifier/setup/wan_egress_udp_first_fragment_listener")
int testsetup_wan_egress_udp_first_fragment_listener(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);
	bpf_tail_call(skb, &entry_call_map, 0);
	return DAER_TC_PASS;
}

SEC("classifier/check/wan_egress_udp_first_fragment_listener")
int testcheck_wan_egress_udp_first_fragment_listener(struct __sk_buff *skb)
{
	return check_redirect_with_listener_l4proto(skb, IPPROTO_UDP);
}

SEC("classifier/pktgen/lan_ingress_udp_non_initial_fragment_passthrough")
int testpktgen_lan_ingress_udp_non_initial_fragment_passthrough(struct __sk_buff *skb)
{
	return set_ipv4_udp_non_initial_fragment(skb,
						 IPV4(192,168,0,1), IPV4(8,8,8,8));
}

SEC("classifier/setup/lan_ingress_udp_non_initial_fragment_passthrough")
int testsetup_lan_ingress_udp_non_initial_fragment_passthrough(struct __sk_buff *skb)
{
	return do_tproxy_lan_ingress(skb, 14);
}

SEC("classifier/check/lan_ingress_udp_non_initial_fragment_passthrough")
int testcheck_lan_ingress_udp_non_initial_fragment_passthrough(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAER_TC_PASS, 0);
}

SEC("classifier/pktgen/wan_egress_udp_non_initial_fragment_passthrough")
int testpktgen_wan_egress_udp_non_initial_fragment_passthrough(struct __sk_buff *skb)
{
	return set_ipv4_udp_non_initial_fragment(skb,
						 IPV4(127,0,0,1), IPV4(8,8,4,4));
}

SEC("classifier/setup/wan_egress_udp_non_initial_fragment_passthrough")
int testsetup_wan_egress_udp_non_initial_fragment_passthrough(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return DAER_TC_PASS;
}

SEC("classifier/check/wan_egress_udp_non_initial_fragment_passthrough")
int testcheck_wan_egress_udp_non_initial_fragment_passthrough(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAER_TC_CONTINUE, 0);
}

SEC("classifier/pktgen/wan_egress_direct_mark_reroute")
int testpktgen_wan_egress_direct_mark_reroute(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb,
			    IPV4(192,168,0,1), IPV4(9,9,9,9),
			    24567, 80);
}

SEC("classifier/setup/wan_egress_direct_mark_reroute")
int testsetup_wan_egress_direct_mark_reroute(struct __sk_buff *skb)
{
	struct tuples_key key = {};
	struct tcphdr tcph = {};
	__u8 outbound = OUTBOUND_DIRECT;
	__u32 mark = TPROXY_MARK;
	__u8 must = 0;

	key.sip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,0,1));
	key.dip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(9,9,9,9));
	key.sport = bpf_htons(24567);
	key.dport = bpf_htons(80);
	key.l4proto = IPPROTO_TCP;
	tcph.syn = true;

	if (!mark_tcp_seen(&key, &tcph, false,
			   &outbound, &mark, &must, NULL,
			   0, NULL, 0, ROUTING_EPOCH_SLOT_UNKNOWN))
		return DAER_TC_DROP;

	return DAER_TC_PASS;
}

SEC("classifier/check/wan_egress_direct_mark_reroute")
int testcheck_wan_egress_direct_mark_reroute(struct __sk_buff *skb)
{
	return check_tcp_conn_state_ipv4_tcp(skb,
					     DAER_TC_PASS,
					     IPV4(192,168,0,1), IPV4(9,9,9,9),
					     24567, 80,
					     OUTBOUND_DIRECT,
					     TPROXY_MARK,
					     true);
}

SEC("classifier/pktgen/conntrack_args_scratch_reset")
int testpktgen_conntrack_args_scratch_reset(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb,
			    IPV4(192,168,0,1), IPV4(1,1,1,1),
			    19233, 443);
}

SEC("classifier/setup/conntrack_args_scratch_reset")
int testsetup_conntrack_args_scratch_reset(struct __sk_buff *skb)
{
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;
	__u32 mark = 0x12345678;
	__u8 must = 1;
	char pname[TASK_COMM_LEN] = "conntrack-test";
	struct daer_percpu_scratch *percpu = get_percpu_scratch();

	if (!percpu)
		return DAER_TC_DROP;
	struct conntrack_args *args = &percpu->conntrack_args;

	conntrack_args_set(args, &outbound, &mark, &must, NULL, 11, pname, 99,
			   ROUTING_EPOCH_SLOT_UNKNOWN);
	conntrack_args_set(args, NULL, NULL, NULL, NULL, 0, NULL, 0,
			   ROUTING_EPOCH_SLOT_UNKNOWN);

	if (args->flags != 0) {
		bpf_printk("args->flags(%u) != 0\n", args->flags);
		return DAER_TC_DROP;
	}
	if (args->dscp != 0) {
		bpf_printk("args->dscp(%u) != 0\n", args->dscp);
		return DAER_TC_DROP;
	}
	if (args->flags & CT_ARGS_HAS_PNAME) {
		bpf_printk("args->flags reports a pname\n");
		return DAER_TC_DROP;
	}
	for (int i = 0; i < TASK_COMM_LEN; i++) {
		if (args->pname[i] != 0) {
			bpf_printk("args->pname[%d](%u) != 0\n", i,
				   args->pname[i]);
			return DAER_TC_DROP;
		}
	}
	if (args->pid != 0) {
		bpf_printk("args->pid(%u) != 0\n", args->pid);
		return DAER_TC_DROP;
	}

	return DAER_TC_PASS;
}

SEC("classifier/check/conntrack_args_scratch_reset")
int testcheck_conntrack_args_scratch_reset(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAER_TC_PASS, 0);
}

