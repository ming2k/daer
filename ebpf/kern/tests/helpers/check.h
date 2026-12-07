// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2022-2026, daer contributors

static __always_inline int
check_status_and_mark(struct __sk_buff *skb,
		      __u32 expected_status_code,
		      __u32 expected_mark)
{
	__u32 *status_code;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + sizeof(*status_code) > data_end) {
		bpf_printk("data + sizeof(*status_code) > data_end\n");
		return DAER_TC_DROP;
	}

	status_code = data;
	if (*status_code != expected_status_code) {
		bpf_printk("status_code(%d) != %d\n", *status_code,
			   expected_status_code);
		return DAER_TC_DROP;
	}

	if (skb->mark != expected_mark) {
		bpf_printk("skb->mark(%d) != %d\n", skb->mark, expected_mark);
		return DAER_TC_DROP;
	}

	return DAER_TC_PASS;
}

static __always_inline int
check_redirect_non_syn_tcp(struct __sk_buff *skb)
{
	__u32 *status_code;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + sizeof(*status_code) > data_end) {
		bpf_printk("data + sizeof(*status_code) > data_end\n");
		return DAER_TC_DROP;
	}

	status_code = data;
	if (*status_code != DAER_TC_REDIRECT) {
		bpf_printk("status_code(%d) != DAER_TC_REDIRECT\n", *status_code);
		return DAER_TC_DROP;
	}

	/* The high nibble of cb[0] carries the listener kind (`set_tproxy_cb`), and
	 * `tproxy_daer0peer_ingress` reads the mark the same way: masked. Asserting
	 * equality rejected every redirect the datapath produced. */
	if ((skb->cb[0] & 0x0fffffff) != TPROXY_MARK) {
		bpf_printk("skb->cb[0] & 0x0fffffff != TPROXY_MARK\n");
		return DAER_TC_DROP;
	}

	if (skb->cb[1] != 0) {
		bpf_printk("skb->cb[1] != 0 for non-syn tcp\n");
		return DAER_TC_DROP;
	}

	return DAER_TC_PASS;
}

static __always_inline int
check_redirect_with_listener_l4proto(struct __sk_buff *skb,
				     __u8 expected_listener_l4proto)
{
	__u32 *status_code;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + sizeof(*status_code) > data_end) {
		bpf_printk("data + sizeof(*status_code) > data_end\n");
		return DAER_TC_DROP;
	}

	status_code = data;
	if (*status_code != DAER_TC_REDIRECT) {
		bpf_printk("status_code(%d) != DAER_TC_REDIRECT\n", *status_code);
		return DAER_TC_DROP;
	}

	/* The high nibble of cb[0] carries the listener kind (`set_tproxy_cb`), and
	 * `tproxy_daer0peer_ingress` reads the mark the same way: masked. Asserting
	 * equality rejected every redirect the datapath produced. */
	if ((skb->cb[0] & 0x0fffffff) != TPROXY_MARK) {
		bpf_printk("skb->cb[0] & 0x0fffffff != TPROXY_MARK\n");
		return DAER_TC_DROP;
	}

	if (skb->cb[1] != expected_listener_l4proto) {
		bpf_printk("skb->cb[1](%d) != %d\n", skb->cb[1],
			   expected_listener_l4proto);
		return DAER_TC_DROP;
	}

	return DAER_TC_PASS;
}

static __always_inline int
check_redirect_with_listener_l4proto_and_track_ipv4(struct __sk_buff *skb,
						    __u8 expected_listener_l4proto,
						    __u8 expected_from_wan)
{
	__u32 *status_code;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + sizeof(*status_code) > data_end) {
		bpf_printk("data + sizeof(*status_code) > data_end\n");
		return DAER_TC_DROP;
	}

	status_code = data;
	if (*status_code != DAER_TC_REDIRECT) {
		bpf_printk("status_code(%d) != DAER_TC_REDIRECT\n", *status_code);
		return DAER_TC_DROP;
	}

	/* The high nibble of cb[0] carries the listener kind (`set_tproxy_cb`), and
	 * `tproxy_daer0peer_ingress` reads the mark the same way: masked. Asserting
	 * equality rejected every redirect the datapath produced. */
	if ((skb->cb[0] & 0x0fffffff) != TPROXY_MARK) {
		bpf_printk("skb->cb[0] & 0x0fffffff != TPROXY_MARK\n");
		return DAER_TC_DROP;
	}

	if (skb->cb[1] != expected_listener_l4proto) {
		bpf_printk("skb->cb[1](%d) != %d\n", skb->cb[1],
			   expected_listener_l4proto);
		return DAER_TC_DROP;
	}

	struct ethhdr *eth = data + sizeof(*status_code);
	if ((void *)(eth + 1) > data_end) {
		bpf_printk("data + sizeof(*eth) > data_end\n");
		return DAER_TC_DROP;
	}
	if (eth->h_proto != bpf_htons(ETH_P_IP)) {
		bpf_printk("eth->h_proto != ETH_P_IP\n");
		return DAER_TC_DROP;
	}

	struct iphdr *ip = (void *)eth + ETH_HLEN;
	if ((void *)(ip + 1) > data_end) {
		bpf_printk("data + sizeof(*ip) > data_end\n");
		return DAER_TC_DROP;
	}

	struct redirect_tuple tuple = {};
	tuple.sip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	tuple.sip.u6_addr32[3] = ip->saddr;
	tuple.dip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	tuple.dip.u6_addr32[3] = ip->daddr;

	struct redirect_entry *entry =
		bpf_map_lookup_elem(&redirect_track, &tuple);
	if (!entry) {
		bpf_printk("redirect_track entry missing\n");
		return DAER_TC_DROP;
	}
	if (entry->from_wan != expected_from_wan) {
		bpf_printk("entry->from_wan(%d) != %d\n", entry->from_wan,
			   expected_from_wan);
		return DAER_TC_DROP;
	}
	if (entry->last_seen_ns == 0) {
		bpf_printk("entry->last_seen_ns == 0\n");
		return DAER_TC_DROP;
	}

	return DAER_TC_PASS;
}

static __always_inline int
check_tcp_conn_state_ipv4_tcp(struct __sk_buff *skb,
			      __u32 expected_status_code,
			      __u32 saddr, __u32 daddr,
			      __u16 sport, __u16 dport,
			      __u8 expected_outbound,
			      __u32 expected_mark,
			      bool expect_eth)
{
	__u32 *status_code;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + sizeof(*status_code) > data_end) {
		bpf_printk("data + sizeof(*status_code) > data_end\n");
		return DAER_TC_DROP;
	}

	status_code = data;
	if (*status_code != expected_status_code) {
		bpf_printk("status_code(%d) != %d\n", *status_code, expected_status_code);
		return DAER_TC_DROP;
	}

	struct iphdr *ip;

	if (expect_eth) {
		struct ethhdr *eth = data + sizeof(*status_code);
		if ((void *)(eth + 1) > data_end) {
			bpf_printk("data + sizeof(*eth) > data_end\n");
			return DAER_TC_DROP;
		}
		if (eth->h_proto != bpf_htons(ETH_P_IP)) {
			bpf_printk("eth->h_proto != ETH_P_IP\n");
			return DAER_TC_DROP;
		}
		ip = (void *)eth + ETH_HLEN;
	} else {
		ip = data + sizeof(*status_code);
	}

	if ((void *)(ip + 1) > data_end) {
		bpf_printk("data + sizeof(*ip) > data_end\n");
		return DAER_TC_DROP;
	}
	if (ip->protocol != IPPROTO_TCP) {
		bpf_printk("ip->protocol != IPPROTO_TCP\n");
		return DAER_TC_DROP;
	}

	struct tcphdr *tcp = (void *)ip + IP4_HLEN;
	if ((void *)(tcp + 1) > data_end) {
		bpf_printk("data + sizeof(*tcp) > data_end\n");
		return DAER_TC_DROP;
	}

	struct tuples tuples = {};
	tuples.five.sip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	tuples.five.sip.u6_addr32[3] = ip->saddr;
	tuples.five.dip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	tuples.five.dip.u6_addr32[3] = ip->daddr;
	tuples.five.sport = tcp->source;
	tuples.five.dport = tcp->dest;
	tuples.five.l4proto = ip->protocol;

	struct conn_state *conn_state;
	conn_state = bpf_map_lookup_elem(&conn_state_map, &tuples.five);
	if (!conn_state) {
		bpf_printk("conn_state == NULL\n");
		return DAER_TC_DROP;
	}

	if (conn_state->meta.data.has_routing == 0) {
		bpf_printk("conn_state->meta.data.has_routing == 0\n");
		return DAER_TC_DROP;
	}

	if (conn_state->meta.data.outbound != expected_outbound) {
		bpf_printk("conn_state->meta.data.outbound(%d) != %d\n",
			   conn_state->meta.data.outbound, expected_outbound);
		return DAER_TC_DROP;
	}

	if (conn_state->meta.data.mark != expected_mark) {
		bpf_printk("conn_state->meta.data.mark(%d) != %d\n",
			   conn_state->meta.data.mark, expected_mark);
		return DAER_TC_DROP;
	}

	return DAER_TC_PASS;
}

static __always_inline int
check_tcp_conn_state_ipv4_tcp_dscp(struct __sk_buff *skb,
				   __u32 expected_status_code,
				   __u32 saddr, __u32 daddr,
				   __u16 sport, __u16 dport,
				   __u8 expected_outbound,
				   __u32 expected_mark,
				   __u8 expected_dscp,
				   bool expect_eth)
{
	__u32 *status_code;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + sizeof(*status_code) > data_end) {
		bpf_printk("data + sizeof(*status_code) > data_end\n");
		return DAER_TC_DROP;
	}

	status_code = data;
	if (*status_code != expected_status_code) {
		bpf_printk("status_code(%d) != %d\n", *status_code, expected_status_code);
		return DAER_TC_DROP;
	}

	struct iphdr *ip;

	if (expect_eth) {
		struct ethhdr *eth = data + sizeof(*status_code);
		if ((void *)(eth + 1) > data_end) {
			bpf_printk("data + sizeof(*eth) > data_end\n");
			return DAER_TC_DROP;
		}
		if (eth->h_proto != bpf_htons(ETH_P_IP)) {
			bpf_printk("eth->h_proto != ETH_P_IP\n");
			return DAER_TC_DROP;
		}
		ip = (void *)eth + ETH_HLEN;
	} else {
		ip = data + sizeof(*status_code);
	}

	if ((void *)(ip + 1) > data_end) {
		bpf_printk("data + sizeof(*ip) > data_end\n");
		return DAER_TC_DROP;
	}
	if (ip->protocol != IPPROTO_TCP) {
		bpf_printk("ip->protocol != IPPROTO_TCP\n");
		return DAER_TC_DROP;
	}

	struct tcphdr *tcp = (void *)ip + IP4_HLEN;
	if ((void *)(tcp + 1) > data_end) {
		bpf_printk("data + sizeof(*tcp) > data_end\n");
		return DAER_TC_DROP;
	}

	struct tuples tuples = {};
	tuples.five.sip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	tuples.five.sip.u6_addr32[3] = ip->saddr;
	tuples.five.dip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	tuples.five.dip.u6_addr32[3] = ip->daddr;
	tuples.five.sport = tcp->source;
	tuples.five.dport = tcp->dest;
	tuples.five.l4proto = ip->protocol;

	struct conn_state *conn_state;
	conn_state = bpf_map_lookup_elem(&conn_state_map, &tuples.five);
	if (!conn_state) {
		bpf_printk("conn_state == NULL\n");
		return DAER_TC_DROP;
	}

	if (conn_state->meta.data.has_routing == 0) {
		bpf_printk("conn_state->meta.data.has_routing == 0\n");
		return DAER_TC_DROP;
	}

	if (conn_state->meta.data.outbound != expected_outbound) {
		bpf_printk("conn_state->meta.data.outbound(%d) != %d\n",
			   conn_state->meta.data.outbound, expected_outbound);
		return DAER_TC_DROP;
	}

	if (conn_state->meta.data.mark != expected_mark) {
		bpf_printk("conn_state->meta.data.mark(%d) != %d\n",
			   conn_state->meta.data.mark, expected_mark);
		return DAER_TC_DROP;
	}

	if (conn_state->meta.data.dscp != expected_dscp) {
		bpf_printk("conn_state->meta.data.dscp(%d) != %d\n",
			   conn_state->meta.data.dscp, expected_dscp);
		return DAER_TC_DROP;
	}

	return DAER_TC_PASS;
}

static __always_inline int
check_tcp_conn_state_ipv6_tcp_dscp(struct __sk_buff *skb,
				   __u32 expected_status_code,
				   __u32 saddr0, __u32 saddr1, __u32 saddr2, __u32 saddr3,
				   __u32 daddr0, __u32 daddr1, __u32 daddr2, __u32 daddr3,
				   __u16 sport, __u16 dport,
				   __u8 expected_outbound,
				   __u32 expected_mark,
				   __u8 expected_dscp,
				   bool expect_eth)
{
	__u32 *status_code;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + sizeof(*status_code) > data_end) {
		bpf_printk("data + sizeof(*status_code) > data_end\n");
		return DAER_TC_DROP;
	}

	status_code = data;
	if (*status_code != expected_status_code) {
		bpf_printk("status_code(%d) != %d\n", *status_code, expected_status_code);
		return DAER_TC_DROP;
	}

	struct ipv6hdr *ip6;

	if (expect_eth) {
		struct ethhdr *eth = data + sizeof(*status_code);
		if ((void *)(eth + 1) > data_end) {
			bpf_printk("data + sizeof(*eth) > data_end\n");
			return DAER_TC_DROP;
		}
		if (eth->h_proto != bpf_htons(ETH_P_IPV6)) {
			bpf_printk("eth->h_proto != ETH_P_IPV6\n");
			return DAER_TC_DROP;
		}
		ip6 = (void *)eth + ETH_HLEN;
	} else {
		ip6 = data + sizeof(*status_code);
	}

	if ((void *)(ip6 + 1) > data_end) {
		bpf_printk("data + sizeof(*ip6) > data_end\n");
		return DAER_TC_DROP;
	}
	if (ip6->nexthdr != IPPROTO_TCP) {
		bpf_printk("ip6->nexthdr != IPPROTO_TCP\n");
		return DAER_TC_DROP;
	}

	struct tcphdr *tcp = (void *)ip6 + IP6_HLEN;
	if ((void *)(tcp + 1) > data_end) {
		bpf_printk("data + sizeof(*tcp) > data_end\n");
		return DAER_TC_DROP;
	}

	if (ip6->saddr.in6_u.u6_addr32[0] != bpf_htonl(saddr0) ||
	    ip6->saddr.in6_u.u6_addr32[1] != bpf_htonl(saddr1) ||
	    ip6->saddr.in6_u.u6_addr32[2] != bpf_htonl(saddr2) ||
	    ip6->saddr.in6_u.u6_addr32[3] != bpf_htonl(saddr3)) {
		bpf_printk("ip6->saddr mismatch\n");
		return DAER_TC_DROP;
	}
	if (ip6->daddr.in6_u.u6_addr32[0] != bpf_htonl(daddr0) ||
	    ip6->daddr.in6_u.u6_addr32[1] != bpf_htonl(daddr1) ||
	    ip6->daddr.in6_u.u6_addr32[2] != bpf_htonl(daddr2) ||
	    ip6->daddr.in6_u.u6_addr32[3] != bpf_htonl(daddr3)) {
		bpf_printk("ip6->daddr mismatch\n");
		return DAER_TC_DROP;
	}

	struct tuples tuples = {};
	__builtin_memcpy(&tuples.five.sip, &ip6->saddr, sizeof(ip6->saddr));
	__builtin_memcpy(&tuples.five.dip, &ip6->daddr, sizeof(ip6->daddr));
	tuples.five.sport = tcp->source;
	tuples.five.dport = tcp->dest;
	tuples.five.l4proto = ip6->nexthdr;

	struct conn_state *conn_state;
	conn_state = bpf_map_lookup_elem(&conn_state_map, &tuples.five);
	if (!conn_state) {
		bpf_printk("conn_state == NULL\n");
		return DAER_TC_DROP;
	}

	if (conn_state->meta.data.has_routing == 0) {
		bpf_printk("conn_state->meta.data.has_routing == 0\n");
		return DAER_TC_DROP;
	}

	if (conn_state->meta.data.outbound != expected_outbound) {
		bpf_printk("conn_state->meta.data.outbound(%d) != %d\n",
			   conn_state->meta.data.outbound, expected_outbound);
		return DAER_TC_DROP;
	}

	if (conn_state->meta.data.mark != expected_mark) {
		bpf_printk("conn_state->meta.data.mark(%d) != %d\n",
			   conn_state->meta.data.mark, expected_mark);
		return DAER_TC_DROP;
	}

	if (conn_state->meta.data.dscp != expected_dscp) {
		bpf_printk("conn_state->meta.data.dscp(%d) != %d\n",
			   conn_state->meta.data.dscp, expected_dscp);
		return DAER_TC_DROP;
	}

	return DAER_TC_PASS;
}

static __always_inline int
check_routing_ipv4_tcp_state(struct __sk_buff *skb,
			     __u32 expected_status_code,
			     __u32 saddr, __u32 daddr,
			     __u16 sport, __u16 dport,
			     __u8 expected_outbound,
			     __u32 expected_mark,
			     bool expect_eth)
{
	__u32 *status_code;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + sizeof(*status_code) > data_end) {
		bpf_printk("data + sizeof(*status_code) > data_end\n");
		return DAER_TC_DROP;
	}

	status_code = data;
	if (*status_code != expected_status_code) {
		bpf_printk("status_code(%d) != %d\n", *status_code, expected_status_code);
		return DAER_TC_DROP;
	}

	if (expected_status_code == DAER_TC_REDIRECT) {
		if ((skb->cb[0] & 0x0fffffff) != TPROXY_MARK) {
			bpf_printk("skb->cb[0] & 0x0fffffff != TPROXY_MARK\n");
			return DAER_TC_DROP;
		}

		if (skb->cb[1] != IPPROTO_TCP) {
			bpf_printk("skb->cb[1] != IPPROTO_TCP\n");
			return DAER_TC_DROP;
		}

	}

	struct iphdr *ip;

	if (expect_eth) {
		struct ethhdr *eth = data + sizeof(*status_code);
		if ((void *)(eth + 1) > data_end) {
			bpf_printk("data + sizeof(*eth) > data_end\n");
			return DAER_TC_DROP;
		}
		if (eth->h_proto != bpf_htons(ETH_P_IP)) {
			bpf_printk("eth->h_proto != ETH_P_IP\n");
			return DAER_TC_DROP;
		}
		ip = (void *)eth + ETH_HLEN;
	} else {
		ip = data + sizeof(*status_code);
	}

	if ((void *)(ip + 1) > data_end) {
		bpf_printk("data + sizeof(*ip) > data_end\n");
		return DAER_TC_DROP;
	}
	if (ip->protocol != IPPROTO_TCP) {
		bpf_printk("ip->protocol != IPPROTO_TCP\n");
		return DAER_TC_DROP;
	}
	if (ip->saddr != bpf_htonl(saddr)) {
		bpf_printk("ip->saddr != %pI4\n", &saddr);
		return DAER_TC_DROP;
	}
	if (ip->daddr != bpf_htonl(daddr)) {
		bpf_printk("ip->daddr != %pI4\n", &daddr);
		return DAER_TC_DROP;
	}

	struct tcphdr *tcp = (void *)ip + IP4_HLEN;
	if ((void *)(tcp + 1) > data_end) {
		bpf_printk("data + sizeof(*tcp) > data_end\n");
		return DAER_TC_DROP;
	}
	if (tcp->source != bpf_htons(sport)) {
		bpf_printk("tcp->source != %d\n", sport);
		return DAER_TC_DROP;
	}
	if (tcp->dest != bpf_htons(dport)) {
		bpf_printk("tcp->dest != %d\n", dport);
		return DAER_TC_DROP;
	}

	if (expected_status_code == DAER_TC_REDIRECT) {
		struct tuples tuples = {};
		tuples.five.sip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
		tuples.five.sip.u6_addr32[3] = ip->saddr;
		tuples.five.dip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
		tuples.five.dip.u6_addr32[3] = ip->daddr;
		tuples.five.sport = tcp->source;
		tuples.five.dport = tcp->dest;
		tuples.five.l4proto = ip->protocol;

		// Scheme3: Read routing result from conn_state_map instead of routing_tuples_map
		struct conn_state *conn_state;
		conn_state = bpf_map_lookup_elem(&conn_state_map, &tuples.five);
		if (!conn_state) {
			bpf_printk("conn_state == NULL\n");
			return DAER_TC_DROP;
		}

		if (conn_state->meta.data.has_routing == 0) {
			bpf_printk("conn_state->meta.data.has_routing == 0\n");
			return DAER_TC_DROP;
		}

		if (conn_state->meta.data.outbound != expected_outbound) {
			bpf_printk("conn_state->meta.data.outbound(%d) != %d\n",
				   conn_state->meta.data.outbound, expected_outbound);
			return DAER_TC_DROP;
		}

		if (conn_state->meta.data.mark != expected_mark) {
			bpf_printk("conn_state->meta.data.mark(%d) != %d\n",
				   conn_state->meta.data.mark, expected_mark);
			return DAER_TC_DROP;
		}
	}

	return DAER_TC_PASS;
}

static __always_inline int
check_udp_conn_state_ipv4_udp_dscp(struct __sk_buff *skb,
				   __u32 expected_status_code,
				   __u32 saddr, __u32 daddr,
				   __u16 sport, __u16 dport,
				   __u8 expected_outbound,
				   __u32 expected_mark,
				   __u8 expected_dscp,
				   bool expect_eth)
{
	__u32 *status_code;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + sizeof(*status_code) > data_end) {
		bpf_printk("data + sizeof(*status_code) > data_end\n");
		return DAER_TC_DROP;
	}

	status_code = data;
	if (*status_code != expected_status_code) {
		bpf_printk("status_code(%d) != %d\n", *status_code, expected_status_code);
		return DAER_TC_DROP;
	}

	struct iphdr *ip;

	if (expect_eth) {
		struct ethhdr *eth = data + sizeof(*status_code);
		if ((void *)(eth + 1) > data_end) {
			bpf_printk("data + sizeof(*eth) > data_end\n");
			return DAER_TC_DROP;
		}
		if (eth->h_proto != bpf_htons(ETH_P_IP)) {
			bpf_printk("eth->h_proto != ETH_P_IP\n");
			return DAER_TC_DROP;
		}
		ip = (void *)eth + ETH_HLEN;
	} else {
		ip = data + sizeof(*status_code);
	}

	if ((void *)(ip + 1) > data_end) {
		bpf_printk("data + sizeof(*ip) > data_end\n");
		return DAER_TC_DROP;
	}
	if (ip->protocol != IPPROTO_UDP) {
		bpf_printk("ip->protocol != IPPROTO_UDP\n");
		return DAER_TC_DROP;
	}

	struct udphdr *udp = (void *)ip + IP4_HLEN;
	if ((void *)(udp + 1) > data_end) {
		bpf_printk("data + sizeof(*udp) > data_end\n");
		return DAER_TC_DROP;
	}

	struct tuples tuples = {};
	tuples.five.sip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	tuples.five.sip.u6_addr32[3] = ip->saddr;
	tuples.five.dip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	tuples.five.dip.u6_addr32[3] = ip->daddr;
	tuples.five.sport = udp->source;
	tuples.five.dport = udp->dest;
	tuples.five.l4proto = ip->protocol;

	struct conn_state *conn_state;
	conn_state = bpf_map_lookup_elem(&conn_state_map, &tuples.five);
	if (!conn_state) {
		bpf_printk("conn_state == NULL\n");
		return DAER_TC_DROP;
	}

	if (conn_state->meta.data.has_routing == 0) {
		bpf_printk("conn_state->meta.data.has_routing == 0\n");
		return DAER_TC_DROP;
	}

	if (conn_state->meta.data.outbound != expected_outbound) {
		bpf_printk("conn_state->meta.data.outbound(%d) != %d\n",
			   conn_state->meta.data.outbound, expected_outbound);
		return DAER_TC_DROP;
	}

	if (conn_state->meta.data.mark != expected_mark) {
		bpf_printk("conn_state->meta.data.mark(%d) != %d\n",
			   conn_state->meta.data.mark, expected_mark);
		return DAER_TC_DROP;
	}

	if (conn_state->meta.data.dscp != expected_dscp) {
		bpf_printk("conn_state->meta.data.dscp(%d) != %d\n",
			   conn_state->meta.data.dscp, expected_dscp);
		return DAER_TC_DROP;
	}

	return DAER_TC_PASS;
}

static __always_inline int
check_routing_ipv6_tcp_state(struct __sk_buff *skb,
			     __u32 expected_status_code,
			     __u32 saddr0, __u32 saddr1, __u32 saddr2, __u32 saddr3,
			     __u32 daddr0, __u32 daddr1, __u32 daddr2, __u32 daddr3,
			     __u16 sport, __u16 dport,
			     __u8 expected_outbound,
			     __u32 expected_mark,
			     bool expect_eth)
{
	__u32 *status_code;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + sizeof(*status_code) > data_end) {
		bpf_printk("data + sizeof(*status_code) > data_end\n");
		return DAER_TC_DROP;
	}

	status_code = data;
	if (*status_code != expected_status_code) {
		bpf_printk("status_code(%d) != %d\n", *status_code, expected_status_code);
		return DAER_TC_DROP;
	}

	if (expected_status_code == DAER_TC_REDIRECT) {
		if ((skb->cb[0] & 0x0fffffff) != TPROXY_MARK) {
			bpf_printk("skb->cb[0] & 0x0fffffff != TPROXY_MARK\n");
			return DAER_TC_DROP;
		}
		if (skb->cb[1] != IPPROTO_TCP) {
			bpf_printk("skb->cb[1] != IPPROTO_TCP\n");
			return DAER_TC_DROP;
		}
	}

	struct ipv6hdr *ip6;

	if (expect_eth) {
		struct ethhdr *eth = data + sizeof(*status_code);
		if ((void *)(eth + 1) > data_end) {
			bpf_printk("data + sizeof(*eth) > data_end\n");
			return DAER_TC_DROP;
		}
		if (eth->h_proto != bpf_htons(ETH_P_IPV6)) {
			bpf_printk("eth->h_proto != ETH_P_IPV6\n");
			return DAER_TC_DROP;
		}
		ip6 = (void *)eth + ETH_HLEN;
	} else {
		ip6 = data + sizeof(*status_code);
	}

	if ((void *)(ip6 + 1) > data_end) {
		bpf_printk("data + sizeof(*ip6) > data_end\n");
		return DAER_TC_DROP;
	}
	if (ip6->nexthdr != IPPROTO_TCP) {
		bpf_printk("ip6->nexthdr != IPPROTO_TCP\n");
		return DAER_TC_DROP;
	}

	struct tcphdr *tcp = (void *)ip6 + IP6_HLEN;
	if ((void *)(tcp + 1) > data_end) {
		bpf_printk("data + sizeof(*tcp) > data_end\n");
		return DAER_TC_DROP;
	}
	if (tcp->source != bpf_htons(sport)) {
		bpf_printk("tcp->source != %d\n", sport);
		return DAER_TC_DROP;
	}
	if (tcp->dest != bpf_htons(dport)) {
		bpf_printk("tcp->dest != %d\n", dport);
		return DAER_TC_DROP;
	}

	if (ip6->saddr.in6_u.u6_addr32[0] != bpf_htonl(saddr0) ||
	    ip6->saddr.in6_u.u6_addr32[1] != bpf_htonl(saddr1) ||
	    ip6->saddr.in6_u.u6_addr32[2] != bpf_htonl(saddr2) ||
	    ip6->saddr.in6_u.u6_addr32[3] != bpf_htonl(saddr3)) {
		bpf_printk("ip6->saddr mismatch\n");
		return DAER_TC_DROP;
	}
	if (ip6->daddr.in6_u.u6_addr32[0] != bpf_htonl(daddr0) ||
	    ip6->daddr.in6_u.u6_addr32[1] != bpf_htonl(daddr1) ||
	    ip6->daddr.in6_u.u6_addr32[2] != bpf_htonl(daddr2) ||
	    ip6->daddr.in6_u.u6_addr32[3] != bpf_htonl(daddr3)) {
		bpf_printk("ip6->daddr mismatch\n");
		return DAER_TC_DROP;
	}

	if (expected_status_code == DAER_TC_REDIRECT) {
		struct tuples tuples = {};
		__builtin_memcpy(&tuples.five.sip, &ip6->saddr, sizeof(ip6->saddr));
		__builtin_memcpy(&tuples.five.dip, &ip6->daddr, sizeof(ip6->daddr));
		tuples.five.sport = tcp->source;
		tuples.five.dport = tcp->dest;
		tuples.five.l4proto = ip6->nexthdr;

		struct conn_state *conn_state;
		conn_state = bpf_map_lookup_elem(&conn_state_map, &tuples.five);
		if (!conn_state) {
			bpf_printk("conn_state == NULL\n");
			return DAER_TC_DROP;
		}

		if (conn_state->meta.data.has_routing == 0) {
			bpf_printk("conn_state->meta.data.has_routing == 0\n");
			return DAER_TC_DROP;
		}

		if (conn_state->meta.data.outbound != expected_outbound) {
			bpf_printk("conn_state->meta.data.outbound(%d) != %d\n",
				   conn_state->meta.data.outbound, expected_outbound);
			return DAER_TC_DROP;
		}

		if (conn_state->meta.data.mark != expected_mark) {
			bpf_printk("conn_state->meta.data.mark(%d) != %d\n",
				   conn_state->meta.data.mark, expected_mark);
			return DAER_TC_DROP;
		}
	}

	return DAER_TC_PASS;
}

static __always_inline int
check_routing_ipv6_tcp(struct __sk_buff *skb,
		       __u32 expected_status_code,
		       __u32 saddr0, __u32 saddr1, __u32 saddr2, __u32 saddr3,
		       __u32 daddr0, __u32 daddr1, __u32 daddr2, __u32 daddr3,
		       __u16 sport, __u16 dport)
{
	return check_routing_ipv6_tcp_state(skb,
					    expected_status_code,
					    saddr0, saddr1, saddr2, saddr3,
					    daddr0, daddr1, daddr2, daddr3,
					    sport, dport,
					    OUTBOUND_USER_DEFINED_MIN,
					    0,
					    true);
}

static __always_inline int
check_routing_ipv4_tcp(struct __sk_buff *skb,
		       __u32 expected_status_code,
		       __u32 saddr, __u32 daddr,
		       __u16 sport, __u16 dport)
{
	return check_routing_ipv4_tcp_state(skb,
					    expected_status_code,
					    saddr, daddr,
					    sport, dport,
					    OUTBOUND_USER_DEFINED_MIN,
					    0,
					    true);
}


static __always_inline int
check_udp_conn_state_ipv6_udp_dscp(struct __sk_buff *skb,
				   __u32 expected_status_code,
				   __u32 saddr0, __u32 saddr1, __u32 saddr2, __u32 saddr3,
				   __u32 daddr0, __u32 daddr1, __u32 daddr2, __u32 daddr3,
				   __u16 sport, __u16 dport,
				   __u8 expected_outbound,
				   __u32 expected_mark,
				   __u8 expected_dscp,
				   bool expect_eth)
{
	__u32 *status_code;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + sizeof(*status_code) > data_end) {
		bpf_printk("data + sizeof(*status_code) > data_end\n");
		return DAER_TC_DROP;
	}

	status_code = data;
	if (*status_code != expected_status_code) {
		bpf_printk("status_code(%d) != %d\n", *status_code, expected_status_code);
		return DAER_TC_DROP;
	}

	struct ipv6hdr *ip6;

	if (expect_eth) {
		struct ethhdr *eth = data + sizeof(*status_code);
		if ((void *)(eth + 1) > data_end) {
			bpf_printk("data + sizeof(*eth) > data_end\n");
			return DAER_TC_DROP;
		}
		if (eth->h_proto != bpf_htons(ETH_P_IPV6)) {
			bpf_printk("eth->h_proto != ETH_P_IPV6\n");
			return DAER_TC_DROP;
		}
		ip6 = (void *)eth + ETH_HLEN;
	} else {
		ip6 = data + sizeof(*status_code);
	}

	if ((void *)(ip6 + 1) > data_end) {
		bpf_printk("data + sizeof(*ip6) > data_end\n");
		return DAER_TC_DROP;
	}
	if (ip6->nexthdr != IPPROTO_UDP) {
		bpf_printk("ip6->nexthdr != IPPROTO_UDP\n");
		return DAER_TC_DROP;
	}

	struct udphdr *udp = (void *)ip6 + IP6_HLEN;
	if ((void *)(udp + 1) > data_end) {
		bpf_printk("data + sizeof(*udp) > data_end\n");
		return DAER_TC_DROP;
	}

	if (ip6->saddr.in6_u.u6_addr32[0] != bpf_htonl(saddr0) ||
	    ip6->saddr.in6_u.u6_addr32[1] != bpf_htonl(saddr1) ||
	    ip6->saddr.in6_u.u6_addr32[2] != bpf_htonl(saddr2) ||
	    ip6->saddr.in6_u.u6_addr32[3] != bpf_htonl(saddr3)) {
		bpf_printk("ip6->saddr mismatch\n");
		return DAER_TC_DROP;
	}
	if (ip6->daddr.in6_u.u6_addr32[0] != bpf_htonl(daddr0) ||
	    ip6->daddr.in6_u.u6_addr32[1] != bpf_htonl(daddr1) ||
	    ip6->daddr.in6_u.u6_addr32[2] != bpf_htonl(daddr2) ||
	    ip6->daddr.in6_u.u6_addr32[3] != bpf_htonl(daddr3)) {
		bpf_printk("ip6->daddr mismatch\n");
		return DAER_TC_DROP;
	}

	struct tuples tuples = {};
	__builtin_memcpy(&tuples.five.sip, &ip6->saddr, sizeof(ip6->saddr));
	__builtin_memcpy(&tuples.five.dip, &ip6->daddr, sizeof(ip6->daddr));
	tuples.five.sport = udp->source;
	tuples.five.dport = udp->dest;
	tuples.five.l4proto = ip6->nexthdr;

	struct conn_state *conn_state;
	conn_state = bpf_map_lookup_elem(&conn_state_map, &tuples.five);
	if (!conn_state) {
		bpf_printk("conn_state == NULL\n");
		return DAER_TC_DROP;
	}

	if (conn_state->meta.data.has_routing == 0) {
		bpf_printk("conn_state->meta.data.has_routing == 0\n");
		return DAER_TC_DROP;
	}

	if (conn_state->meta.data.outbound != expected_outbound) {
		bpf_printk("conn_state->meta.data.outbound(%d) != %d\n",
			   conn_state->meta.data.outbound, expected_outbound);
		return DAER_TC_DROP;
	}

	if (conn_state->meta.data.mark != expected_mark) {
		bpf_printk("conn_state->meta.data.mark(%d) != %d\n",
			   conn_state->meta.data.mark, expected_mark);
		return DAER_TC_DROP;
	}

	if (conn_state->meta.data.dscp != expected_dscp) {
		bpf_printk("conn_state->meta.data.dscp(%d) != %d\n",
			   conn_state->meta.data.dscp, expected_dscp);
		return DAER_TC_DROP;
	}

	return DAER_TC_PASS;
}

