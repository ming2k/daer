// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2022-2026, daer contributors

/* ---------------------------------------------------------------------------
 * D4 datapath visibility / robustness regression tests.
 *
 * Each program returns 0 on success and a distinct non-zero code on failure
 * (asserted by tests/e2e/ebpf_datapath.rs). Counter assertions use deltas: all
 * ab_test programs share one loaded object, and therefore one bpf_stats_map.
 * Header bytes are written raw so the tests do not depend on the host's UAPI
 * bitfield layout.
 * ------------------------------------------------------------------------- */

static __always_inline int
ab_build_ipv4(struct __sk_buff *skb, __u8 proto, __u32 saddr, __u32 daddr,
	      __u16 frag_field, __u32 l4_len, struct iphdr **ip_out,
	      void **l4_out)
{
	__u32 packet_len = ETH_HLEN + IP4_HLEN + l4_len;
	struct ethhdr *eth;
	struct iphdr *ip;
	void *data, *data_end;

	if (bpf_skb_change_tail(skb, packet_len, 0))
		return 1;
	data = (void *)(long)skb->data;
	data_end = (void *)(long)skb->data_end;
	if (data + packet_len > data_end)
		return 2;
	eth = data;
	__builtin_memset(eth, 0, ETH_HLEN);
	eth->h_source[5] = 0xaa;
	eth->h_dest[5] = 0xbb;
	eth->h_proto = bpf_htons(ETH_P_IP);
	ip = data + ETH_HLEN;
	__builtin_memset(ip, 0, IP4_HLEN);
	/* version 4, ihl 5, written raw. */
	((__u8 *)ip)[0] = 0x45;
	ip->protocol = proto;
	ip->saddr = bpf_htonl(saddr);
	ip->daddr = bpf_htonl(daddr);
	ip->tot_len = bpf_htons(IP4_HLEN + l4_len);
	ip->frag_off = bpf_htons(frag_field);
	*ip_out = ip;
	*l4_out = data + ETH_HLEN + IP4_HLEN;
	return 0;
}

static __always_inline int
ab_build_ipv4_tcp(struct __sk_buff *skb, __u32 saddr, __u32 daddr,
		  __u16 sport, __u16 dport, __u8 doff, __u8 flags,
		  __u16 frag_field)
{
	struct iphdr *ip;
	struct tcphdr *tcp;
	void *l4;
	int ret;

	ret = ab_build_ipv4(skb, IPPROTO_TCP, saddr, daddr, frag_field, TCP_HLEN,
			    &ip, &l4);
	if (ret)
		return ret;
	tcp = l4;
	tcp->source = bpf_htons(sport);
	tcp->dest = bpf_htons(dport);
	/* data offset nibble and flags byte, written raw. */
	((__u8 *)tcp)[12] = doff << 4;
	((__u8 *)tcp)[13] = flags;
	return 0;
}

static __always_inline int
ab_build_ipv4_udp(struct __sk_buff *skb, __u32 saddr, __u32 daddr,
		  __u16 sport, __u16 dport, __u16 frag_field)
{
	struct iphdr *ip;
	struct udphdr *udp;
	void *l4;
	int ret;

	ret = ab_build_ipv4(skb, IPPROTO_UDP, saddr, daddr, frag_field,
			    sizeof(struct udphdr), &ip, &l4);
	if (ret)
		return ret;
	udp = l4;
	udp->source = bpf_htons(sport);
	udp->dest = bpf_htons(dport);
	udp->len = bpf_htons(sizeof(struct udphdr));
	return 0;
}

/*: the IP version/ihl and TCP doff/flags bytes must be read raw. */
SEC("classifier/ab_test/raw_header_parse")
int test_ab_raw_header_parse(struct __sk_buff *skb)
{
	struct parse_transport_ctx *ctx;

	struct daer_percpu_scratch *percpu = get_percpu_scratch();
	if (!percpu)
		return 1;
	ctx = &percpu->parse_ctx;

	if (ab_build_ipv4_tcp(skb, IPV4(192, 168, 0, 1), IPV4(1, 1, 1, 1),
			      12345, 80, 5, TCPH_SYN, 0))
		return 2;
	__builtin_memset(ctx, 0, sizeof(*ctx));
	if (parse_transport(skb, ETH_HLEN, ctx) != 0)
		return 3;
	if (ctx->ihl != 5)
		return 4;
	if (ctx->l4proto != IPPROTO_TCP)
		return 5;
	if (ctx->listener_l4proto != IPPROTO_TCP)
		return 6;
	if (tcph_doff(&ctx->tcph) != 5)
		return 7;
	if (tcph_flags(&ctx->tcph) != TCPH_SYN)
		return 8;

	/* FIN|ACK is not a new connection. */
	if (ab_build_ipv4_tcp(skb, IPV4(192, 168, 0, 1), IPV4(1, 1, 1, 1),
			      12345, 80, 5, TCPH_FIN | TCPH_ACK, 0))
		return 9;
	__builtin_memset(ctx, 0, sizeof(*ctx));
	if (parse_transport(skb, ETH_HLEN, ctx) != 0)
		return 10;
	if (ctx->listener_l4proto != 0)
		return 11;
	if (tcph_flags(&ctx->tcph) != (TCPH_FIN | TCPH_ACK))
		return 12;
	return 0;
}

static __always_inline void
ab_redirect_key_ipv4(struct redirect_tuple *key, const struct tuples_key *five)
{
	__builtin_memset(key, 0, sizeof(*key));
	key->sip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key->sip.u6_addr32[3] = five->sip.u6_addr32[3];
	key->dip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key->dip.u6_addr32[3] = five->dip.u6_addr32[3];
}

/* +(a): the reply binding is single-writer while fresh, refreshed
 * in place by its own publisher, and rebindable once stale. */
SEC("classifier/ab_test/redirect_rebind_lock")
int test_ab_redirect_rebind_lock(struct __sk_buff *skb)
{
	struct iphdr *ip;
	void *l4;
	struct tuples tuples = {};
	struct ethhdr publisher_a = {};
	struct ethhdr publisher_b = {};
	struct redirect_tuple key;
	struct redirect_entry *entry;
	__u64 before, after;

	if (ab_build_ipv4(skb, IPPROTO_TCP, IPV4(192, 168, 0, 1),
			  IPV4(8, 8, 8, 8), 0, TCP_HLEN, &ip, &l4))
		return 1;
	tuples.five.sip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	tuples.five.sip.u6_addr32[3] = ip->saddr;
	tuples.five.dip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	tuples.five.dip.u6_addr32[3] = ip->daddr;
	tuples.five.sport = bpf_htons(23456);
	tuples.five.dport = bpf_htons(443);
	tuples.five.l4proto = IPPROTO_TCP;
	publisher_a.h_source[5] = 0x11;
	publisher_b.h_source[5] = 0x22;
	ab_redirect_key_ipv4(&key, &tuples.five);

	/* 1) First publish of publisher A creates the binding. */
	if (publish_redirect_track_for_packet(skb, ETH_HLEN, &tuples,
					      &publisher_a, 0))
		return 2;
	entry = bpf_map_lookup_elem(&redirect_track, &key);
	if (!entry)
		return 3;
	if (entry->from_wan != 0 || entry->smac[5] != 0x11)
		return 4;

	/* 2) The same publisher only refreshes liveness, and must do so even
	 * for an entry that has gone stale (black-hole guard). */
	entry->last_seen_ns = bpf_ktime_get_ns() - 10000000000ULL;
	before = ab_read_stat(BPF_STATS_REDIRECT_REBIND_REJECTED);
	if (publish_redirect_track_for_packet(skb, ETH_HLEN, &tuples,
					      &publisher_a, 0))
		return 5;
	entry = bpf_map_lookup_elem(&redirect_track, &key);
	if (!entry)
		return 6;
	if (entry->from_wan != 0 || entry->smac[5] != 0x11)
		return 7;
	if (entry->last_seen_ns <= bpf_ktime_get_ns() - 10000000000ULL)
		return 8;
	if (ab_read_stat(BPF_STATS_REDIRECT_REBIND_REJECTED) != before)
		return 9;

	/* 3) A different publisher on a fresh binding is refused. */
	if (publish_redirect_track_for_packet(skb, ETH_HLEN, &tuples,
					      &publisher_b, 1))
		return 10;
	entry = bpf_map_lookup_elem(&redirect_track, &key);
	if (!entry)
		return 11;
	if (entry->from_wan != 0 || entry->smac[5] != 0x11)
		return 12;
	after = ab_read_stat(BPF_STATS_REDIRECT_REBIND_REJECTED);
	if (after != before + 1)
		return 13;

	/* 4) Once stale, the rebind is allowed (roaming client recovery). */
	entry->last_seen_ns = bpf_ktime_get_ns() -
			      (REDIRECT_REBIND_STALE_NS +
			       1000000000ULL);
	if (publish_redirect_track_for_packet(skb, ETH_HLEN, &tuples,
					      &publisher_b, 1))
		return 14;
	entry = bpf_map_lookup_elem(&redirect_track, &key);
	if (!entry)
		return 15;
	if (entry->from_wan != 1 || entry->smac[5] != 0x22)
		return 16;
	if (ab_read_stat(BPF_STATS_REDIRECT_REBIND_REJECTED) != after)
		return 17;
	return 0;
}

/* Marks a pure SYN on `key`. `syn_epoch_slot` is the epoch the SYN is routed
 * under (the value route() would pack into its result), so a probe can present
 * the same flow across an epoch cutover. */
static __always_inline int
ab_mark_syn(struct tuples_key *key, bool with_routing, __u8 outbound,
	    __u32 mark, __u8 syn_epoch_slot)
{
	struct tcphdr tcp = {};
	__u8 out = outbound;
	__u32 mk = mark;
	__u8 must = 0;

	((__u8 *)&tcp)[12] = 5 << 4;
	((__u8 *)&tcp)[13] = TCPH_SYN;
	if (!with_routing)
		return mark_tcp_seen(key, &tcp, false, NULL, NULL, NULL, NULL,
				     0, NULL, 0,
				     ROUTING_EPOCH_SLOT_UNKNOWN) ? 0 : 1;
	return mark_tcp_seen(key, &tcp, false, &out, &mk, &must, NULL, 0, NULL,
			     0, syn_epoch_slot) ? 0 : 1;
}

/*: a same-tuple pure SYN must not rewrite a live ACTIVE flow's routing
 * metadata, but must still refresh its liveness. */
SEC("classifier/ab_test/syn_rebind_lock")
int test_ab_syn_rebind_lock(struct __sk_buff *skb)
{
	struct tuples_key key = {};
	struct conn_state *state;
	__u64 before;

	key.sip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(10, 0, 0, 1));
	key.dip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(10, 0, 0, 2));
	key.sport = bpf_htons(40000);
	key.dport = bpf_htons(80);
	key.l4proto = IPPROTO_TCP;

	/* 1) A first routed SYN opens the live flow. */
	if (ab_mark_syn(&key, true, OUTBOUND_USER_DEFINED_MIN, 0x11,
			routing_epoch_slot_encode(0)))
		return 1;
	state = bpf_map_lookup_elem(&conn_state_map, &key);
	if (!state || state->state != TCP_STATE_ACTIVE ||
	    !state->meta.data.has_routing ||
	    state->meta.data.outbound != OUTBOUND_USER_DEFINED_MIN)
		return 2;

	state->last_seen_ns = bpf_ktime_get_ns() - 10000000000ULL;
	before = ab_read_stat(BPF_STATS_SYN_REBIND_REJECTED);

	/* 2) A competing SYN of the same epoch must be refused, without
	 * freezing liveness. */
	if (ab_mark_syn(&key, true, OUTBOUND_USER_DEFINED_MIN + 1, 0x22,
			routing_epoch_slot_encode(0)))
		return 3;
	state = bpf_map_lookup_elem(&conn_state_map, &key);
	if (!state)
		return 4;
	if (!state->meta.data.has_routing)
		return 5;
	if (state->meta.data.outbound != OUTBOUND_USER_DEFINED_MIN ||
	    state->meta.data.mark != 0x11)
		return 6;
	if (state->state != TCP_STATE_ACTIVE)
		return 7;
	if (state->last_seen_ns <= bpf_ktime_get_ns() - 10000000000ULL)
		return 8;
	if (ab_read_stat(BPF_STATS_SYN_REBIND_REJECTED) != before + 1)
		return 9;

	/* 3) A routingless entry is still replaceable (historical behavior). */
	if (bpf_map_delete_elem(&conn_state_map, &key))
		return 10;
	if (ab_mark_syn(&key, false, 0, 0, ROUTING_EPOCH_SLOT_UNKNOWN))
		return 11;
	state = bpf_map_lookup_elem(&conn_state_map, &key);
	if (!state || state->meta.data.has_routing)
		return 12;
	if (ab_mark_syn(&key, true, OUTBOUND_USER_DEFINED_MIN + 1, 0x22,
			routing_epoch_slot_encode(0)))
		return 13;
	state = bpf_map_lookup_elem(&conn_state_map, &key);
	if (!state || !state->meta.data.has_routing ||
	    state->meta.data.outbound != OUTBOUND_USER_DEFINED_MIN + 1)
		return 14;
	if (ab_read_stat(BPF_STATS_SYN_REBIND_REJECTED) != before + 1)
		return 15;
	return 0;
}

/* Builds the flow key used by the rebind probes below. */
static __always_inline void
ab_rebind_key(struct tuples_key *key, __u16 sport)
{
	key->sip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key->sip.u6_addr32[3] = bpf_htonl(IPV4(10, 0, 0, 1));
	key->dip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key->dip.u6_addr32[3] = bpf_htonl(IPV4(10, 0, 0, 2));
	key->sport = bpf_htons(sport);
	key->dport = bpf_htons(80);
	key->l4proto = IPPROTO_TCP;
}

/* Stages one routing rule in each epoch and publishes `active_slot` as the
 * current one: the cutover a reload performs after the new generation's rules
 * and metadata are in place. */
static __always_inline int
ab_stage_two_epochs(__u32 active_slot)
{
	__u32 zero = 0;

	if (set_routing_epoch_port_rule(0, 443, OUTBOUND_USER_DEFINED_MIN))
		return 1;
	if (set_routing_epoch_port_rule(1, 443, OUTBOUND_USER_DEFINED_MIN + 1))
		return 2;
	return bpf_map_update_elem(&active_routing_epoch_map, &zero,
				   &active_slot, BPF_ANY) ? 3 : 0;
}

/* Routing epoch semantics on a pure SYN that reuses a live flow's tuple.
 *
 * `entry_slot` is the epoch the live entry was routed under, `syn_epoch_slot`
 * is the epoch the current SYN is routed under, and `final_slot` is the epoch
 * the entry must carry afterwards.
 *
 * Same epoch: the lock keeps the flow's routing untouched and counts the
  * refusal . Different epoch: the entry is dropped and re-created from
 * the current epoch's decision, and counted as re-routed - "after the rules
 * changed, a new connection uses the new rules" - with no comparison of the
 * two decisions anywhere in the datapath.
 */
static __always_inline int
ab_syn_epoch_case(__u32 entry_slot, __u32 syn_epoch_slot, __u32 final_slot)
{
	struct tuples_key key = {};
	struct conn_state *state;
	__u8 expected_outbound;
	__u64 rejected_before, rerouted_before;

	if (entry_slot >= ROUTING_EPOCH_SLOT_NUM ||
	    syn_epoch_slot >= ROUTING_EPOCH_SLOT_NUM ||
	    final_slot >= ROUTING_EPOCH_SLOT_NUM)
		return 1;
	expected_outbound = final_slot == 0 ? OUTBOUND_USER_DEFINED_MIN :
					      OUTBOUND_USER_DEFINED_MIN + 1;

	ab_rebind_key(&key, 40001);

	/* 1) Open a live routed flow in the entry's epoch. */
	if (ab_mark_syn(&key, true,
			entry_slot == 0 ? OUTBOUND_USER_DEFINED_MIN :
					  OUTBOUND_USER_DEFINED_MIN + 1,
			0x11, routing_epoch_slot_encode(entry_slot)))
		return 3;
	state = bpf_map_lookup_elem(&conn_state_map, &key);
	if (!state || state->state != TCP_STATE_ACTIVE ||
	    !state->meta.data.has_routing ||
	    state->routing_epoch_slot != routing_epoch_slot_encode(entry_slot))
		return 4;

	state->last_seen_ns = bpf_ktime_get_ns() - 10000000000ULL;
	rejected_before = ab_read_stat(BPF_STATS_SYN_REBIND_REJECTED);
	rerouted_before =
		ab_read_stat(BPF_STATS_REBIND_REROUTED_AFTER_EPOCH_CHANGE);

	if (ab_stage_two_epochs(syn_epoch_slot))
		return 5;

	/* 2) The same tuple opens again under the SYN's epoch. Its decision is
	 * what that epoch's staged rule produces, so a re-route is visible as
	 * the SYN epoch's outbound. */
	if (ab_mark_syn(&key, true, expected_outbound, 0x22,
			routing_epoch_slot_encode(syn_epoch_slot)))
		return 6;
	state = bpf_map_lookup_elem(&conn_state_map, &key);
	if (!state || state->state != TCP_STATE_ACTIVE ||
	    !state->meta.data.has_routing)
		return 7;
	if (state->routing_epoch_slot != routing_epoch_slot_encode(final_slot))
		return 8;

	if (entry_slot == syn_epoch_slot) {
		/* Same epoch: locked. Routing, mark and liveness stay the flow's
		 * own, and the re-route counter must not move. */
		if (state->meta.data.outbound != OUTBOUND_USER_DEFINED_MIN ||
		    state->meta.data.mark != 0x11)
			return 9;
		if (state->last_seen_ns <= bpf_ktime_get_ns() - 10000000000ULL)
			return 10;
		if (ab_read_stat(BPF_STATS_SYN_REBIND_REJECTED) !=
		    rejected_before + 1)
			return 11;
		if (ab_read_stat(
			    BPF_STATS_REBIND_REROUTED_AFTER_EPOCH_CHANGE) !=
		    rerouted_before)
			return 12;
	} else {
		/* Changed epoch: re-routed onto the new decision, and the
		 * refusal counter must not move. */
		if (state->meta.data.outbound != expected_outbound ||
		    state->meta.data.mark != 0x22)
			return 13;
		if (state->datapath_generation != PARAM.datapath_generation)
			return 14;
		if (ab_read_stat(BPF_STATS_SYN_REBIND_REJECTED) !=
		    rejected_before)
			return 15;
		if (ab_read_stat(
			    BPF_STATS_REBIND_REROUTED_AFTER_EPOCH_CHANGE) !=
		    rerouted_before + 1)
			return 16;
	}
	return 0;
}

/* Task 1: a live flow's cached routing is only inherited inside its own
 * routing epoch. A reload cutover to the other slot must re-route the next
 * SYN, in both directions, while a same-epoch SYN stays locked. */
SEC("classifier/ab_test/syn_rebind_epoch_change")
int test_ab_syn_rebind_epoch_change(struct __sk_buff *skb)
{
	int ret;

	(void)skb;
		/* Same epoch (entry slot 0, SYN on slot 0): still locked . */
	ret = ab_syn_epoch_case(0, 0, 0);
	if (ret)
		return ret;

	/* Slot 0 to slot 1: the new epoch's decision must win. */
	ret = ab_syn_epoch_case(0, 1, 1);
	if (ret)
		return 20 + ret;

	/* Slot 1 to slot 0: the same rule holds in the other direction. */
	ret = ab_syn_epoch_case(1, 0, 0);
	if (ret)
		return 40 + ret;
	return 0;
}

/* Task 1: the datapath generation is part of the generation identity. An entry
 * written by another datapath (pinned conn_state_map across a restart or an
 * upgrade) is not inherited even when the routing epoch number matches. */
SEC("classifier/ab_test/syn_rebind_generation_change")
int test_ab_syn_rebind_generation_change(struct __sk_buff *skb)
{
	struct tuples_key key = {};
	struct conn_state *state;
	__u64 rejected_before, rerouted_before;
	__u16 foreign_generation = PARAM.datapath_generation + 1;

	(void)skb;
	if (foreign_generation == 0)
		return 1;
	if (ab_stage_two_epochs(0))
		return 2;

	ab_rebind_key(&key, 40002);
	/* 1) A live flow of the current datapath, same epoch: locked. */
	if (ab_mark_syn(&key, true, OUTBOUND_USER_DEFINED_MIN, 0x11,
			routing_epoch_slot_encode(0)))
		return 3;
	state = bpf_map_lookup_elem(&conn_state_map, &key);
	if (!state || state->datapath_generation != PARAM.datapath_generation)
		return 4;
	state->last_seen_ns = bpf_ktime_get_ns() - 10000000000ULL;
	rejected_before = ab_read_stat(BPF_STATS_SYN_REBIND_REJECTED);
	rerouted_before =
		ab_read_stat(BPF_STATS_REBIND_REROUTED_AFTER_EPOCH_CHANGE);
	if (ab_mark_syn(&key, true, OUTBOUND_USER_DEFINED_MIN + 1, 0x22,
			routing_epoch_slot_encode(0)))
		return 5;
	state = bpf_map_lookup_elem(&conn_state_map, &key);
	if (!state || state->meta.data.outbound != OUTBOUND_USER_DEFINED_MIN ||
	    state->meta.data.mark != 0x11)
		return 6;
	if (ab_read_stat(BPF_STATS_SYN_REBIND_REJECTED) != rejected_before + 1)
		return 7;

	/* 2) Same tuple, same epoch number, but the entry belongs to another
	 * datapath: the cached routing must be replaced. */
	state->datapath_generation = foreign_generation;
	if (ab_mark_syn(&key, true, OUTBOUND_USER_DEFINED_MIN + 1, 0x22,
			routing_epoch_slot_encode(0)))
		return 8;
	state = bpf_map_lookup_elem(&conn_state_map, &key);
	if (!state)
		return 9;
	if (state->meta.data.outbound != OUTBOUND_USER_DEFINED_MIN + 1 ||
	    state->meta.data.mark != 0x22 ||
	    state->routing_epoch_slot != routing_epoch_slot_encode(0))
		return 10;
	if (state->datapath_generation != PARAM.datapath_generation)
		return 11;
	if (ab_read_stat(BPF_STATS_SYN_REBIND_REJECTED) != rejected_before + 1)
		return 12;
	if (ab_read_stat(BPF_STATS_REBIND_REROUTED_AFTER_EPOCH_CHANGE) !=
	    rerouted_before + 1)
		return 13;
	return 0;
}

/* Task 2: the reply path only refreshes a binding's lease for its own
 * publisher. A different publisher's reply must not extend the window that
 * keeps it out, otherwise the rejected side re-freezes the entry for as long
 * as it keeps replying. */
SEC("classifier/ab_test/redirect_reply_refresh_publisher")
int test_ab_redirect_reply_refresh_publisher(struct __sk_buff *skb)
{
	struct tuples tuples = {};
	struct ethhdr winner = {};
	struct redirect_tuple key;
	struct redirect_entry *entry;
	__u64 mtime;

	if (ab_build_ipv4_tcp(skb, IPV4(192, 168, 0, 1), IPV4(8, 8, 8, 8),
			      12345, 443, 5, TCPH_SYN, 0))
		return 1;
	tuples.five.sip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	tuples.five.sip.u6_addr32[3] = bpf_htonl(IPV4(192, 168, 0, 1));
	tuples.five.dip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	tuples.five.dip.u6_addr32[3] = bpf_htonl(IPV4(8, 8, 8, 8));
	tuples.five.sport = bpf_htons(12345);
	tuples.five.dport = bpf_htons(443);
	tuples.five.l4proto = IPPROTO_TCP;
	winner.h_source[5] = 0xaa;
	winner.h_dest[5] = 0xbb;
	ab_redirect_key_ipv4(&key, &tuples.five);

	/* Start from a clean binding: this probe shares its object (and thus its
	 * redirect_track map) with the reply-rebind probe above, whose leftover
	 * entry for this key is deliberately frozen against another publisher. */
	bpf_map_delete_elem(&redirect_track, &key);

	/* The reply-path binding as the winning publisher created it. */
	if (publish_redirect_track_for_packet(skb, ETH_HLEN, &tuples, &winner,
					      0))
		return 2;
	entry = bpf_map_lookup_elem(&redirect_track, &key);
	if (!entry || entry->smac[5] != 0xaa || entry->dmac[5] != 0xbb)
		return 3;

	/* Set a stale lease so any refresh is unambiguous: the binding is due
	 * for takeover as soon as the forward path sees it. */
	entry->last_seen_ns = bpf_ktime_get_ns() - 10000000000ULL;
	mtime = entry->last_seen_ns;

	/* The owner is recognized from the reply packet, and only the owner is. */
	if (ab_build_ipv4_tcp(skb, IPV4(8, 8, 8, 8), IPV4(192, 168, 0, 1),
			      443, 12345, 5, TCPH_ACK, 0))
		return 4;
	if (ab_store_l2_addrs(skb, 0xaa, 0xbb))
		return 5;
	entry = bpf_map_lookup_elem(&redirect_track, &key);
	if (!entry)
		return 6;
	if (!reply_publisher_matches(skb, entry))
		return 7;

	/* The reply-path hook needs the L2 header inside its linear region
	 * (load_redirect_tuple pulls REDIRECT_PULL_SIZE); pad the frame past
	 * that, as a real reply frame carrying payload would be. */
	if (bpf_skb_change_tail(skb, REDIRECT_PULL_SIZE, 0))
		return 8;

	/* A reply from a different publisher: the tuple matches, so it is still
	 * redirected toward the binding's owner, but the lease is not extended.
	 * Before the fix this refresh ran unconditionally, so the rejected side
	 * re-froze the binding with every reply it sent and the window that is
	 * supposed to hand the flow over never elapsed. */
	if (ab_store_l2_addrs(skb, 0xcc, 0xdd))
		return 9;
	entry = bpf_map_lookup_elem(&redirect_track, &key);
	if (!entry)
		return 10;
	if (reply_publisher_matches(skb, entry))
		return 11;
	tproxy_daer0_ingress(skb);
	entry = bpf_map_lookup_elem(&redirect_track, &key);
	if (!entry)
		return 12;
	if (entry->last_seen_ns != mtime)
		return 13;
	if (entry->smac[5] != 0xaa)
		return 14;

	/* The owner's own reply still refreshes the lease, so an active winner
	 * keeps its binding while a silent one lets the window lapse and the
	 * stale entry becomes rebindable on the forward path. */
	if (ab_store_l2_addrs(skb, 0xaa, 0xbb))
		return 15;
	entry = bpf_map_lookup_elem(&redirect_track, &key);
	if (!entry)
		return 16;
	if (!reply_publisher_matches(skb, entry))
		return 17;
	tproxy_daer0_ingress(skb);
	entry = bpf_map_lookup_elem(&redirect_track, &key);
	if (!entry)
		return 18;
	if (entry->last_seen_ns <= mtime)
		return 19;
	if (entry->last_seen_ns < bpf_ktime_get_ns() - 1000000000ULL)
		return 20;
	return 0;
}

/* Number of packets the stateless-passthrough and fragment-tail bursts below
 * push through the datapath. Large enough that an unthrottled per-event
 * emission could not hide behind the 1s rate window of a single emission. */
#define AB_PASSTHROUGH_BURST_PACKETS 8

/* Clears a reserved event rate slot and proves it stays clear afterwards.
 * The slot is the only witness a userspace consumer would ever see: an
 * emission must first claim it through blocked_event_rate_limited(), which
 * overwrites it with the current monotonic time. A slot written to zero is
 * always outside the 1s window on a host that has been up for more than a
 * second, so a single emission would leave a non-zero timestamp behind. */
static __always_inline bool ab_rate_slot_armed_at_zero(__u32 key)
{
	__u64 zero = 0;

	if (bpf_map_update_elem(&alive_block_rate_map, &key, &zero, BPF_ANY))
		return false;
	return true;
}

static __always_inline bool ab_rate_slot_is_untouched(__u32 key)
{
	__u64 *slot = bpf_map_lookup_elem(&alive_block_rate_map, &key);

	return slot && *slot == 0;
}

/*: an established TCP packet with no cached routing is forwarded (policy
 * unchanged) and counted per packet. A burst of packets must therefore count
 * exactly one per packet and emit no event at all: the event this path used to
 * emit shared one 1s budget across every affected flow, so the normal steady
 * state (what every pre-existing flow does after a restart) produced one
 * warning per second for as long as the flows lived. Its upper bound is 0. */
SEC("classifier/ab_test/stateless_tcp_passthrough")
int test_ab_stateless_tcp_passthrough(struct __sk_buff *skb)
{
	__u64 before;
	int i;

	if (!ab_rate_slot_armed_at_zero(EVENT_RATE_KEY_BLOCKED) ||
	    !ab_rate_slot_armed_at_zero(EVENT_RATE_KEY_REDIRECT_REBIND) ||
	    !ab_rate_slot_armed_at_zero(EVENT_RATE_KEY_OVERFLOW) ||
	    !ab_rate_slot_armed_at_zero(EVENT_RATE_KEY_SYN_REBIND))
		return 1;

	before = ab_read_stat(BPF_STATS_STATELESS_TCP_PASSTHROUGH);
	for (i = 0; i < AB_PASSTHROUGH_BURST_PACKETS; i++) {
		if (ab_build_ipv4_tcp(skb, IPV4(192, 168, 1, 1),
				      IPV4(5, 5, 5, 5), 33333, 443, 5, TCPH_ACK, 0))
			return 2;
		if (do_tproxy_lan_ingress(skb, ETH_HLEN) != DAER_TC_PASS)
			return 3;
	}
	/* Counter exactness: one increment per packet, no more and no less. */
	if (ab_read_stat(BPF_STATS_STATELESS_TCP_PASSTHROUGH) !=
	    before + AB_PASSTHROUGH_BURST_PACKETS)
		return 4;
	/* The event bound is zero: no packet of the burst emitted anything. */
	if (!ab_rate_slot_is_untouched(EVENT_RATE_KEY_BLOCKED) ||
	    !ab_rate_slot_is_untouched(EVENT_RATE_KEY_REDIRECT_REBIND) ||
	    !ab_rate_slot_is_untouched(EVENT_RATE_KEY_OVERFLOW) ||
	    !ab_rate_slot_is_untouched(EVENT_RATE_KEY_SYN_REBIND))
		return 5;
	return 0;
}

/* (decision A20): an unsolicited WAN-ingress UDP flow is COUNTED but
 * still tracked. Creating the entry is what carries the
 * is_wan_ingress_direction marker that host-terminated UDP replies rely on, so
 * the counter is observability, not enforcement. A flow that already has state
 * is not counted. */
SEC("classifier/ab_test/unsolicited_udp_wan_ingress")
int test_ab_unsolicited_udp_wan_ingress(struct __sk_buff *skb)
{
	struct tuples_key reversed = {};
	struct conn_state *state;
	__u64 before, after;

	if (ab_build_ipv4_udp(skb, IPV4(203, 0, 113, 9), IPV4(192, 168, 1, 50),
			      40000, 50000, 0))
		return 1;
	/* The key the WAN-ingress refresh would have written. */
	reversed.sip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	reversed.sip.u6_addr32[3] = bpf_htonl(IPV4(192, 168, 1, 50));
	reversed.dip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	reversed.dip.u6_addr32[3] = bpf_htonl(IPV4(203, 0, 113, 9));
	reversed.sport = bpf_htons(50000);
	reversed.dport = bpf_htons(40000);
	reversed.l4proto = IPPROTO_UDP;

	/* Cleanup only: the key is expected to be absent. */
	if (bpf_map_lookup_elem(&conn_state_map, &reversed))
		bpf_map_delete_elem(&conn_state_map, &reversed);

	before = ab_read_stat(BPF_STATS_UNSOLICITED_UDP_SEEN);
	if (do_tproxy_wan_ingress(skb, ETH_HLEN) != DAER_TC_CONTINUE)
		return 3;
	after = ab_read_stat(BPF_STATS_UNSOLICITED_UDP_SEEN);
	if (after != before + 1)
		return 4;
	/* The flow is still tracked, marker included: no state was refused. */
	state = bpf_map_lookup_elem(&conn_state_map, &reversed);
	if (!state || !state->is_wan_ingress_direction)
		return 5;

	/* A packet of a flow that already has state is not counted. */
	if (do_tproxy_wan_ingress(skb, ETH_HLEN) != DAER_TC_CONTINUE)
		return 6;
	if (ab_read_stat(BPF_STATS_UNSOLICITED_UDP_SEEN) != after)
		return 7;
	state = bpf_map_lookup_elem(&conn_state_map, &reversed);
	if (!state || !state->is_wan_ingress_direction)
		return 8;
	return 0;
}

/*: a non-initial fragment is still forwarded and counted per packet, with
 * no per-event emission: forwarding it is the intended policy, and the tuple
 * such an event could carry has no L4 header to read (the parser returns
 * before L4 parsing), so it reported scratch ports rather than wire data. */
SEC("classifier/ab_test/frag_tail_passthrough")
int test_ab_frag_tail_passthrough(struct __sk_buff *skb)
{
	__u64 before;
	int i;

	if (!ab_rate_slot_armed_at_zero(EVENT_RATE_KEY_BLOCKED) ||
	    !ab_rate_slot_armed_at_zero(EVENT_RATE_KEY_REDIRECT_REBIND) ||
	    !ab_rate_slot_armed_at_zero(EVENT_RATE_KEY_OVERFLOW) ||
	    !ab_rate_slot_armed_at_zero(EVENT_RATE_KEY_SYN_REBIND))
		return 1;

	before = ab_read_stat(BPF_STATS_FRAG_TAIL_PASSED);
	for (i = 0; i < AB_PASSTHROUGH_BURST_PACKETS; i++) {
		/* Fragment offset 1 (8 bytes): non-initial. */
		if (ab_build_ipv4_udp(skb, IPV4(192, 168, 2, 1),
				      IPV4(9, 9, 9, 9), 34567, 4500, 1))
			return 2;
		if (do_tproxy_lan_ingress(skb, ETH_HLEN) != DAER_TC_PASS)
			return 3;
	}
	if (ab_read_stat(BPF_STATS_FRAG_TAIL_PASSED) !=
	    before + AB_PASSTHROUGH_BURST_PACKETS)
		return 4;
	if (!ab_rate_slot_is_untouched(EVENT_RATE_KEY_BLOCKED) ||
	    !ab_rate_slot_is_untouched(EVENT_RATE_KEY_REDIRECT_REBIND) ||
	    !ab_rate_slot_is_untouched(EVENT_RATE_KEY_OVERFLOW) ||
	    !ab_rate_slot_is_untouched(EVENT_RATE_KEY_SYN_REBIND))
		return 5;
	return 0;
}

/*: "the IP header parsed but the L4 protocol is not routed" and "this is
 * not an IP frame" are distinct return codes, and the first one is counted at
 * the consumer without changing its decision. */
SEC("classifier/ab_test/parse_return_code_split")
int test_ab_parse_return_code_split(struct __sk_buff *skb)
{
	struct parse_transport_ctx *ctx;
	struct ethhdr *eth;
	void *data, *data_end;
	struct iphdr *ip;
	void *l4;
	__u64 before;

	struct daer_percpu_scratch *percpu = get_percpu_scratch();
	if (!percpu)
		return 1;
	ctx = &percpu->parse_ctx;

	/* IP header, L4 protocol 47 (GRE). */
	if (ab_build_ipv4(skb, IPPROTO_GRE, IPV4(192, 168, 3, 1),
			  IPV4(7, 7, 7, 7), 0, 8, &ip, &l4))
		return 2;
	__builtin_memset(ctx, 0, sizeof(*ctx));
	if (parse_transport(skb, ETH_HLEN, ctx) != PARSE_UNSUPPORTED_L4)
		return 3;

	/* ARP: no IP header at all. */
	if (bpf_skb_change_tail(skb, ETH_HLEN, 0))
		return 4;
	data = (void *)(long)skb->data;
	data_end = (void *)(long)skb->data_end;
	if (data + ETH_HLEN > data_end)
		return 5;
	eth = data;
	__builtin_memset(eth, 0, ETH_HLEN);
	eth->h_proto = bpf_htons(ETH_P_ARP);
	__builtin_memset(ctx, 0, sizeof(*ctx));
	if (parse_transport(skb, ETH_HLEN, ctx) != PARSE_UNSUPPORTED_ETH)
		return 6;

	/* The consumer counts the L4 case and still forwards. */
	if (ab_build_ipv4(skb, IPPROTO_GRE, IPV4(192, 168, 3, 1),
			  IPV4(7, 7, 7, 7), 0, 8, &ip, &l4))
		return 7;
	before = ab_read_stat(BPF_STATS_PARSE_UNSUPPORTED_L4);
	if (do_tproxy_lan_ingress(skb, ETH_HLEN) != DAER_TC_PASS)
		return 8;
	if (ab_read_stat(BPF_STATS_PARSE_UNSUPPORTED_L4) != before + 1)
		return 9;
	return 0;
}

/*(c): with no so_mark injected the reserved-bit test is the last-resort
 * fallback, and it is counted. */
SEC("classifier/ab_test/control_plane_sockmark_fallback")
int test_ab_control_plane_sockmark_fallback(struct __sk_buff *skb)
{
	struct pid_pname *p = NULL;
	__u64 before;

	before = ab_read_stat(BPF_STATS_SOCKMARK_FALLBACK);
	skb->mark = 0x101;
	if (!pid_is_control_plane(skb, &p))
		return 1;
	if (ab_read_stat(BPF_STATS_SOCKMARK_FALLBACK) != before + 1)
		return 2;
	skb->mark = 0x200;
	if (pid_is_control_plane(skb, &p))
		return 3;
	return 0;
}

SEC("classifier/ab_test/udp_refresh_bypasses_routing_args")
int test_ab_udp_refresh_bypasses_routing_args(struct __sk_buff *skb)
{
	struct tuples_key key = {};
	struct conntrack_args *args;
	struct conn_state *state;
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;
	__u8 must = 1;
	__u32 mark = 0x12345678;
	__u8 status = UDP_CONN_STATE_STATUS_UNAVAILABLE;

	key.sip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,40,1));
	key.dip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(10,40,0,1));
	key.sport = bpf_htons(44001);
	key.dport = bpf_htons(8443);
	key.l4proto = IPPROTO_UDP;
	bpf_map_delete_elem(&conn_state_map, &key);

	struct daer_percpu_scratch *percpu = get_percpu_scratch();
	if (!percpu)
		return 1;
	args = &percpu->conntrack_args;
	conntrack_args_set(args, &outbound, &mark, &must, NULL, 0, NULL, 0,
			   ROUTING_EPOCH_SLOT_UNKNOWN);

	state = mark_udp_seen_with_status(&key, false, NULL, NULL, NULL, NULL,
					  0, NULL, 0, ROUTING_EPOCH_SLOT_UNKNOWN,
					  &status);
	if (!state || status != UDP_CONN_STATE_STATUS_CREATED)
		return 2;
	if (state->meta.data.has_routing || state->meta.data.outbound ||
	    state->meta.data.mark || state->meta.data.must)
		return 3;

	bpf_map_delete_elem(&conn_state_map, &key);
	return 0;
}

SEC("classifier/ab_test/cookie_pid_lazy_refresh")
int test_ab_cookie_pid_lazy_refresh(struct __sk_buff *skb)
{
	struct pid_pname entry = {};
	struct pid_pname *mapped = NULL;
	__u64 cookie = bpf_get_socket_cookie(skb);
	__u64 now = bpf_ktime_get_ns();
	__u64 stale = now - COOKIE_PID_UPDATE_INTERVAL_NS - 1;

	entry.last_seen_ns = now;
	if (bpf_map_update_elem(&cookie_pid_map, &cookie, &entry, BPF_ANY))
		return 1;
	pid_is_control_plane(skb, &mapped);
	if (!mapped || mapped->last_seen_ns != now)
		return 2;

	mapped->last_seen_ns = stale;
	pid_is_control_plane(skb, &mapped);
	if (!mapped || mapped->last_seen_ns <= stale)
		return 3;

	bpf_map_delete_elem(&cookie_pid_map, &cookie);
	return 0;
}
