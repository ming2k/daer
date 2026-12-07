// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2022-2026, daer contributors

// This file is compiled only by `cargo xtask ebpf --tests`, into
// `target/ebpf/datapath_test.bpf.o`. That is a build-system fact, not a tag: it used to carry
// a Go `//go:build exclude` directive, which clang ignores and which therefore documented
// nothing. The cases are driven by `crates/daer-ebpf/tests/datapath.rs` (ADR-0022).

// Keep BPF tests close to production code size by default.
// Enable verbose debug output only when explicitly requested via CFLAGS:
//   -D__BPF_TEST_ENABLE_DEBUG
#ifdef __BPF_TEST_ENABLE_DEBUG
#define __DEBUG
#define __DEBUG_ROUTING
#define __PRINT_ROUTING_RESULT
#endif
#define __BPF_TEST_DISABLE_LPM_CACHE  // Disable LPM cache in test mode

#include "../datapath.bpf.c"
#include "./bpf_test.h"

/* A PROG_ARRAY's `values` names the inner map type. The initialiser below has to carry
 * the address of a BPF function, so the element type must be a pointer type.
 *
 * `int()` would be the idiomatic spelling, and libbpf accepts it — it derives the inner
 * map type from `type`. `aya`'s BTF map parser is stricter: `parse_btf_map_struct`'s
 * "values" arm resolves the array element and requires `PTR`->`STRUCT`, so `int()`
 * (which is `PTR`->`FUNC_PROTO`) is rejected with `UnexpectedBtfType`. Naming a struct
 * and casting the initialiser keeps both parsers happy and writes the same bytes: the
 * cast is a no-op at the ABI level, and the value in `.maps` is still the function
 * address the kernel needs. */
struct prog_array_value {
	__u32 index;
};

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(max_entries, 1);
	__array(values, struct prog_array_value);
} entry_call_map SEC(".maps") = {
	.values = {
		[0] = (struct prog_array_value *)&tproxy_wan_egress_l2,
	},
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct domain_routing);
	__uint(max_entries, 1);
} test_domain_routing_scratch_map SEC(".maps");

struct test_routing_cache_ctx {
	struct tuples_key key;
	struct routing_result result;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct test_routing_cache_ctx);
	__uint(max_entries, 1);
} test_routing_cache_ctx_map SEC(".maps");

// Scratch storage for writing conn_state_map entries without placing a
// ~56-byte struct on the BPF stack, which would push multi-call setup
// programs such as testsetup_wan_tcp_cached_outbound_survives_connectivity_change
// past the 512-byte verifier limit on older (5.x) kernels.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct conn_state);
	__uint(max_entries, 1);
} test_conn_state_scratch_map SEC(".maps");

static __always_inline int
setup_cached_routing_result_for_proto(__u32 saddr, __u32 daddr,
				      __u16 sport, __u16 dport,
				      __u8 l4proto, __u8 outbound,
				      __u32 mark)
{
	struct test_routing_cache_ctx *ctx =
		bpf_map_lookup_elem(&test_routing_cache_ctx_map, &zero_key);

	if (!ctx)
		return DAER_TC_DROP;

	__builtin_memset(ctx, 0, sizeof(*ctx));
	ctx->key.sip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	ctx->key.sip.u6_addr32[3] = bpf_htonl(saddr);
	ctx->key.dip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	ctx->key.dip.u6_addr32[3] = bpf_htonl(daddr);
	ctx->key.sport = bpf_htons(sport);
	ctx->key.dport = bpf_htons(dport);
	ctx->key.l4proto = l4proto;
	ctx->result.outbound = outbound;
	ctx->result.mark = mark;

	// Scheme3: Store routing result in conn_state_map instead of routing_tuples_map.
	// Use a percpu scratch map value instead of a stack-local struct, otherwise
	// deep call chains (setup -> do_tproxy_wan_egress -> ...) blow past the
	// 512-byte stack limit on 5.x kernels.
	struct conn_state *conn_state =
		bpf_map_lookup_elem(&test_conn_state_scratch_map, &zero_key);

	if (!conn_state)
		return DAER_TC_DROP;
	__builtin_memset(conn_state, 0, sizeof(*conn_state));

	conn_state->is_wan_ingress_direction = false;
	conn_state->state = TCP_STATE_ACTIVE;
	conn_state->last_seen_ns = bpf_ktime_get_ns();
	conn_state->meta.data.has_routing = 1;
	conn_state->meta.data.outbound = outbound;
	conn_state->meta.data.mark = mark;
	conn_state->meta.data.must = 0;

	return bpf_map_update_elem(&conn_state_map, &ctx->key, conn_state, BPF_ANY);
}

static __always_inline int
setup_cached_routing_result(__u32 saddr, __u32 daddr,
			    __u16 sport, __u16 dport,
			    __u8 outbound, __u32 mark)
{
	return setup_cached_routing_result_for_proto(saddr, daddr, sport, dport,
					     IPPROTO_TCP, outbound, mark);
}

static __always_inline int
set_test_outbound_connectivity(__u8 outbound, __u8 l4proto, __u32 alive)
{
	__u32 domain_idx = l4proto == IPPROTO_UDP ? 2 : 0;
	__u32 key = ((__u32)outbound * 6) + (domain_idx * 2);

	return bpf_map_update_elem(&outbound_connectivity_map, &key, &alive,
				   BPF_ANY);
}

static __always_inline int
set_routing_epoch_port_rule(__u32 slot, __u16 port, __u8 outbound)
{
	struct match_set match_set = {};
	struct port_range port_range = {port, port};
	__u32 routing_key = slot * MAX_MATCH_SET_LEN;
	__u32 rules_len = 1;

	if (slot >= ROUTING_EPOCH_SLOT_NUM)
		return DAER_TC_DROP;

	match_set.port_range = port_range;
	match_set.type = MatchType_Port;
	match_set.outbound = outbound;

	if (bpf_map_update_elem(&routing_map, &routing_key, &match_set, BPF_ANY))
		return DAER_TC_DROP;
	if (bpf_map_update_elem(&routing_meta_map, &slot, &rules_len, BPF_ANY))
		return DAER_TC_DROP;
	return DAER_TC_PASS;
}

static __always_inline int
setup_routing_epoch_lan_ingress(struct __sk_buff *skb, __u32 active_slot)
{
	__u32 slot_zero = 0;
	int ret;

	if (set_routing_epoch_port_rule(0, 443, OUTBOUND_USER_DEFINED_MIN))
		return DAER_TC_DROP;
	if (set_routing_epoch_port_rule(1, 443,
					OUTBOUND_USER_DEFINED_MIN + 1))
		return DAER_TC_DROP;
	if (bpf_map_update_elem(&active_routing_epoch_map, &zero_key,
				&active_slot, BPF_ANY))
		return DAER_TC_DROP;

	ret = do_tproxy_lan_ingress(skb, ETH_HLEN);
	if (bpf_map_update_elem(&active_routing_epoch_map, &zero_key,
				&slot_zero, BPF_ANY))
		return DAER_TC_DROP;
	return ret;
}

static __always_inline int
set_routing_epoch_domain_rule(__u32 slot, __u8 outbound, __u32 bitmap)
{
	struct match_set domain_rule = {};
	struct match_set fallback_rule = {};
	struct routing_epoch_ip ip_key = {};
	struct domain_routing *projection;
	__u32 scratch_key = 0;
	__u32 domain_key = slot * MAX_MATCH_SET_LEN;
	__u32 fallback_key = domain_key + 1;
	__u32 rules_len = 2;

	if (slot >= ROUTING_EPOCH_SLOT_NUM)
		return DAER_TC_DROP;

	domain_rule.type = MatchType_DomainSet;
	domain_rule.outbound = outbound;
	if (bpf_map_update_elem(&routing_map, &domain_key, &domain_rule,
				BPF_ANY))
		return DAER_TC_DROP;

	fallback_rule.type = MatchType_Fallback;
	fallback_rule.outbound = OUTBOUND_USER_DEFINED_MIN + 2;
	if (bpf_map_update_elem(&routing_map, &fallback_key, &fallback_rule,
				BPF_ANY))
		return DAER_TC_DROP;
	if (bpf_map_update_elem(&routing_meta_map, &slot, &rules_len,
				BPF_ANY))
		return DAER_TC_DROP;

	// The packet generator below targets 198.51.100.20.
	ip_key.slot = slot;
	ip_key.addr[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	ip_key.addr[3] = bpf_htonl(0xc6336414);
	projection = bpf_map_lookup_elem(&test_domain_routing_scratch_map,
					 &scratch_key);
	if (!projection)
		return DAER_TC_DROP;
	__builtin_memset(projection, 0, sizeof(*projection));
	projection->bitmap[0] = bitmap;
	return bpf_map_update_elem(&domain_routing_map, &ip_key, projection,
				   BPF_ANY);
}

static __always_inline int
setup_routing_epoch_domain_lan_ingress(struct __sk_buff *skb,
				       __u32 active_slot)
{
	__u32 zero_key = 0;
	int ret;

	// Only slot zero projects this destination into the domain rule.
	if (set_routing_epoch_domain_rule(0, OUTBOUND_USER_DEFINED_MIN, 1))
		return DAER_TC_DROP;
	if (set_routing_epoch_domain_rule(1, OUTBOUND_USER_DEFINED_MIN + 1, 0))
		return DAER_TC_DROP;
	if (bpf_map_update_elem(&active_routing_epoch_map, &zero_key,
				&active_slot, BPF_ANY))
		return DAER_TC_DROP;

	ret = do_tproxy_lan_ingress(skb, ETH_HLEN);
	zero_key = 0;
	if (bpf_map_update_elem(&active_routing_epoch_map, &zero_key,
				&zero_key, BPF_ANY))
		return DAER_TC_DROP;
	return ret;
}

static __always_inline int
check_routing_epoch_lan_ingress(struct __sk_buff *skb,
				__u32 expected_status_code,
				__u32 saddr, __u32 daddr,
				__u16 sport, __u16 dport,
				__u8 expected_outbound,
				__u8 expected_epoch_slot)
{
	struct tuples_key key = {};
	struct conn_state *conn_state;
	struct routing_handoff_entry *handoff;

	if (check_tcp_conn_state_ipv4_tcp(skb, expected_status_code,
					  saddr, daddr, sport, dport,
					  expected_outbound, 0, true))
		return DAER_TC_DROP;

	key.sip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key.sip.u6_addr32[3] = bpf_htonl(saddr);
	key.dip.u6_addr32[2] = bpf_htonl(DAER_IPV4_MAPPED_WORD);
	key.dip.u6_addr32[3] = bpf_htonl(daddr);
	key.sport = bpf_htons(sport);
	key.dport = bpf_htons(dport);
	key.l4proto = IPPROTO_TCP;

	conn_state = bpf_map_lookup_elem(&conn_state_map, &key);
	if (!conn_state || conn_state->routing_epoch_slot != expected_epoch_slot ||
	    conn_state->datapath_generation != PARAM.datapath_generation) {
		bpf_printk("conn_state routing epoch slot mismatch\n");
		return DAER_TC_DROP;
	}

	handoff = bpf_map_lookup_elem(&routing_handoff_map, &key);
	if (!handoff || handoff->result.outbound != expected_outbound ||
	    handoff->result.routing_epoch_slot != expected_epoch_slot ||
	    handoff->result.datapath_generation != PARAM.datapath_generation) {
		bpf_printk("routing handoff epoch attribution mismatch\n");
		return DAER_TC_DROP;
	}

	return DAER_TC_PASS;
}

// Test cases, split by domain inside this single translation unit.
#include "cases/routing_match.h"
#include "cases/conntrack.h"
#include "cases/fragments_and_epochs.h"
#include "cases/ab_lan_udp.h"
#include "cases/ab_rebind_and_parser.h"
#include "cases/shared_role.h"
