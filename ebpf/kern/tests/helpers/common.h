// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2022-2026, daer contributors

#define IP4_HLEN sizeof(struct iphdr)
#define IP6_HLEN sizeof(struct ipv6hdr)
#define TCP_HLEN sizeof(struct tcphdr)
#define IPV4_MF_FLAG 0x2000
#define FAST_PATH_PACKET_SIZE 160

#define OUTBOUND_USER_DEFINED_MIN 2

#define IPV4(a, b, c, d) (((a) << 24) | ((b) << 16) | ((c) << 8) | (d))

/* ABI-independent L2 address comparison and packet writing used by the probes
 * below to put a packet on the wire as a specific LAN host. */
static __always_inline bool ab_mac6_equal(const __u8 *a, const __u8 *b)
{
	for (int i = 0; i < 6; i++)
		if (a[i] != b[i])
			return false;
	return true;
}

/* Writes the packet's L2 addresses. Raw `skb->data` stores are rejected by the
 * verifier for a packet that was never pulled, so use the helper the datapath
 * itself uses to rewrite the header. */
static __always_inline int ab_store_l2_addrs(struct __sk_buff *skb, __u8 smac,
					     __u8 dmac)
{
	__u8 source[6] = { 0, 0, 0, 0, 0, smac };
	__u8 dest[6] = { 0, 0, 0, 0, 0, dmac };

	if (bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_source), source,
				sizeof(source), 0))
		return 1;
	return bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_dest), dest,
				   sizeof(dest), 0) ? 2 : 0;
}

static const __u32 four_key = 4;

/* Reads a bpf_stats_map counter. Callers compare deltas because all test
 * programs of an object share one map. ~0ULL marks a missing key so a failed
 * read can never look like a zero counter. */
static __always_inline __u64 ab_read_stat(__u32 key)
{
	__u64 *value = bpf_map_lookup_elem(&bpf_stats_map, &key);

	return value ? *value : ~0ULL;
}


static __always_inline void
set_routing_fallback(__u8 outbound, bool must)
{
	struct match_set ms = {};
	ms.not = false;
	ms.type = MatchType_Fallback;
	ms.outbound = outbound;
	ms.must = must;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &one_key, &ms, BPF_ANY);
}

// BUG-002 test helper: Create a minimal IPv4 UDP packet (42 bytes total)
// This is the smallest valid UDP packet, used to test the bug where
// parse_transport_fast incorrectly uses sizeof(struct tcphdr) for boundary check.
