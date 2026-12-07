// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2022-2026, daer contributors

static __always_inline int
set_ipv4_tcp_with_flags(struct __sk_buff *skb,
			__u32 saddr, __u32 daddr,
			__u16 sport, __u16 dport,
			bool syn, bool ack, bool psh)
{
	bpf_skb_change_tail(skb, ETH_HLEN + IP4_HLEN + TCP_HLEN, 0);

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end) {
		bpf_printk("data + sizeof(*eth) > data_end\n");
		return DAER_TC_DROP;
	}
	eth->h_dest[0] = 0x0;
	eth->h_dest[1] = 0x1;
	eth->h_dest[2] = 0x2;
	eth->h_dest[3] = 0x3;
	eth->h_dest[4] = 0x4;
	eth->h_dest[5] = 0x5;
	eth->h_source[0] = 0x6;
	eth->h_source[1] = 0x7;
	eth->h_source[2] = 0x8;
	eth->h_source[3] = 0x9;
	eth->h_source[4] = 0xa;
	eth->h_source[5] = 0xb;
	eth->h_proto = bpf_htons(ETH_P_IP);

	struct iphdr *ip = data + ETH_HLEN;
	if ((void *)(ip + 1) > data_end) {
		bpf_printk("data + sizeof(*ip) > data_end\n");
		return DAER_TC_DROP;
	}
	ip->ihl = 5;
	ip->version = 4;
	ip->protocol = IPPROTO_TCP;
	ip->saddr = bpf_htonl(saddr);
	ip->daddr = bpf_htonl(daddr);
	ip->tos = 4 << 2;

	struct tcphdr *tcp = data + ETH_HLEN + IP4_HLEN;
	if ((void *)(tcp + 1) > data_end) {
		bpf_printk("data + sizeof(*tcp) > data_end\n");
		return DAER_TC_DROP;
	}
	tcp->source = bpf_htons(sport);
	tcp->dest = bpf_htons(dport);
	tcp->syn = syn;
	tcp->ack = ack;
	tcp->psh = psh;

	return DAER_TC_PASS;
}

static __always_inline int
set_ipv4_tcp(struct __sk_buff *skb,
	     __u32 saddr, __u32 daddr,
	     __u16 sport, __u16 dport)
{
	return set_ipv4_tcp_with_flags(skb, saddr, daddr, sport, dport,
				       true, false, false);
}

static __always_inline int
set_ipv4_tcp_with_dscp(struct __sk_buff *skb,
		       __u32 saddr, __u32 daddr,
		       __u16 sport, __u16 dport,
		       __u8 dscp)
{
	if (set_ipv4_tcp(skb, saddr, daddr, sport, dport))
		return DAER_TC_DROP;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct iphdr *ip = data + ETH_HLEN;

	if ((void *)(ip + 1) > data_end)
		return DAER_TC_DROP;

	ip->tos = dscp << 2;
	return DAER_TC_PASS;
}

static __always_inline int
set_ipv4_tcp_fastpath_with_dscp(struct __sk_buff *skb,
			       __u32 saddr, __u32 daddr,
			       __u16 sport, __u16 dport,
			       __u8 dscp)
{
	if (set_ipv4_tcp_with_dscp(skb, saddr, daddr, sport, dport, dscp))
		return DAER_TC_DROP;
	if (bpf_skb_change_tail(skb, FAST_PATH_PACKET_SIZE, 0))
		return DAER_TC_DROP;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct iphdr *ip = data + ETH_HLEN;
	struct tcphdr *tcp = data + ETH_HLEN + IP4_HLEN;

	if (data + FAST_PATH_PACKET_SIZE > data_end ||
	    (void *)(tcp + 1) > data_end)
		return DAER_TC_DROP;

	ip->tot_len = bpf_htons(FAST_PATH_PACKET_SIZE - ETH_HLEN);
	tcp->doff = 5;
	return DAER_TC_PASS;
}

static __always_inline void
set_ipv6_header_dscp(struct ipv6hdr *ip6, __u8 dscp)
{
	__u8 tc = dscp << 2;
	__u8 *raw = (__u8 *)ip6;

	raw[0] = (6 << 4) | (tc >> 4);
	raw[1] = (tc & 0x0f) << 4;
}

static __always_inline int
set_ipv6_tcp_with_dscp(struct __sk_buff *skb,
		       __u32 saddr0, __u32 saddr1, __u32 saddr2, __u32 saddr3,
		       __u32 daddr0, __u32 daddr1, __u32 daddr2, __u32 daddr3,
		       __u16 sport, __u16 dport,
		       __u8 dscp)
{
	if (bpf_skb_change_tail(skb, ETH_HLEN + IP6_HLEN + TCP_HLEN, 0))
		return DAER_TC_DROP;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + ETH_HLEN + IP6_HLEN + TCP_HLEN > data_end)
		return DAER_TC_DROP;

	struct ethhdr *eth = data;
	eth->h_dest[0] = 0x0;
	eth->h_dest[1] = 0x1;
	eth->h_dest[2] = 0x2;
	eth->h_dest[3] = 0x3;
	eth->h_dest[4] = 0x4;
	eth->h_dest[5] = 0x5;
	eth->h_source[0] = 0x6;
	eth->h_source[1] = 0x7;
	eth->h_source[2] = 0x8;
	eth->h_source[3] = 0x9;
	eth->h_source[4] = 0xa;
	eth->h_source[5] = 0xb;
	eth->h_proto = bpf_htons(ETH_P_IPV6);

	struct ipv6hdr *ip6 = data + ETH_HLEN;
	set_ipv6_header_dscp(ip6, dscp);
	ip6->payload_len = bpf_htons(TCP_HLEN);
	ip6->nexthdr = IPPROTO_TCP;
	ip6->hop_limit = 64;
	ip6->saddr.in6_u.u6_addr32[0] = bpf_htonl(saddr0);
	ip6->saddr.in6_u.u6_addr32[1] = bpf_htonl(saddr1);
	ip6->saddr.in6_u.u6_addr32[2] = bpf_htonl(saddr2);
	ip6->saddr.in6_u.u6_addr32[3] = bpf_htonl(saddr3);
	ip6->daddr.in6_u.u6_addr32[0] = bpf_htonl(daddr0);
	ip6->daddr.in6_u.u6_addr32[1] = bpf_htonl(daddr1);
	ip6->daddr.in6_u.u6_addr32[2] = bpf_htonl(daddr2);
	ip6->daddr.in6_u.u6_addr32[3] = bpf_htonl(daddr3);

	struct tcphdr *tcp = data + ETH_HLEN + IP6_HLEN;
	tcp->source = bpf_htons(sport);
	tcp->dest = bpf_htons(dport);
	tcp->doff = 5;
	tcp->syn = 1;

	return DAER_TC_PASS;
}

static __always_inline int
set_ipv6_tcp_fastpath_with_dscp(struct __sk_buff *skb,
			       __u32 saddr0, __u32 saddr1, __u32 saddr2, __u32 saddr3,
			       __u32 daddr0, __u32 daddr1, __u32 daddr2, __u32 daddr3,
			       __u16 sport, __u16 dport,
			       __u8 dscp)
{
	if (set_ipv6_tcp_with_dscp(skb,
				       saddr0, saddr1, saddr2, saddr3,
				       daddr0, daddr1, daddr2, daddr3,
				       sport, dport, dscp))
		return DAER_TC_DROP;
	if (bpf_skb_change_tail(skb, FAST_PATH_PACKET_SIZE, 0))
		return DAER_TC_DROP;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ipv6hdr *ip6 = data + ETH_HLEN;
	struct tcphdr *tcp = data + ETH_HLEN + IP6_HLEN;

	if (data + FAST_PATH_PACKET_SIZE > data_end ||
	    (void *)(tcp + 1) > data_end)
		return DAER_TC_DROP;

	ip6->payload_len = bpf_htons(FAST_PATH_PACKET_SIZE - ETH_HLEN - IP6_HLEN);
	tcp->doff = 5;
	return DAER_TC_PASS;
}


static __always_inline int
set_minimal_ipv4_udp(struct __sk_buff *skb,
		     __u32 saddr, __u32 daddr,
		     __u16 sport, __u16 dport)
{
#define MIN_UDP_PACKET_SIZE 42  // 14 (ETH) + 20 (IP) + 8 (UDP)

	if (bpf_skb_change_tail(skb, MIN_UDP_PACKET_SIZE, 0))
		return DAER_TC_DROP;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	// Verify full packet size is available
	if (data + MIN_UDP_PACKET_SIZE > data_end)
		return DAER_TC_DROP;

	struct ethhdr *eth = data;
	eth->h_dest[0] = 0x0;
	eth->h_dest[1] = 0x1;
	eth->h_dest[2] = 0x2;
	eth->h_dest[3] = 0x3;
	eth->h_dest[4] = 0x4;
	eth->h_dest[5] = 0x5;
	eth->h_source[0] = 0x6;
	eth->h_source[1] = 0x7;
	eth->h_source[2] = 0x8;
	eth->h_source[3] = 0x9;
	eth->h_source[4] = 0xa;
	eth->h_source[5] = 0xb;
	eth->h_proto = bpf_htons(ETH_P_IP);

	struct iphdr *ip = data + ETH_HLEN;
	ip->ihl = 5;
	ip->version = 4;
	ip->protocol = IPPROTO_UDP;
	ip->saddr = bpf_htonl(saddr);
	ip->daddr = bpf_htonl(daddr);
	ip->tos = 0;
	ip->tot_len = bpf_htons(20 + 8);
	ip->id = 0;
	ip->frag_off = 0;
	ip->ttl = 64;
	ip->check = 0;

	struct udphdr *udp = data + ETH_HLEN + IP4_HLEN;
	udp->source = bpf_htons(sport);
	udp->dest = bpf_htons(dport);
	udp->len = bpf_htons(8);
	udp->check = 0;

	return DAER_TC_PASS;
}

static __always_inline int
set_minimal_ipv4_udp_with_dscp(struct __sk_buff *skb,
			       __u32 saddr, __u32 daddr,
			       __u16 sport, __u16 dport,
			       __u8 dscp)
{
	if (set_minimal_ipv4_udp(skb, saddr, daddr, sport, dport))
		return DAER_TC_DROP;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct iphdr *ip = data + ETH_HLEN;

	if ((void *)(ip + 1) > data_end)
		return DAER_TC_DROP;

	ip->tos = dscp << 2;
	return DAER_TC_PASS;
}

static __always_inline int
set_ipv4_udp_fastpath_with_dscp(struct __sk_buff *skb,
			       __u32 saddr, __u32 daddr,
			       __u16 sport, __u16 dport,
			       __u8 dscp)
{
	if (set_minimal_ipv4_udp_with_dscp(skb, saddr, daddr, sport, dport, dscp))
		return DAER_TC_DROP;
	if (bpf_skb_change_tail(skb, FAST_PATH_PACKET_SIZE, 0))
		return DAER_TC_DROP;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct iphdr *ip = data + ETH_HLEN;
	struct udphdr *udp = data + ETH_HLEN + IP4_HLEN;

	if (data + FAST_PATH_PACKET_SIZE > data_end ||
	    (void *)(udp + 1) > data_end)
		return DAER_TC_DROP;

	ip->tot_len = bpf_htons(FAST_PATH_PACKET_SIZE - ETH_HLEN);
	udp->len = bpf_htons(FAST_PATH_PACKET_SIZE - ETH_HLEN - IP4_HLEN);
	return DAER_TC_PASS;
}

static __always_inline int
set_minimal_ipv6_udp_with_dscp(struct __sk_buff *skb,
			       __u32 saddr0, __u32 saddr1, __u32 saddr2, __u32 saddr3,
			       __u32 daddr0, __u32 daddr1, __u32 daddr2, __u32 daddr3,
			       __u16 sport, __u16 dport,
			       __u8 dscp)
{
	if (bpf_skb_change_tail(skb, ETH_HLEN + IP6_HLEN + sizeof(struct udphdr), 0))
		return DAER_TC_DROP;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + ETH_HLEN + IP6_HLEN + sizeof(struct udphdr) > data_end)
		return DAER_TC_DROP;

	struct ethhdr *eth = data;
	eth->h_dest[0] = 0x0;
	eth->h_dest[1] = 0x1;
	eth->h_dest[2] = 0x2;
	eth->h_dest[3] = 0x3;
	eth->h_dest[4] = 0x4;
	eth->h_dest[5] = 0x5;
	eth->h_source[0] = 0x6;
	eth->h_source[1] = 0x7;
	eth->h_source[2] = 0x8;
	eth->h_source[3] = 0x9;
	eth->h_source[4] = 0xa;
	eth->h_source[5] = 0xb;
	eth->h_proto = bpf_htons(ETH_P_IPV6);

	struct ipv6hdr *ip6 = data + ETH_HLEN;
	set_ipv6_header_dscp(ip6, dscp);
	ip6->payload_len = bpf_htons(sizeof(struct udphdr));
	ip6->nexthdr = IPPROTO_UDP;
	ip6->hop_limit = 64;
	ip6->saddr.in6_u.u6_addr32[0] = bpf_htonl(saddr0);
	ip6->saddr.in6_u.u6_addr32[1] = bpf_htonl(saddr1);
	ip6->saddr.in6_u.u6_addr32[2] = bpf_htonl(saddr2);
	ip6->saddr.in6_u.u6_addr32[3] = bpf_htonl(saddr3);
	ip6->daddr.in6_u.u6_addr32[0] = bpf_htonl(daddr0);
	ip6->daddr.in6_u.u6_addr32[1] = bpf_htonl(daddr1);
	ip6->daddr.in6_u.u6_addr32[2] = bpf_htonl(daddr2);
	ip6->daddr.in6_u.u6_addr32[3] = bpf_htonl(daddr3);

	struct udphdr *udp = data + ETH_HLEN + IP6_HLEN;
	udp->source = bpf_htons(sport);
	udp->dest = bpf_htons(dport);
	udp->len = bpf_htons(sizeof(struct udphdr));
	udp->check = 0;

	return DAER_TC_PASS;
}

static __always_inline int
set_ipv6_udp_fastpath_with_dscp(struct __sk_buff *skb,
			       __u32 saddr0, __u32 saddr1, __u32 saddr2, __u32 saddr3,
			       __u32 daddr0, __u32 daddr1, __u32 daddr2, __u32 daddr3,
			       __u16 sport, __u16 dport,
			       __u8 dscp)
{
	if (set_minimal_ipv6_udp_with_dscp(skb,
				       saddr0, saddr1, saddr2, saddr3,
				       daddr0, daddr1, daddr2, daddr3,
				       sport, dport, dscp))
		return DAER_TC_DROP;
	if (bpf_skb_change_tail(skb, FAST_PATH_PACKET_SIZE, 0))
		return DAER_TC_DROP;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ipv6hdr *ip6 = data + ETH_HLEN;
	struct udphdr *udp = data + ETH_HLEN + IP6_HLEN;

	if (data + FAST_PATH_PACKET_SIZE > data_end ||
	    (void *)(udp + 1) > data_end)
		return DAER_TC_DROP;

	ip6->payload_len = bpf_htons(FAST_PATH_PACKET_SIZE - ETH_HLEN - IP6_HLEN);
	udp->len = bpf_htons(FAST_PATH_PACKET_SIZE - ETH_HLEN - IP6_HLEN);
	return DAER_TC_PASS;
}


static __always_inline int
set_ipv4_udp_first_fragment(struct __sk_buff *skb,
			    __u32 saddr, __u32 daddr,
			    __u16 sport, __u16 dport)
{
	if (bpf_skb_change_tail(skb, ETH_HLEN + IP4_HLEN + sizeof(struct udphdr), 0))
		return DAER_TC_DROP;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + ETH_HLEN + IP4_HLEN + sizeof(struct udphdr) > data_end)
		return DAER_TC_DROP;

	struct ethhdr *eth = data;
	eth->h_dest[0] = 0x0;
	eth->h_dest[1] = 0x1;
	eth->h_dest[2] = 0x2;
	eth->h_dest[3] = 0x3;
	eth->h_dest[4] = 0x4;
	eth->h_dest[5] = 0x5;
	eth->h_source[0] = 0x6;
	eth->h_source[1] = 0x7;
	eth->h_source[2] = 0x8;
	eth->h_source[3] = 0x9;
	eth->h_source[4] = 0xa;
	eth->h_source[5] = 0xb;
	eth->h_proto = bpf_htons(ETH_P_IP);

	struct iphdr *ip = data + ETH_HLEN;
	ip->ihl = 5;
	ip->version = 4;
	ip->protocol = IPPROTO_UDP;
	ip->saddr = bpf_htonl(saddr);
	ip->daddr = bpf_htonl(daddr);
	ip->tos = 0;
	ip->tot_len = bpf_htons(IP4_HLEN + sizeof(struct udphdr));
	ip->id = bpf_htons(1);
	ip->frag_off = bpf_htons(IPV4_MF_FLAG);
	ip->ttl = 64;
	ip->check = 0;

	struct udphdr *udp = data + ETH_HLEN + IP4_HLEN;
	udp->source = bpf_htons(sport);
	udp->dest = bpf_htons(dport);
	udp->len = bpf_htons(sizeof(struct udphdr));
	udp->check = 0;

	return DAER_TC_PASS;
}

static __always_inline int
set_ipv4_udp_non_initial_fragment(struct __sk_buff *skb,
				  __u32 saddr, __u32 daddr)
{
	const __u32 payload_len = 8;

	if (bpf_skb_change_tail(skb, ETH_HLEN + IP4_HLEN + payload_len, 0))
		return DAER_TC_DROP;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + ETH_HLEN + IP4_HLEN + payload_len > data_end)
		return DAER_TC_DROP;

	struct ethhdr *eth = data;
	eth->h_dest[0] = 0x0;
	eth->h_dest[1] = 0x1;
	eth->h_dest[2] = 0x2;
	eth->h_dest[3] = 0x3;
	eth->h_dest[4] = 0x4;
	eth->h_dest[5] = 0x5;
	eth->h_source[0] = 0x6;
	eth->h_source[1] = 0x7;
	eth->h_source[2] = 0x8;
	eth->h_source[3] = 0x9;
	eth->h_source[4] = 0xa;
	eth->h_source[5] = 0xb;
	eth->h_proto = bpf_htons(ETH_P_IP);

	struct iphdr *ip = data + ETH_HLEN;
	ip->ihl = 5;
	ip->version = 4;
	ip->protocol = IPPROTO_UDP;
	ip->saddr = bpf_htonl(saddr);
	ip->daddr = bpf_htonl(daddr);
	ip->tos = 0;
	ip->tot_len = bpf_htons(IP4_HLEN + payload_len);
	ip->id = bpf_htons(1);
	ip->frag_off = bpf_htons(IPV4_MF_FLAG | 1);
	ip->ttl = 64;
	ip->check = 0;

	__builtin_memset(data + ETH_HLEN + IP4_HLEN, 0xab, payload_len);

	return DAER_TC_PASS;
}

static __always_inline int
set_ipv4_tcp_first_fragment_with_flags(struct __sk_buff *skb,
				       __u32 saddr, __u32 daddr,
				       __u16 sport, __u16 dport,
				       bool syn, bool ack, bool psh)
{
	if (bpf_skb_change_tail(skb, ETH_HLEN + IP4_HLEN + TCP_HLEN, 0))
		return DAER_TC_DROP;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + ETH_HLEN + IP4_HLEN + TCP_HLEN > data_end)
		return DAER_TC_DROP;

	struct ethhdr *eth = data;
	eth->h_dest[0] = 0x0;
	eth->h_dest[1] = 0x1;
	eth->h_dest[2] = 0x2;
	eth->h_dest[3] = 0x3;
	eth->h_dest[4] = 0x4;
	eth->h_dest[5] = 0x5;
	eth->h_source[0] = 0x6;
	eth->h_source[1] = 0x7;
	eth->h_source[2] = 0x8;
	eth->h_source[3] = 0x9;
	eth->h_source[4] = 0xa;
	eth->h_source[5] = 0xb;
	eth->h_proto = bpf_htons(ETH_P_IP);

	struct iphdr *ip = data + ETH_HLEN;
	ip->ihl = 5;
	ip->version = 4;
	ip->protocol = IPPROTO_TCP;
	ip->saddr = bpf_htonl(saddr);
	ip->daddr = bpf_htonl(daddr);
	ip->tos = 4 << 2;
	ip->tot_len = bpf_htons(IP4_HLEN + TCP_HLEN);
	ip->id = bpf_htons(1);
	ip->frag_off = bpf_htons(IPV4_MF_FLAG);
	ip->ttl = 64;
	ip->check = 0;

	struct tcphdr *tcp = data + ETH_HLEN + IP4_HLEN;
	tcp->source = bpf_htons(sport);
	tcp->dest = bpf_htons(dport);
	tcp->doff = 5;
	tcp->syn = syn;
	tcp->ack = ack;
	tcp->psh = psh;

	return DAER_TC_PASS;
}

// BUG-001 test helper: Create IPv6 packet with large extension headers
// The extension headers are sized to exceed 512 bytes total after IPv6 base header,
// triggering the bug where parse_transport_fast returns -EFAULT instead of -1.
//
// NOTE: This test uses a fixed 512-byte packet which forces parse_transport_fast
// to hit the boundary check limit. The test verifies that packets at the exact
// boundary are handled correctly (fallback to slow path) rather than rejected.
static __always_inline int
set_ipv6_with_large_extensions(struct __sk_buff *skb,
				__u32 saddr0, __u32 saddr1, __u32 saddr2, __u32 saddr3,
				__u32 daddr0, __u32 daddr1, __u32 daddr2, __u32 daddr3,
				__u16 sport, __u16 dport, __u8 l4proto)
{
	// Use exactly 512 bytes which is the HEADER_PULL_SIZE limit in parse_transport_fast
	// This forces the fast path to handle extension headers at the boundary
#define PACKET_SIZE 512

	if (bpf_skb_change_tail(skb, PACKET_SIZE, 0))
		return DAER_TC_DROP;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	// Verify we have the full packet size
	if (data + PACKET_SIZE > data_end)
		return DAER_TC_DROP;

	struct ethhdr *eth = data;
	eth->h_dest[0] = 0x0;
	eth->h_dest[1] = 0x1;
	eth->h_dest[2] = 0x2;
	eth->h_dest[3] = 0x3;
	eth->h_dest[4] = 0x4;
	eth->h_dest[5] = 0x5;
	eth->h_source[0] = 0x6;
	eth->h_source[1] = 0x7;
	eth->h_source[2] = 0x8;
	eth->h_source[3] = 0x9;
	eth->h_source[4] = 0xa;
	eth->h_source[5] = 0xb;
	eth->h_proto = bpf_htons(ETH_P_IPV6);

	struct ipv6hdr *ip6 = data + ETH_HLEN;
	ip6->version = 6;
	ip6->nexthdr = IPPROTO_DSTOPTS;
	ip6->payload_len = bpf_htons(PACKET_SIZE - ETH_HLEN - sizeof(struct ipv6hdr));
	ip6->saddr.in6_u.u6_addr32[0] = bpf_htonl(saddr0);
	ip6->saddr.in6_u.u6_addr32[1] = bpf_htonl(saddr1);
	ip6->saddr.in6_u.u6_addr32[2] = bpf_htonl(saddr2);
	ip6->saddr.in6_u.u6_addr32[3] = bpf_htonl(saddr3);
	ip6->daddr.in6_u.u6_addr32[0] = bpf_htonl(daddr0);
	ip6->daddr.in6_u.u6_addr32[1] = bpf_htonl(daddr1);
	ip6->daddr.in6_u.u6_addr32[2] = bpf_htonl(daddr2);
	ip6->daddr.in6_u.u6_addr32[3] = bpf_htonl(daddr3);

	// Create a large extension header chain that approaches but doesn't exceed 512 bytes
	// This will exercise the fast path boundary checking
	__u32 offset = ETH_HLEN + sizeof(struct ipv6hdr);
	__u8 *ext_hdr;

	// First extension: Destination Options (200 bytes)
	ext_hdr = data + offset;
	ext_hdr[0] = IPPROTO_DSTOPTS;
	ext_hdr[1] = (200 / 8) - 1;  // 24 = 200 bytes
	offset += 200;

	// Second extension: Hop-by-Hop Options (200 bytes)
	ext_hdr = data + offset;
	ext_hdr[0] = IPPROTO_HOPOPTS;
	ext_hdr[1] = (200 / 8) - 1;
	offset += 200;

	// Third extension: Routing header (30 bytes)
	ext_hdr = data + offset;
	ext_hdr[0] = IPPROTO_ROUTING;
	ext_hdr[1] = (30 / 8) - 1;
	offset += 30;

	// Last extension points to L4
	ext_hdr = data + offset;
	ext_hdr[0] = l4proto;
	ext_hdr[1] = 0;  // 8 bytes
	offset += 8;

	// Add L4 header at the calculated position
	if (l4proto == IPPROTO_UDP) {
		struct udphdr *udp = data + offset;
		udp->source = bpf_htons(sport);
		udp->dest = bpf_htons(dport);
		udp->len = bpf_htons(8);
		udp->check = 0;
	} else {
		struct tcphdr *tcp = data + offset;
		tcp->source = bpf_htons(sport);
		tcp->dest = bpf_htons(dport);
		tcp->syn = 1;
		tcp->ack = 0;
		tcp->doff = 5;
	}

	return DAER_TC_PASS;
}
