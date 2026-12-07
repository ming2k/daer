#include "headers/vmlinux.h"
#define P(t) _Static_assert(1,""); 
int a = sizeof(struct ethhdr);
int b = sizeof(struct iphdr);
int c = sizeof(struct ipv6hdr);
int d = sizeof(struct tcphdr);
int e = sizeof(struct udphdr);
int f = sizeof(struct icmp6hdr);
int g = sizeof(struct frag_hdr);
int h = sizeof(struct __sk_buff);
int i = sizeof(struct bpf_sock);
int j = sizeof(struct bpf_sock_addr);
int k = sizeof(struct bpf_sock_tuple);
int l = offsetof(struct __sk_buff, mark);
int m = offsetof(struct __sk_buff, protocol);
int n = offsetof(struct bpf_sock, mark);
