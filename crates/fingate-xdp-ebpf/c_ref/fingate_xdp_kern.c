/* Phase C6: Reference Linux libbpf C XDP Program (`fingate_xdp_kern.c`).
 *
 * Build on Linux bare-metal host:
 *   clang -O2 -g -target bpf -c crates/fingate-xdp-ebpf/c_ref/fingate_xdp_kern.c \
 *         -o target/fingate_xdp_kern.o
 * Load & pin:
 *   bpftool prog load target/fingate_xdp_kern.o /sys/fs/bpf/fingate_xdp_prog \
 *           pinmaps /sys/fs/bpf/
 */

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u32);
} fingate_kill_xdp SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_XSKMAP);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u32);
} fingate_xsk_map SEC(".maps");

SEC("xdp")
int fingate_xdp_ingress(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    if (ip->protocol != IPPROTO_TCP)
        return XDP_PASS;

    __u32 ip_hlen = ip->ihl * 4;
    if (ip_hlen < sizeof(*ip))
        return XDP_PASS;

    struct tcphdr *tcp = (void *)ip + ip_hlen;
    if ((void *)(tcp + 1) > data_end)
        return XDP_PASS;

    __u32 key_kill = 0;
    __u32 key_port = 1;
    __u32 *kill_flag = bpf_map_lookup_elem(&fingate_kill_xdp, &key_kill);
    __u32 *watch_port = bpf_map_lookup_elem(&fingate_kill_xdp, &key_port);

    __u16 dst_port = bpf_ntohs(tcp->dest);
    int matches = (!watch_port || *watch_port == 0 || dst_port == (__u16)(*watch_port));

    if (kill_flag && *kill_flag != 0 && matches) {
        return XDP_DROP;
    }

    if (watch_port && *watch_port != 0 && dst_port == (__u16)(*watch_port)) {
        return bpf_redirect_map(&fingate_xsk_map, ctx->rx_queue_index, XDP_PASS);
    }

    return XDP_PASS;
}

char _license[] SEC("license") = "Dual MIT/GPL";
