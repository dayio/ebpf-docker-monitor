//go:build ignore

#include "headers/vmlinux.h"
#include "headers/bpf/bpf_helpers.h"

#define MAX_ENTRIES 1024

struct network_stats {
    __u64 rx_bytes;
    __u64 tx_bytes;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u64);
    __type(value, struct network_stats);
} container_network_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u64);
    __type(value, __u8);
} tracked_cgroups SEC(".maps");

void increment_network_counter(struct __sk_buff *skb, bool is_ingress){

    __u64 cgroup_id = bpf_skb_cgroup_id(skb);

    if (bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id) == NULL) {
        return;
    }

    struct network_stats *stats = bpf_map_lookup_elem(&container_network_stats, &cgroup_id);

    if(stats == NULL){
        return;
    }

    if(is_ingress){
        __sync_fetch_and_add(&stats->rx_bytes, skb->len);

        bpf_printk("packet IN");
    } else {
        __sync_fetch_and_add(&stats->tx_bytes, skb->len);

        bpf_printk("packet OUT");
    }

}

SEC("cgroup_skb/ingress")
int handle_ingress(struct __sk_buff *skb){
    increment_network_counter(skb, true);

    return 1;
}

SEC("cgroup_skb/egress")
int handle_egress(struct __sk_buff *skb){
    increment_network_counter(skb, false);

    return 1;
}


char LICENSE[] SEC("license") = "Dual BSD/GPL";
