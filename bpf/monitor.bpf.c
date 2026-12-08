//go:build ignore

#include "headers/vmlinux.h"
#include "headers/bpf/bpf_helpers.h"

#define MAX_ENTRIES 1024

struct network_stats {
    __u64 rx_bytes;
    __u64 tx_bytes;
};

struct file_event {
    __u64 cgroup_id;
    __u32 pid;
    __u8 command[16];
    __u8 filename[256];
};

const struct file_event *unused_file_event __attribute__((unused));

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

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} file_events SEC(".maps");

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

SEC("tp/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx){

    __u64 cgroup_id = bpf_get_current_cgroup_id();

    if (bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id) == NULL) {
        return 0;
    }

    struct file_event *event = bpf_ringbuf_reserve(&file_events, sizeof(struct file_event), 0);

    if (!event) {
        return 0;
    }

    event->cgroup_id = cgroup_id;
    event->pid = bpf_get_current_pid_tgid() >> 32;
    bpf_get_current_comm(&event->command, sizeof(event->command));
    bpf_probe_read_user_str(&event->filename, sizeof(event->filename), (const char *)ctx->args[1]);

    bpf_ringbuf_submit(event, 0);

    return 0;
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
