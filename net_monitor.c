// +build ignore

#define __TARGET_ARCH_x86 // Tells the compiler how to read x86 CPU registers

#include <linux/bpf.h>
#include <linux/ptrace.h> // <-- This provides the 'struct pt_regs' definition!
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <stddef.h>       // For size_t

char __license[] SEC("license") = "Dual MIT/GPL";

// Shared memory map to pass data from Kernel to User-space
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u32);
    __type(value, __u64);
} tx_bytes SEC(".maps");

// Hook directly into the kernel's TCP send function
SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(tcp_sendmsg, void *sk, void *msg, size_t size) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    // Skip kernel background noise
    if (pid == 0) return 0;

    __u64 *bytes = bpf_map_lookup_elem(&tx_bytes, &pid);
    if (bytes) {
        __sync_fetch_and_add(bytes, size); // Atomic add if it exists
    } else {
        __u64 init_val = size;
        bpf_map_update_elem(&tx_bytes, &pid, &init_val, BPF_ANY); // Insert if new
    }
    return 0;
}