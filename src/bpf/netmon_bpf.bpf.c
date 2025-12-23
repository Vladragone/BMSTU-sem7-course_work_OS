#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#include "../common/netmon_uapi.h"

#define AF_INET 2

char LICENSE[] SEC("license") = "GPL";

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, NETMON_MAX_ADDR_FILTERS);
    __type(key, __u32);   
    __type(value, __u8);
} addr_allow_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, NETMON_MAX_PID_FILTERS);
    __type(key, __u32);  
    __type(value, __u8);  
} pid_allow SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

static __always_inline bool filter_ok_v4(__u32 saddr, __u32 daddr, __u32 tgid)
{
    return true;
}

const volatile __u32 cfg_en_addr_filter = 0;
const volatile __u32 cfg_en_pid_filter  = 0;

static __always_inline bool filter2_ok(__u32 saddr, __u32 daddr, __u32 tgid)
{
    if (cfg_en_addr_filter) {
        __u8 *v1 = bpf_map_lookup_elem(&addr_allow_v4, &saddr);
        __u8 *v2 = bpf_map_lookup_elem(&addr_allow_v4, &daddr);
        if (!v1 && !v2) return false;
    }
    if (cfg_en_pid_filter) {
        __u8 *vp = bpf_map_lookup_elem(&pid_allow, &tgid);
        if (!vp) return false;
    }
    return true;
}

static __always_inline void fill_ids(struct netmon_event *e)
{
    __u64 pidtgid = bpf_get_current_pid_tgid();
    __u64 uidgid  = bpf_get_current_uid_gid();
    e->pid  = (__u32)pidtgid;
    e->tgid = (__u32)(pidtgid >> 32);
    e->uid  = (__u32)uidgid;
    e->gid  = (__u32)(uidgid >> 32);
    e->ts_ns = bpf_ktime_get_ns();
}

static __always_inline int emit_event_v4(__u8 proto, __u32 saddr, __u32 daddr, __u16 sport, __u16 dport,
                                         __u32 type, __u32 aux)
{
    struct netmon_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;

    fill_ids(e);
    e->t.saddr = saddr;
    e->t.daddr = daddr;
    e->t.sport = sport;
    e->t.dport = dport;
    e->t.proto = proto;
    e->type = type;
    e->aux  = aux;

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/sock/inet_sock_set_state")
int tp_inet_sock_set_state(struct trace_event_raw_inet_sock_set_state *ctx)
{
    struct sock *sk = (struct sock *)ctx->skaddr;
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    __u8  proto  = BPF_CORE_READ(sk, sk_protocol);

    if (proto != IPPROTO_TCP) return 0;
    if (family != AF_INET) return 0;

    __u32 saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
    __u32 daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    __u16 sport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_num));
    __u16 dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));

    __u64 pidtgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pidtgid >> 32);

    if (!filter2_ok(saddr, daddr, tgid)) return 0;

    return emit_event_v4(IPPROTO_TCP, saddr, daddr, sport, dport, NETMON_EV_TCP_STATE, (__u32)ctx->newstate);
}

SEC("kprobe/udp_sendmsg")
int kp_udp_sendmsg(struct pt_regs *ctx)
{
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != AF_INET) return 0;

    __u32 saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
    __u32 daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    __u16 sport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_num));
    __u16 dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));

    __u64 pidtgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pidtgid >> 32);
    if (!filter2_ok(saddr, daddr, tgid)) return 0;

    return emit_event_v4(IPPROTO_UDP, saddr, daddr, sport, dport, NETMON_EV_UDP_TX, 0);
}

SEC("kprobe/udp_recvmsg")
int kp_udp_recvmsg(struct pt_regs *ctx)
{
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != AF_INET) return 0;

    __u32 saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
    __u32 daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    __u16 sport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_num));
    __u16 dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));

    __u64 pidtgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pidtgid >> 32);
    if (!filter2_ok(saddr, daddr, tgid)) return 0;

    return emit_event_v4(IPPROTO_UDP, saddr, daddr, sport, dport, NETMON_EV_UDP_RX, 0);
}
