#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "tracechain_shared.h"

char LICENSE[] SEC("license") = "GPL";

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u8);
} tracked_tgids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tc_tls_config);
} tls_config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct tc_tls_pending_key);
    __type(value, struct tc_tls_pending);
} pending_calls SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tc_tls_stats);
} stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tc_pid_namespace);
} pid_namespace_config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
} events SEC(".maps");

static __always_inline struct tc_tls_stats *runtime_stats(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&stats, &zero);
}

static __always_inline __u64 current_pid_tgid(void)
{
    __u32 zero = 0;
    struct tc_pid_namespace *namespace;
    struct bpf_pidns_info identity = {};

    namespace = bpf_map_lookup_elem(&pid_namespace_config, &zero);
    if (namespace
        && bpf_get_ns_current_pid_tgid(
            namespace->dev, namespace->ino, &identity, sizeof(identity)
        ) == 0)
        return ((__u64)identity.tgid << 32) | identity.pid;
    return bpf_get_current_pid_tgid();
}

static __always_inline int copy_payload(
    struct tc_tls_event *event, const void *source, __u32 capture
)
{
    for (__u32 index = 0; index < TC_TLS_MAX_CAPTURE; index++) {
        if (index >= capture)
            break;
        if (bpf_probe_read_user(
                &event->payload[index], 1, (const __u8 *)source + index
            ))
            return -1;
    }
    return 0;
}

static __always_inline bool tracked(__u64 pid_tgid)
{
    __u32 tgid = pid_tgid >> 32;
    __u8 *present = bpf_map_lookup_elem(&tracked_tgids, &tgid);
    struct tc_tls_stats *value = runtime_stats();
    if (!present && value)
        __sync_fetch_and_add(&value->untracked, 1);
    return present != 0;
}

static __always_inline int remember(
    __u32 api, __u64 ssl, const void *buffer, __u64 requested,
    const void *actual_length_pointer
)
{
    __u64 pid_tgid = current_pid_tgid();
    struct tc_tls_pending_key key = {.pid_tgid = pid_tgid, .api = api};
    struct tc_tls_pending value = {
        .ssl = ssl,
        .buffer = (__u64)buffer,
        .requested = requested,
        .actual_length_pointer = (__u64)actual_length_pointer,
    };
    struct tc_tls_stats *metrics = runtime_stats();
    if (!tracked(pid_tgid))
        return 0;
    if (metrics)
        __sync_fetch_and_add(&metrics->entered, 1);
    return bpf_map_update_elem(&pending_calls, &key, &value, BPF_ANY);
}

static __always_inline int finish(struct pt_regs *ctx, __u32 api, __u32 direction, bool extended)
{
    __u64 pid_tgid = current_pid_tgid();
    struct tc_tls_pending_key key = {.pid_tgid = pid_tgid, .api = api};
    struct tc_tls_pending *pending = bpf_map_lookup_elem(&pending_calls, &key);
    struct tc_tls_stats *metrics = runtime_stats();
    struct tc_tls_event *event;
    __s64 result = PT_REGS_RC(ctx);
    __u64 returned;
    __u32 zero = 0;
    struct tc_tls_config *settings;
    __u32 capture;

    if (!pending) {
        if (tracked(pid_tgid) && metrics)
            __sync_fetch_and_add(&metrics->pending_misses, 1);
        return 0;
    }
    if (extended) {
        if (result != 1 || !pending->actual_length_pointer)
            goto cleanup;
        if (bpf_probe_read_user(&returned, sizeof(returned),
                                (const void *)pending->actual_length_pointer)) {
            if (metrics)
                __sync_fetch_and_add(&metrics->read_faults, 1);
            goto cleanup;
        }
    } else {
        if (result <= 0)
            goto cleanup;
        returned = result;
    }
    if (returned > pending->requested)
        returned = pending->requested;
    if (!returned)
        goto cleanup;
    settings = bpf_map_lookup_elem(&tls_config, &zero);
    capture = settings ? settings->max_capture : 0;
    if (capture > TC_TLS_MAX_CAPTURE)
        capture = TC_TLS_MAX_CAPTURE;
    if (capture > returned)
        capture = returned;
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        if (metrics)
            __sync_fetch_and_add(&metrics->dropped, 1);
        goto cleanup;
    }
    __builtin_memset(event, 0, sizeof(*event));
    event->ktime_ns = bpf_ktime_get_ns();
    event->pid_tgid = pid_tgid;
    event->ssl = pending->ssl;
    event->requested = pending->requested;
    event->returned = returned;
    event->direction = direction;
    event->api = api;
    event->captured = capture;
    event->truncated = capture < returned;
    if (capture && copy_payload(event, (const void *)pending->buffer, capture)) {
        if (metrics)
            __sync_fetch_and_add(&metrics->read_faults, 1);
        bpf_ringbuf_discard(event, 0);
        goto cleanup;
    }
    bpf_ringbuf_submit(event, 0);
    if (metrics) {
        __sync_fetch_and_add(&metrics->emitted, 1);
        if (capture < returned)
            __sync_fetch_and_add(&metrics->truncated, 1);
    }
cleanup:
    bpf_map_delete_elem(&pending_calls, &key);
    return 0;
}

SEC("uprobe/SSL_write")
int BPF_UPROBE(tc_ssl_write_enter, void *ssl, const void *buffer, int length)
{
    return length > 0 ? remember(TC_TLS_SSL_WRITE, (__u64)ssl, buffer, length, 0) : 0;
}

SEC("uretprobe/SSL_write")
int BPF_URETPROBE(tc_ssl_write_exit)
{
    return finish(ctx, TC_TLS_SSL_WRITE, TC_TLS_SEND, false);
}

SEC("uprobe/SSL_read")
int BPF_UPROBE(tc_ssl_read_enter, void *ssl, void *buffer, int length)
{
    return length > 0 ? remember(TC_TLS_SSL_READ, (__u64)ssl, buffer, length, 0) : 0;
}

SEC("uretprobe/SSL_read")
int BPF_URETPROBE(tc_ssl_read_exit)
{
    return finish(ctx, TC_TLS_SSL_READ, TC_TLS_RECEIVE, false);
}

SEC("uprobe/SSL_write_ex")
int BPF_UPROBE(tc_ssl_write_ex_enter, void *ssl, const void *buffer, __u64 length, __u64 *written)
{
    return length ? remember(TC_TLS_SSL_WRITE_EX, (__u64)ssl, buffer, length, written) : 0;
}

SEC("uretprobe/SSL_write_ex")
int BPF_URETPROBE(tc_ssl_write_ex_exit)
{
    return finish(ctx, TC_TLS_SSL_WRITE_EX, TC_TLS_SEND, true);
}

SEC("uprobe/SSL_read_ex")
int BPF_UPROBE(tc_ssl_read_ex_enter, void *ssl, void *buffer, __u64 length, __u64 *read_bytes)
{
    return length ? remember(TC_TLS_SSL_READ_EX, (__u64)ssl, buffer, length, read_bytes) : 0;
}

SEC("uretprobe/SSL_read_ex")
int BPF_URETPROBE(tc_ssl_read_ex_exit)
{
    return finish(ctx, TC_TLS_SSL_READ_EX, TC_TLS_RECEIVE, true);
}
