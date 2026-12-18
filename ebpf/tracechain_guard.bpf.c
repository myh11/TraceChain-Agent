#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "tracechain_shared.h"

#define TC_GUARD_HARD_MAX_FDS 256
#define TC_GUARD_MAX_ANCESTORS 16
#define TC_MINOR_BITS 20
#define TC_MINOR_MASK ((1U << TC_MINOR_BITS) - 1)
#define TC_F_DUPFD 0
#define TC_F_SETFD 2
#define TC_F_DUPFD_CLOEXEC 1030
#define TC_FIOCLEX 0x5451
#define TC_FIONCLEX 0x5450
#define TC_CLOSE_RANGE_UNSHARE (1U << 1)
#define TC_MSG_CTRUNC 0x8

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 2 * 1024 * 1024);
} guard_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct tc_inode_key);
    __type(value, __u8);
} target_inodes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct tc_guard_pair_key);
    __type(value, __u8);
} denied_pairs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct tc_inode_key);
    __type(value, __u32);
} protected_inodes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct tc_inode_key);
    __type(value, __u64);
} target_denied_masks SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32);
    __type(key, __s64);
    __type(value, struct tc_guard_call_config);
} guard_call_config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, struct tc_guard_pending_call);
} guard_pending_calls SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct tc_guard_fd_key);
    __type(value, struct tc_guard_fd_value);
} guard_fd_states SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct tc_guard_count_key);
    __type(value, struct tc_guard_count_value);
} guard_resource_counts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32);
    __type(value, struct tc_guard_coverage);
} guard_coverage SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32);
    __type(value, __u8);
} guard_tracked_tgids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tc_guard_config);
} guard_config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} guard_lost SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tc_guard_runtime_stats);
} guard_runtime_stats SEC(".maps");

struct tc_msghdr_local {
    __u64 msg_name;
    __u32 msg_namelen;
    __u32 pad1;
    __u64 msg_iov;
    __u64 msg_iovlen;
    __u64 msg_control;
    __u64 msg_controllen;
    __u32 msg_flags;
    __u32 pad2;
};

struct tc_cmsghdr_local {
    __u64 cmsg_len;
    __s32 cmsg_level;
    __s32 cmsg_type;
};

static __always_inline struct tc_inode_key inode_identity(struct inode *inode)
{
    struct tc_inode_key key = {};
    struct super_block *superblock;
    __u32 device;

    if (!inode)
        return key;
    superblock = BPF_CORE_READ(inode, i_sb);
    if (!superblock)
        return key;
    device = BPF_CORE_READ(superblock, s_dev);
    key.dev = ((__u64)(device >> TC_MINOR_BITS) << 32) | (device & TC_MINOR_MASK);
    key.ino = BPF_CORE_READ(inode, i_ino);
    return key;
}

static __always_inline void emit_guard_event(
    struct tc_inode_key target, struct tc_inode_key resource,
    int fd, int decision, __u32 mode, __u32 scanned, __u32 path,
    __u32 resource_slot, __u32 match_count, __u32 coverage_reason
)
{
    struct tc_guard_event *event = bpf_ringbuf_reserve(&guard_events, sizeof(*event), 0);
    if (!event) {
        __u32 zero = 0;
        __u64 *lost = bpf_map_lookup_elem(&guard_lost, &zero);
        if (lost)
            __sync_fetch_and_add(lost, 1);
        return;
    }
    __builtin_memset(event, 0, sizeof(*event));
    event->ktime_ns = bpf_ktime_get_ns();
    event->pid_tgid = bpf_get_current_pid_tgid();
    event->target = target;
    event->resource = resource;
    event->fd = fd;
    event->decision = decision;
    event->mode = mode;
    event->scanned_fds = scanned;
    event->path = path;
    event->resource_slot = resource_slot;
    event->match_count = match_count;
    event->coverage_reason = coverage_reason;
    bpf_ringbuf_submit(event, 0);
}

static __always_inline int incomplete_decision(
    struct tc_inode_key target, __u32 mode, __u32 scanned, __u32 reason
)
{
    struct tc_inode_key unknown = {};

    emit_guard_event(target, unknown, -1, TC_GUARD_INCOMPLETE, mode, scanned,
                     TC_GUARD_PATH_BOUNDED_SCAN, TC_GUARD_MAX_RESOURCES, 0, reason);
    return mode == TC_GUARD_ENFORCE ? -13 : 0;
}

static __always_inline struct tc_guard_runtime_stats *runtime_stats(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&guard_runtime_stats, &zero);
}

static __always_inline void record_map_update_failure(void)
{
    struct tc_guard_runtime_stats *stats = runtime_stats();
    if (stats)
        __sync_fetch_and_add(&stats->map_update_failures, 1);
}

static __always_inline void record_tracking_failure(void)
{
    struct tc_guard_runtime_stats *stats = runtime_stats();
    if (stats)
        __sync_fetch_and_add(&stats->tracking_failures, 1);
}

static __always_inline void set_coverage(__u32 tgid, __u32 complete, __u32 reason)
{
    struct tc_guard_coverage next = {.complete = complete, .reason = reason, .transitions = 1};
    struct tc_guard_coverage *current = bpf_map_lookup_elem(&guard_coverage, &tgid);

    if (current)
        next.transitions = current->transitions + 1;
    if (bpf_map_update_elem(&guard_coverage, &tgid, &next, BPF_ANY))
        record_map_update_failure();
}

static __always_inline void remove_indexed_fd(__u32 tgid, int fd)
{
    struct tc_guard_fd_key fd_key = {.tgid = tgid, .fd = fd};
    struct tc_guard_fd_value *found = bpf_map_lookup_elem(&guard_fd_states, &fd_key);
    struct tc_guard_fd_value previous;

    if (!found)
        return;
    previous = *found;
    if (previous.exposed) {
        struct tc_guard_count_key count_key = {
            .tgid = tgid, .resource_slot = previous.resource_slot,
        };
        struct tc_guard_count_value *count = bpf_map_lookup_elem(&guard_resource_counts, &count_key);
        if (count) {
            if (count->count > 1) {
                count->count -= 1;
                if (count->witness_fd == fd) {
                    count->witness_fd = count->backup_fd;
                    count->backup_fd = -1;
                } else if (count->backup_fd == fd) {
                    count->backup_fd = -1;
                }
                if (count->witness_fd < 0) {
                    struct tc_guard_runtime_stats *stats = runtime_stats();
                    if (stats)
                        __sync_fetch_and_add(&stats->witness_fallbacks, 1);
                    set_coverage(tgid, 0, TC_GUARD_COVERAGE_WITNESS_LOST);
                }
            } else {
                if (!bpf_map_delete_elem(&guard_resource_counts, &count_key)) {
                    struct tc_guard_runtime_stats *stats = runtime_stats();
                    if (stats)
                        __sync_fetch_and_add(&stats->resource_count_deletes, 1);
                }
            }
        }
    }
    if (!bpf_map_delete_elem(&guard_fd_states, &fd_key)) {
        struct tc_guard_runtime_stats *stats = runtime_stats();
        if (stats)
            __sync_fetch_and_add(&stats->fd_state_deletes, 1);
    }
}

/*
 * 根据真实 files_struct 同步一个槽位。返回 -1 表示读取不完整，0 表示该槽位不是
 * 受保护资源，1 表示已写入敏感 FD 索引。任何读取失败都会使快速路径失效。
 */
static __always_inline int sync_task_fd(struct task_struct *task, __u32 tgid, int fd)
{
    struct tc_guard_fd_key fd_key = {.tgid = tgid, .fd = fd};
    struct tc_guard_fd_value fd_value = {};
    struct files_struct *files;
    struct fdtable *fdt;
    struct file **fd_array;
    unsigned long *close_on_exec;
    unsigned long cloexec_word = 0;
    const __u32 bits_per_word = 8 * sizeof(cloexec_word);
    struct file *file = 0;
    struct inode *inode;
    __u32 max_fds;
    __u32 *resource_slot;

    remove_indexed_fd(tgid, fd);
    if (fd < 0)
        return 0;
    files = BPF_CORE_READ(task, files);
    if (!files)
        return -1;
    fdt = BPF_CORE_READ(files, fdt);
    if (!fdt)
        return -1;
    max_fds = BPF_CORE_READ(fdt, max_fds);
    if ((__u32)fd >= max_fds)
        return 0;
    fd_array = BPF_CORE_READ(fdt, fd);
    close_on_exec = BPF_CORE_READ(fdt, close_on_exec);
    if (!fd_array || !close_on_exec)
        return -1;
    if (bpf_core_read(&file, sizeof(file), &fd_array[fd]))
        return -1;
    if (!file)
        return 0;
    inode = BPF_CORE_READ(file, f_inode);
    fd_value.resource = inode_identity(inode);
    resource_slot = bpf_map_lookup_elem(&protected_inodes, &fd_value.resource);
    if (!resource_slot)
        return 0;
    if (bpf_core_read(&cloexec_word, sizeof(cloexec_word),
                      &close_on_exec[fd / bits_per_word]))
        return -1;
    fd_value.resource_slot = *resource_slot;
    fd_value.exposed = (cloexec_word & (1UL << (fd % bits_per_word))) == 0;
    if (bpf_map_update_elem(&guard_fd_states, &fd_key, &fd_value, BPF_ANY)) {
        record_map_update_failure();
        return -2;
    }
    {
        struct tc_guard_runtime_stats *stats = runtime_stats();
        if (stats)
            __sync_fetch_and_add(&stats->fd_state_updates, 1);
    }
    if (fd_value.exposed) {
        struct tc_guard_count_key count_key = {
            .tgid = tgid, .resource_slot = fd_value.resource_slot,
        };
        struct tc_guard_count_value initial = {
            .count = 1, .witness_fd = fd, .backup_fd = -1,
            .resource = fd_value.resource,
        };
        struct tc_guard_count_value *count = bpf_map_lookup_elem(&guard_resource_counts, &count_key);
        if (count) {
            count->count += 1;
            if (count->witness_fd < 0)
                count->witness_fd = fd;
            else if (count->witness_fd != fd && count->backup_fd < 0)
                count->backup_fd = fd;
            count->resource = fd_value.resource;
        } else if (bpf_map_update_elem(&guard_resource_counts, &count_key, &initial, BPF_NOEXIST)) {
            record_map_update_failure();
            return -2;
        } else {
            struct tc_guard_runtime_stats *stats = runtime_stats();
            if (stats)
                __sync_fetch_and_add(&stats->resource_count_creates, 1);
        }
    }
    return 1;
}

static __always_inline int seed_current_index(__u32 tgid, struct tc_guard_config *configuration)
{
    struct tc_guard_coverage *coverage = bpf_map_lookup_elem(&guard_coverage, &tgid);
    struct task_struct *task;
    struct files_struct *files;
    struct fdtable *fdt;
    __u32 max_fds;
    __u32 scan_limit;

    if (coverage && (coverage->complete || coverage->reason != TC_GUARD_COVERAGE_NEEDS_SEED))
        return coverage->complete ? 0 : -1;
    task = (struct task_struct *)bpf_get_current_task_btf();
    files = BPF_CORE_READ(task, files);
    if (!files) {
        set_coverage(tgid, 0, TC_GUARD_COVERAGE_READ_FAULT);
        return -1;
    }
    fdt = BPF_CORE_READ(files, fdt);
    if (!fdt) {
        set_coverage(tgid, 0, TC_GUARD_COVERAGE_READ_FAULT);
        return -1;
    }
    max_fds = BPF_CORE_READ(fdt, max_fds);
    scan_limit = configuration->max_fds;
    if (scan_limit > TC_GUARD_HARD_MAX_FDS)
        scan_limit = TC_GUARD_HARD_MAX_FDS;
    if (scan_limit > max_fds)
        scan_limit = max_fds;

    for (int fd = 0; fd < TC_GUARD_HARD_MAX_FDS; fd++) {
        int sync_result;
        if ((__u32)fd >= scan_limit)
            break;
        sync_result = sync_task_fd(task, tgid, fd);
        if (sync_result < 0) {
            set_coverage(tgid, 0, sync_result == -2 ?
                         TC_GUARD_COVERAGE_MAP_PRESSURE : TC_GUARD_COVERAGE_READ_FAULT);
            return -1;
        }
    }
    if (max_fds > scan_limit) {
        set_coverage(tgid, 0, TC_GUARD_COVERAGE_SCAN_LIMIT);
        return -1;
    }
    set_coverage(tgid, 1, TC_GUARD_COVERAGE_COMPLETE);
    return 0;
}

static __always_inline void mark_sync_result(__u32 tgid, int result)
{
    if (result == -2)
        set_coverage(tgid, 0, TC_GUARD_COVERAGE_MAP_PRESSURE);
    else if (result < 0)
        set_coverage(tgid, 0, TC_GUARD_COVERAGE_READ_FAULT);
}

static __always_inline void sync_received_rights(__u32 tgid, struct task_struct *task, __u64 pointer)
{
    struct tc_msghdr_local message = {};
    struct tc_cmsghdr_local header = {};
    __u32 count;
    __s32 received[TC_MAX_TRANSFER_FDS] = {};

    if (!pointer || bpf_probe_read_user(&message, sizeof(message), (void *)pointer)) {
        set_coverage(tgid, 0, TC_GUARD_COVERAGE_READ_FAULT);
        return;
    }
    if (message.msg_flags & TC_MSG_CTRUNC) {
        set_coverage(tgid, 0, TC_GUARD_COVERAGE_SCM_TRUNCATED);
        return;
    }
    if (!message.msg_control || message.msg_controllen < sizeof(header))
        return;
    if (bpf_probe_read_user(&header, sizeof(header), (void *)message.msg_control)) {
        set_coverage(tgid, 0, TC_GUARD_COVERAGE_READ_FAULT);
        return;
    }
    /* 只接受首个、完整的 SCM_RIGHTS 控制消息；其他布局明确降级。 */
    if (header.cmsg_level != 1 || header.cmsg_type != 1 || header.cmsg_len < sizeof(header)) {
        set_coverage(tgid, 0, TC_GUARD_COVERAGE_UNMODELED_ENTRY);
        return;
    }
    if (header.cmsg_len > message.msg_controllen) {
        set_coverage(tgid, 0, TC_GUARD_COVERAGE_SCM_TRUNCATED);
        return;
    }
    if (message.msg_controllen > ((header.cmsg_len + 7) & ~7ULL))
        set_coverage(tgid, 0, TC_GUARD_COVERAGE_UNMODELED_ENTRY);
    count = (header.cmsg_len - sizeof(header)) / sizeof(__s32);
    if (count > TC_MAX_TRANSFER_FDS) {
        set_coverage(tgid, 0, TC_GUARD_COVERAGE_SCM_TRUNCATED);
        count = TC_MAX_TRANSFER_FDS;
    }
    if (count && bpf_probe_read_user(received, count * sizeof(__s32),
                                     (void *)(message.msg_control + sizeof(header)))) {
        set_coverage(tgid, 0, TC_GUARD_COVERAGE_READ_FAULT);
        return;
    }
    for (int index = 0; index < TC_MAX_TRANSFER_FDS; index++) {
        if ((__u32)index >= count)
            break;
        mark_sync_result(tgid, sync_task_fd(task, tgid, received[index]));
    }
}

static __always_inline int track_tgid(__u32 tgid)
{
    __u8 one = 1;

    if (bpf_map_lookup_elem(&guard_tracked_tgids, &tgid))
        return 0;
    if (bpf_map_update_elem(&guard_tracked_tgids, &tgid, &one, BPF_NOEXIST)) {
        record_map_update_failure();
        record_tracking_failure();
        return -1;
    }
    return 0;
}

/*
 * 子进程注册在map压力下失败时，exec边界仍沿real_parent向上寻找已跟踪祖先。
 * 该恢复只允许走保守扫描，不能重新取得增量索引完整性资格。
 */
static __always_inline int has_tracked_ancestor(struct task_struct *task)
{
    struct task_struct *cursor = task;

    for (int depth = 0; depth < TC_GUARD_MAX_ANCESTORS; depth++) {
        struct task_struct *parent = BPF_CORE_READ(cursor, real_parent);
        __u32 parent_tgid;

        if (!parent || parent == cursor)
            break;
        parent_tgid = BPF_CORE_READ(parent, tgid);
        if (bpf_map_lookup_elem(&guard_tracked_tgids, &parent_tgid)) {
            struct tc_guard_runtime_stats *stats = runtime_stats();
            if (stats)
                __sync_fetch_and_add(&stats->ancestry_recoveries, 1);
            return 1;
        }
        cursor = parent;
    }
    return 0;
}

SEC("tracepoint/raw_syscalls/sys_enter")
int tracechain_guard_sys_enter(struct trace_event_raw_sys_enter *context)
{
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    __s64 syscall_id = context->id;
    struct tc_guard_call_config *configuration;
    struct tc_guard_pending_call pending = {};
    __u64 key;

    if (!bpf_map_lookup_elem(&guard_tracked_tgids, &tgid))
        return 0;
    configuration = bpf_map_lookup_elem(&guard_call_config, &syscall_id);
    if (!configuration)
        return 0;
    pending.code = configuration->code;
    /* Use constant context offsets; memcpy may compile to verifier-rejected
     * pointer arithmetic on raw tracepoint contexts. */
    pending.args[0] = context->args[0];
    pending.args[1] = context->args[1];
    pending.args[2] = context->args[2];
    pending.args[3] = context->args[3];
    pending.args[4] = context->args[4];
    pending.args[5] = context->args[5];
    key = bpf_get_current_pid_tgid();
    if (bpf_map_update_elem(&guard_pending_calls, &key, &pending, BPF_ANY)) {
        record_map_update_failure();
        set_coverage(tgid, 0, TC_GUARD_COVERAGE_MAP_PRESSURE);
    }
    return 0;
}

SEC("tracepoint/raw_syscalls/sys_exit")
int tracechain_guard_sys_exit(struct trace_event_raw_sys_exit *context)
{
    __u64 key = bpf_get_current_pid_tgid();
    __u32 tgid = key >> 32;
    struct tc_guard_pending_call *found;
    struct tc_guard_pending_call pending;
    struct tc_guard_call_config *configuration;
    struct task_struct *task;
    __s64 result = context->ret;
    __s64 syscall_id = context->id;

    if (!bpf_map_lookup_elem(&guard_tracked_tgids, &tgid))
        return 0;
    configuration = bpf_map_lookup_elem(&guard_call_config, &syscall_id);
    if (!configuration)
        return 0;
    found = bpf_map_lookup_elem(&guard_pending_calls, &key);
    if (!found) {
        record_map_update_failure();
        set_coverage(tgid, 0, TC_GUARD_COVERAGE_MAP_PRESSURE);
        return 0;
    }
    pending = *found;
    bpf_map_delete_elem(&guard_pending_calls, &key);
    if (result < 0)
        return 0;
    task = (struct task_struct *)bpf_get_current_task_btf();

    if (pending.code == TC_GUARD_CALL_SYNC_RETURNED_FD) {
        mark_sync_result(tgid, sync_task_fd(task, tgid, result));
    } else if (pending.code == TC_GUARD_CALL_CLOSE) {
        remove_indexed_fd(tgid, pending.args[0]);
    } else if (pending.code == TC_GUARD_CALL_CLOSE_RANGE) {
        __u64 first = pending.args[0];
        __u64 last = pending.args[1];
        __u64 span = last >= first ? last - first + 1 : 0;
        if (!span || span > TC_GUARD_HARD_MAX_FDS || first > 0x7fffffffULL ||
            (pending.args[2] & TC_CLOSE_RANGE_UNSHARE)) {
            set_coverage(tgid, 0, TC_GUARD_COVERAGE_UNMODELED_ENTRY);
        } else {
            for (int offset = 0; offset < TC_GUARD_HARD_MAX_FDS; offset++) {
                if ((__u64)offset >= span)
                    break;
                mark_sync_result(tgid, sync_task_fd(task, tgid, first + offset));
            }
        }
    } else if (pending.code == TC_GUARD_CALL_FCNTL) {
        if (pending.args[1] == TC_F_DUPFD || pending.args[1] == TC_F_DUPFD_CLOEXEC)
            mark_sync_result(tgid, sync_task_fd(task, tgid, result));
        else if (pending.args[1] == TC_F_SETFD)
            mark_sync_result(tgid, sync_task_fd(task, tgid, pending.args[0]));
    } else if (pending.code == TC_GUARD_CALL_IOCTL) {
        if (pending.args[1] == TC_FIOCLEX || pending.args[1] == TC_FIONCLEX)
            mark_sync_result(tgid, sync_task_fd(task, tgid, pending.args[0]));
        else
            set_coverage(tgid, 0, TC_GUARD_COVERAGE_UNMODELED_ENTRY);
    } else if (pending.code == TC_GUARD_CALL_RECVMSG) {
        sync_received_rights(tgid, task, pending.args[1]);
    } else if (pending.code == TC_GUARD_CALL_COVERAGE_GAP) {
        set_coverage(tgid, 0, TC_GUARD_COVERAGE_UNMODELED_ENTRY);
    }
    return 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(tracechain_bprm_check, struct linux_binprm *bprm, int previous_ret)
{
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    struct tc_guard_pair_key pair = {};
    struct tc_guard_config *configuration;
    struct task_struct *task;
    struct files_struct *files;
    struct fdtable *fdt;
    struct file **fd_array;
    unsigned long *close_on_exec;
    struct file *target_file;
    struct inode *target_inode;
    __u32 zero = 0;
    __u32 max_fds;
    __u32 scan_limit;
    __u8 *matched_target;
    __u64 *denied_mask;
    struct tc_guard_coverage *coverage = 0;
    __u32 coverage_reason = TC_GUARD_COVERAGE_NEEDS_SEED;
    int ancestry_recovery = 0;

    if (previous_ret)
        return previous_ret;
    configuration = bpf_map_lookup_elem(&guard_config, &zero);
    if (!configuration)
        return -13;
    target_file = BPF_CORE_READ(bprm, file);
    target_inode = target_file ? BPF_CORE_READ(target_file, f_inode) : 0;
    pair.target = inode_identity(target_inode);
    matched_target = bpf_map_lookup_elem(&target_inodes, &pair.target);
    if (!matched_target)
        return 0;
    task = (struct task_struct *)bpf_get_current_task_btf();
    if (!bpf_map_lookup_elem(&guard_tracked_tgids, &tgid)) {
        if (!has_tracked_ancestor(task))
            return 0;
        ancestry_recovery = 1;
        coverage_reason = TC_GUARD_COVERAGE_TRACKING_GAP;
    } else {
        (void)seed_current_index(tgid, configuration);
        coverage = bpf_map_lookup_elem(&guard_coverage, &tgid);
        if (coverage)
            coverage_reason = coverage->reason;
    }
    denied_mask = bpf_map_lookup_elem(&target_denied_masks, &pair.target);
    if (!ancestry_recovery && coverage && coverage->complete && denied_mask) {
        for (int slot = 0; slot < TC_GUARD_MAX_RESOURCES; slot++) {
            struct tc_guard_count_key count_key = {.tgid = tgid, .resource_slot = slot};
            struct tc_guard_count_value *count;

            if (!(*denied_mask & (1ULL << slot)))
                continue;
            count = bpf_map_lookup_elem(&guard_resource_counts, &count_key);
            if (!count || !count->count)
                continue;
            emit_guard_event(pair.target, count->resource, count->witness_fd,
                             configuration->mode == TC_GUARD_ENFORCE ? TC_GUARD_BLOCKED : TC_GUARD_WOULD_BLOCK,
                             configuration->mode, 0, TC_GUARD_PATH_INCREMENTAL_INDEX,
                             slot, count->count, TC_GUARD_COVERAGE_COMPLETE);
            if (configuration->mode == TC_GUARD_ENFORCE)
                return -13;
        }
        return 0;
    }
    files = BPF_CORE_READ(task, files);
    if (!files)
        return incomplete_decision(pair.target, configuration->mode, 0, TC_GUARD_COVERAGE_READ_FAULT);
    fdt = BPF_CORE_READ(files, fdt);
    if (!fdt)
        return incomplete_decision(pair.target, configuration->mode, 0, TC_GUARD_COVERAGE_READ_FAULT);
    max_fds = BPF_CORE_READ(fdt, max_fds);
    scan_limit = configuration->max_fds;
    if (scan_limit > TC_GUARD_HARD_MAX_FDS)
        scan_limit = TC_GUARD_HARD_MAX_FDS;
    if (scan_limit > max_fds)
        scan_limit = max_fds;
    fd_array = BPF_CORE_READ(fdt, fd);
    if (!fd_array)
        return incomplete_decision(pair.target, configuration->mode, 0, TC_GUARD_COVERAGE_READ_FAULT);
    close_on_exec = BPF_CORE_READ(fdt, close_on_exec);
    if (!close_on_exec)
        return incomplete_decision(pair.target, configuration->mode, 0, TC_GUARD_COVERAGE_READ_FAULT);

    for (int fd = 0; fd < TC_GUARD_HARD_MAX_FDS; fd++) {
        struct file *file = 0;
        struct inode *inode;
        __u8 *denied;
        __u32 *resource_slot;
        unsigned long cloexec_word = 0;
        const __u32 bits_per_word = 8 * sizeof(cloexec_word);

        if ((__u32)fd >= scan_limit)
            break;
        /* bprm_check_security可能早于close-on-exec清理；已标记CLOEXEC的入口不会传播。 */
        if (bpf_core_read(&cloexec_word, sizeof(cloexec_word),
                          &close_on_exec[fd / bits_per_word]))
            return incomplete_decision(pair.target, configuration->mode, fd, TC_GUARD_COVERAGE_READ_FAULT);
        if (cloexec_word & (1UL << (fd % bits_per_word)))
            continue;
        if (bpf_core_read(&file, sizeof(file), &fd_array[fd]) || !file)
            continue;
        inode = BPF_CORE_READ(file, f_inode);
        pair.resource = inode_identity(inode);
        denied = bpf_map_lookup_elem(&denied_pairs, &pair);
        if (!denied)
            continue;
        resource_slot = bpf_map_lookup_elem(&protected_inodes, &pair.resource);
        emit_guard_event(pair.target, pair.resource, fd,
                         configuration->mode == TC_GUARD_ENFORCE ? TC_GUARD_BLOCKED : TC_GUARD_WOULD_BLOCK,
                         configuration->mode, fd + 1, TC_GUARD_PATH_BOUNDED_SCAN,
                         resource_slot ? *resource_slot : TC_GUARD_MAX_RESOURCES, 1,
                         coverage_reason);
        if (configuration->mode == TC_GUARD_ENFORCE)
            return -13;
    }
    if (max_fds > scan_limit)
        return incomplete_decision(pair.target, configuration->mode, scan_limit, TC_GUARD_COVERAGE_SCAN_LIMIT);
    return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(tracechain_guard_process_fork, struct task_struct *parent, struct task_struct *child)
{
    __u32 parent_tgid = BPF_CORE_READ(parent, tgid);
    __u32 child_tgid = BPF_CORE_READ(child, tgid);
    struct files_struct *parent_files;
    struct files_struct *child_files;

    if (!bpf_map_lookup_elem(&guard_tracked_tgids, &parent_tgid))
        return 0;
    parent_files = BPF_CORE_READ(parent, files);
    child_files = BPF_CORE_READ(child, files);
    if (child_tgid == parent_tgid || (parent_files && parent_files == child_files)) {
        set_coverage(parent_tgid, 0, TC_GUARD_COVERAGE_SHARED_FILES);
        if (child_tgid != parent_tgid) {
            if (track_tgid(child_tgid))
                set_coverage(parent_tgid, 0, TC_GUARD_COVERAGE_MAP_PRESSURE);
            else
                set_coverage(child_tgid, 0, TC_GUARD_COVERAGE_SHARED_FILES);
        }
        return 0;
    }
    if (track_tgid(child_tgid))
        set_coverage(parent_tgid, 0, TC_GUARD_COVERAGE_MAP_PRESSURE);
    else
        set_coverage(child_tgid, 0, TC_GUARD_COVERAGE_NEEDS_SEED);
    return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(tracechain_guard_process_exit, struct task_struct *task)
{
    __u64 pending_key = ((__u64)BPF_CORE_READ(task, tgid) << 32) | BPF_CORE_READ(task, pid);
    struct signal_struct *signal = BPF_CORE_READ(task, signal);
    __u32 tgid = BPF_CORE_READ(task, tgid);
    int live;

    bpf_map_delete_elem(&guard_pending_calls, &pending_key);
    if (!signal || !bpf_map_lookup_elem(&guard_tracked_tgids, &tgid))
        return 0;
    live = BPF_CORE_READ(signal, live.counter);
    if (live > 0)
        return 0;
    for (int fd = 0; fd < TC_GUARD_HARD_MAX_FDS; fd++) {
        struct tc_guard_fd_key fd_key = {.tgid = tgid, .fd = fd};
        if (!bpf_map_delete_elem(&guard_fd_states, &fd_key)) {
            struct tc_guard_runtime_stats *stats = runtime_stats();
            if (stats)
                __sync_fetch_and_add(&stats->fd_state_deletes, 1);
        }
    }
    for (int slot = 0; slot < TC_GUARD_MAX_RESOURCES; slot++) {
        struct tc_guard_count_key count_key = {.tgid = tgid, .resource_slot = slot};
        if (!bpf_map_delete_elem(&guard_resource_counts, &count_key)) {
            struct tc_guard_runtime_stats *stats = runtime_stats();
            if (stats)
                __sync_fetch_and_add(&stats->resource_count_deletes, 1);
        }
    }
    bpf_map_delete_elem(&guard_coverage, &tgid);
    bpf_map_delete_elem(&guard_tracked_tgids, &tgid);
    {
        struct tc_guard_runtime_stats *stats = runtime_stats();
        if (stats)
            __sync_fetch_and_add(&stats->exit_cleanups, 1);
    }
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
