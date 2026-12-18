#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "tracechain_shared.h"

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 8 * 1024 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32);
    __type(value, __u8);
} tracked_tgids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32);   /* outer/kernel TGID */
    __type(value, __u32); /* loader namespace TGID */
} tracked_tgid_aliases SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32);
    __type(value, struct tc_thread_count);
} tracked_thread_counts SEC(".maps");

struct {
    /* x86_64 syscall IDs are bounded by this table.  An array avoids two
     * hash lookups per configured syscall and leaves absent slots at code 0. */
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, TC_CALL_CONFIG_SLOTS);
    __type(key, __u32);
    __type(value, struct tc_call_config);
} call_config SEC(".maps");

struct {
    /* Pending syscalls are evidence, not a cache: LRU eviction could erase a
     * successful exec (which has no sys_exit) without an observable error.
     */
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, struct tc_pending_call);
} pending_calls SEC(".maps");

struct {
    /* sys_enter uses one CPU-local staging record to keep the BPF call stack
     * below the verifier limit while composing the complete pending event. */
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tc_pending_call);
} pending_scratch SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, struct tc_resolved_path);
} resolved_paths SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tc_resolved_path);
} unlink_path_scratch SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tc_collector_stats);
} stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tc_pid_namespace);
} pid_namespace_config SEC(".maps");

struct {
    /* Namespace translation is stable during a task lifetime.  The cache is
     * keyed by the kernel PID/TID pair and removed at task exit, so repeated
     * configured syscalls do not pay for a namespace helper on every event. */
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, __u64);
} pid_tgid_aliases SEC(".maps");

struct tc_open_how_local {
    __u64 flags;
    __u64 mode;
    __u64 resolve;
};

struct tc_clone_args_local {
    __u64 flags;
};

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

struct tc_sockaddr_in_local {
    __u16 family;
    __u16 port;
    __u32 address;
    __u8 zero[8];
};

struct tc_sockaddr_in6_local {
    __u16 family;
    __u16 port;
    __u32 flowinfo;
    __u8 address[16];
    __u32 scope_id;
};

#define TC_AF_UNIX 1
#define TC_AF_INET 2
#define TC_AF_INET6 10
#define TC_CLONE_THREAD 0x00010000ULL
#define TC_MSG_CTRUNC 0x8
#define TC_CMSG_SCAN_LIMIT 4

static __always_inline struct tc_collector_stats *get_stats(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&stats, &zero);
}

static __always_inline void note_tracking_failure(void)
{
    struct tc_collector_stats *counter = get_stats();

    if (counter)
        __sync_fetch_and_add(&counter->tracking_failures, 1);
}

#define TC_UNMATCHED_SYS_EXIT 1
#define TC_UNMATCHED_EXEC 2
#define TC_UNMATCHED_PROCESS_EXIT 3

static __always_inline void note_unmatched_call(__u32 reason)
{
    struct tc_collector_stats *counter = get_stats();

    if (counter) {
        __sync_fetch_and_add(&counter->unmatched_exit, 1);
        if (reason == TC_UNMATCHED_SYS_EXIT)
            __sync_fetch_and_add(&counter->unmatched_sys_exit, 1);
        else if (reason == TC_UNMATCHED_EXEC)
            __sync_fetch_and_add(&counter->unmatched_exec, 1);
        else if (reason == TC_UNMATCHED_PROCESS_EXIT)
            __sync_fetch_and_add(&counter->abandoned_on_exit, 1);
    }
}

static __attribute__((noinline)) __u64 current_pid_tgid(void)
{
    __u64 outer = bpf_get_current_pid_tgid();
    __u64 inner;
    __u64 *cached;
    __u32 outer_tgid = outer >> 32;
    __u32 zero = 0;
    struct tc_pid_namespace *namespace;
    struct bpf_pidns_info identity = {};

    namespace = bpf_map_lookup_elem(&pid_namespace_config, &zero);
    if (!namespace || !namespace->translate)
        return outer;
    cached = bpf_map_lookup_elem(&pid_tgid_aliases, &outer);
    if (cached)
        return *cached;
    if (bpf_get_ns_current_pid_tgid(
            namespace->dev, namespace->ino, &identity, sizeof(identity)
        ) == 0) {
        inner = ((__u64)identity.tgid << 32) | identity.pid;
        /* The loader first knows only the inner PID.  The outer TGID becomes
         * tracked in sys_enter; subsequent calls can then safely be cached. */
        if (bpf_map_lookup_elem(&tracked_tgids, &outer_tgid))
            bpf_map_update_elem(&pid_tgid_aliases, &outer, &inner, BPF_ANY);
        return inner;
    }
    return outer;
}

static __always_inline int tracked(void)
{
    __u32 outer_tgid = bpf_get_current_pid_tgid() >> 32;
    __u32 inner_tgid;
    struct tc_thread_count initial_count = {.count = 1};
    __u8 one = 1;

    /* 稳定阶段绝大多数事件已用外层 TGID 建立跟踪关系。先走哈希快速
     * 路径，避免每次 enter/exit 都额外调用 PID namespace helper；只有
     * 容器内 PID 首次映射到宿主 TGID 时才解析 namespace 身份。 */
    if (bpf_map_lookup_elem(&tracked_tgids, &outer_tgid))
        return 1;
    {
        __u32 zero = 0;
        struct tc_pid_namespace *namespace = bpf_map_lookup_elem(
            &pid_namespace_config, &zero
        );
        if (!namespace || !namespace->translate)
            return 0;
    }
    inner_tgid = current_pid_tgid() >> 32;
    if (outer_tgid == inner_tgid
        || !bpf_map_lookup_elem(&tracked_tgids, &inner_tgid))
        return 0;
    /* The loader can only register the PID visible in its namespace.  On the
     * target's first syscall, bind it to the outer TGID used by sched
     * tracepoints so all descendants can be followed without PID guessing. */
    if (bpf_map_update_elem(&tracked_tgids, &outer_tgid, &one, BPF_ANY))
        goto failed;
    if (bpf_map_update_elem(
            &tracked_thread_counts, &outer_tgid, &initial_count, BPF_ANY
        ))
        goto rollback_membership;
    if (bpf_map_update_elem(
            &tracked_tgid_aliases, &outer_tgid, &inner_tgid, BPF_ANY
        ))
        goto rollback_count;
    return 1;

rollback_count:
    bpf_map_delete_elem(&tracked_thread_counts, &outer_tgid);
rollback_membership:
    bpf_map_delete_elem(&tracked_tgids, &outer_tgid);
failed:
    note_tracking_failure();
    return 0;
}

static __always_inline void socket_identity(int fd, __u64 *own, __u64 *peer_ino)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    struct files_struct *files = BPF_CORE_READ(task, files);
    struct fdtable *fdt;
    struct file **fd_array;
    struct file *file = 0;
    struct inode *inode;
    struct socket *socket;
    struct sock *sk;
    struct unix_sock *unix_sk;
    struct sock *peer;
    struct socket *peer_socket;
    struct file *peer_file;
    struct inode *peer_inode;
    __u32 max_fds;

    if (!files || fd < 0)
        return;
    fdt = BPF_CORE_READ(files, fdt);
    if (!fdt)
        return;
    max_fds = BPF_CORE_READ(fdt, max_fds);
    if ((__u32)fd >= max_fds)
        return;
    fd_array = BPF_CORE_READ(fdt, fd);
    if (!fd_array || bpf_core_read(&file, sizeof(file), &fd_array[fd]) || !file)
        return;
    inode = BPF_CORE_READ(file, f_inode);
    if (inode)
        *own = BPF_CORE_READ(inode, i_ino);
    socket = BPF_CORE_READ(file, private_data);
    if (!socket)
        return;
    sk = BPF_CORE_READ(socket, sk);
    if (!sk)
        return;
    if (BPF_CORE_READ(sk, __sk_common.skc_family) != TC_AF_UNIX)
        return;
    unix_sk = (struct unix_sock *)sk;
    peer = BPF_CORE_READ(unix_sk, peer);
    if (!peer)
        return;
    peer_socket = BPF_CORE_READ(peer, sk_socket);
    if (!peer_socket)
        return;
    peer_file = BPF_CORE_READ(peer_socket, file);
    if (!peer_file)
        return;
    peer_inode = BPF_CORE_READ(peer_file, f_inode);
    if (peer_inode)
        *peer_ino = BPF_CORE_READ(peer_inode, i_ino);
}

static __always_inline int read_scm_rights(
    void *message_pointer, __s32 *transferred_fds, __u32 *transfer_count,
    bool receive
)
{
    struct tc_msghdr_local message = {};
    struct tc_cmsghdr_local header = {};
    char *control;
    __u64 payload;
    __u64 offset = 0;
    __u64 aligned;
    __u32 count;
    bool incomplete = false;

    if (!message_pointer || bpf_probe_read_user(&message, sizeof(message), message_pointer))
        return -1;
    if (receive && (message.msg_flags & TC_MSG_CTRUNC))
        incomplete = true;
    if (!message.msg_control || message.msg_controllen < sizeof(header))
        return incomplete ? 1 : 0;
    control = (char *)message.msg_control;
#pragma unroll
    for (int index = 0; index < TC_CMSG_SCAN_LIMIT; index++) {
        if (offset + sizeof(header) > message.msg_controllen)
            break;
        if (bpf_probe_read_user(&header, sizeof(header), control + offset))
            return -1;
        if (header.cmsg_len < sizeof(header)
            || header.cmsg_len > message.msg_controllen - offset)
            return -1;
        if (header.cmsg_level == 1 && header.cmsg_type == 1) {
            payload = header.cmsg_len - sizeof(header);
            count = payload / sizeof(__s32);
            if (count > TC_MAX_TRANSFER_FDS) {
                count = TC_MAX_TRANSFER_FDS;
                incomplete = true;
            }
            if (!count)
                return incomplete ? 1 : 0;
            /* The helper length must be statically bounded for older and
             * stricter verifiers.  A switch keeps all eight supported SCM
             * rights payload sizes constant without reading beyond cmsg_len. */
            long read_result;
            void *rights = control + offset + sizeof(header);
            switch (count) {
            case 1:
                read_result = bpf_probe_read_user(transferred_fds, 4, rights);
                break;
            case 2:
                read_result = bpf_probe_read_user(transferred_fds, 8, rights);
                break;
            case 3:
                read_result = bpf_probe_read_user(transferred_fds, 12, rights);
                break;
            case 4:
                read_result = bpf_probe_read_user(transferred_fds, 16, rights);
                break;
            case 5:
                read_result = bpf_probe_read_user(transferred_fds, 20, rights);
                break;
            case 6:
                read_result = bpf_probe_read_user(transferred_fds, 24, rights);
                break;
            case 7:
                read_result = bpf_probe_read_user(transferred_fds, 28, rights);
                break;
            default:
                read_result = bpf_probe_read_user(transferred_fds, 32, rights);
                break;
            }
            if (read_result)
                return -1;
            *transfer_count = count;
            return incomplete ? 1 : 0;
        }
        aligned = (header.cmsg_len + 7) & ~7ULL;
        if (aligned < header.cmsg_len || aligned > message.msg_controllen - offset)
            return -1;
        offset += aligned;
    }
    if (offset < message.msg_controllen)
        incomplete = true;
    return incomplete ? 1 : 0;
}

static __always_inline int read_network_endpoint(struct tc_pending_call *pending)
{
    void *address_pointer = (void *)pending->args[1];
    __u16 family = 0;

    if (pending->code != TC_CALL_CONNECT)
        return 0;
    if (!address_pointer)
        return -1;
    if (bpf_probe_read_user(&family, sizeof(family), address_pointer))
        return -1;
    pending->network_family = family;
    if (family == TC_AF_INET) {
        struct tc_sockaddr_in_local address = {};
        if (bpf_probe_read_user(&address, sizeof(address), address_pointer))
            return -1;
        pending->network_port = address.port;
        __builtin_memcpy(pending->network_address, &address.address, sizeof(address.address));
    } else if (family == TC_AF_INET6) {
        struct tc_sockaddr_in6_local address = {};
        if (bpf_probe_read_user(&address, sizeof(address), address_pointer))
            return -1;
        pending->network_port = address.port;
        __builtin_memcpy(pending->network_address, address.address, sizeof(address.address));
    }
    return 0;
}

static __always_inline long read_user_path(char *destination, const void *source)
{
    long copied = bpf_probe_read_user_str(destination, TC_PATH_LEN, source);

    if (copied >= 0)
        return copied;
    /* WSL/container kernels can reject the string helper for valid pointers
     * in low, read-only executable mappings.  Retrying one byte at a time
     * preserves complete legacy open(2) coverage without trusting userspace. */
    for (__u32 index = 0; index < TC_PATH_LEN; index++) {
        char value = 0;

        if (bpf_probe_read_user(&value, sizeof(value), (const char *)source + index))
            return copied;
        destination[index] = value;
        if (!value)
            return index + 1;
    }
    destination[TC_PATH_LEN - 1] = '\0';
    return TC_PATH_LEN;
}

static __always_inline void retry_faulted_object(struct tc_pending_call *pending)
{
    const void *path_pointer = 0;

    if (!pending->path_fault)
        return;
    switch (pending->code) {
    case TC_CALL_OPEN:
    case TC_CALL_EXECVE:
    case TC_CALL_UNLINK:
        path_pointer = (const void *)pending->args[0];
        break;
    case TC_CALL_OPENAT:
    case TC_CALL_OPENAT2:
    case TC_CALL_EXECVEAT:
    case TC_CALL_UNLINKAT:
        path_pointer = (const void *)pending->args[1];
        break;
    case TC_CALL_CONNECT:
        if (read_network_endpoint(pending) == 0)
            pending->path_fault = 0;
        return;
    default:
        return;
    }
    if (path_pointer && read_user_path(pending->path, path_pointer) >= 0)
        pending->path_fault = 0;
}

static __always_inline int emit_call(
    struct tc_pending_call *pending, __s64 ret, __u64 resolved_key, __u64 event_key
)
{
    struct tc_syscall_event *event;
    struct tc_collector_stats *counter = get_stats();
    struct tc_resolved_path *resolved;

    /* The syscall body may fault a previously cold userspace page in.  Retry
     * successful operations at exit before declaring an evidence gap. */
    if (ret >= 0)
        retry_faulted_object(pending);
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        if (counter)
            __sync_fetch_and_add(&counter->lost, 1);
        return 0;
    }
    __builtin_memset(event, 0, sizeof(*event));
    event->ktime_ns = bpf_ktime_get_ns();
    event->enter_ktime_ns = pending->ktime_ns;
    /* The caller has already translated this task's PID/TID for its pending
     * map lookup.  Reusing that identity avoids a second namespace/cache
     * lookup for every emitted syscall.  Exec keeps its old pending key
     * separately because a non-leader thread may change TID at this boundary. */
    event->pid_tgid = event_key;
    event->ret = ret;
    event->code = pending->code;
    event->cpu = bpf_get_smp_processor_id();
    event->path_fault = pending->path_fault;
    event->argument_fault = pending->argument_fault;
    event->socket_ino = pending->socket_ino;
    event->peer_ino = pending->peer_ino;
    event->transfer_count = pending->transfer_count;
    event->network_family = pending->network_family;
    event->network_port = pending->network_port;
    __builtin_memcpy(event->args, pending->args, sizeof(event->args));
    __builtin_memcpy(event->path, pending->path, sizeof(event->path));
    resolved = bpf_map_lookup_elem(&resolved_paths, &resolved_key);
    if (resolved) {
        event->resolution_kind = resolved->kind;
        event->resolved_path_offset = resolved->offset;
        __builtin_memcpy(event->resolved_path, resolved->path, sizeof(event->resolved_path));
    }
    __builtin_memcpy(event->network_address, pending->network_address, sizeof(event->network_address));
    __builtin_memcpy(event->transferred_fds, pending->transferred_fds, sizeof(event->transferred_fds));
    /* A failed syscall did not affect the protected object.  Preserve the
     * per-event fault bit for audit, but only make coverage incomplete when a
     * successful operation lacks the object identity required for analysis. */
    if (ret >= 0 && event->path_fault && counter)
        __sync_fetch_and_add(&counter->path_faults, 1);
    if (pending->code == TC_CALL_SENDMSG || pending->code == TC_CALL_RECVMSG) {
        if (pending->code == TC_CALL_RECVMSG && ret >= 0
            && read_scm_rights(
                (void *)pending->args[1], event->transferred_fds,
                &event->transfer_count, true
            ) != 0)
            event->argument_fault = 1;
        if (ret >= 0 && event->argument_fault && counter)
            __sync_fetch_and_add(&counter->argument_faults, 1);
    }
    bpf_ringbuf_submit(event, 0);
    if (counter)
        __sync_fetch_and_add(&counter->emitted, 1);
    return 0;
}

SEC("tracepoint/raw_syscalls/sys_enter")
int tracechain_sys_enter(struct trace_event_raw_sys_enter *context)
{
    __s64 syscall_id = context->id;
    __u32 call_index;
    struct tc_call_config *configuration;
    struct tc_pending_call *pending;
    struct tc_collector_stats *counter;
    __u64 key;
    __u32 zero = 0;

    if (syscall_id < 0 || syscall_id >= TC_CALL_CONFIG_SLOTS)
        return 0;
    call_index = (__u32)syscall_id;
    configuration = bpf_map_lookup_elem(&call_config, &call_index);
    if (!configuration || !configuration->code)
        return 0;
    counter = get_stats();
    if (counter)
        __sync_fetch_and_add(&counter->configured_seen, 1);
    if (!tracked()) {
        if (counter)
            __sync_fetch_and_add(&counter->untracked_configured, 1);
        return 0;
    }
    pending = bpf_map_lookup_elem(&pending_scratch, &zero);
    if (!pending) {
        note_tracking_failure();
        return 0;
    }
    __builtin_memset(pending, 0, sizeof(*pending));
    pending->ktime_ns = bpf_ktime_get_ns();
    pending->code = configuration->code;
    /* raw_syscalls tracepoint context pointers are verifier-managed.  Some
     * kernels reject a memcpy because LLVM turns it into loads through a
     * modified context pointer.  Keep every access at a constant offset so
     * the verifier can prove that all six arguments are inside the context. */
    pending->args[0] = context->args[0];
    pending->args[1] = context->args[1];
    pending->args[2] = context->args[2];
    pending->args[3] = context->args[3];
    pending->args[4] = context->args[4];
    pending->args[5] = context->args[5];
    if (pending->code == TC_CALL_OPENAT2) {
        struct tc_open_how_local how = {};
        if (!bpf_probe_read_user(&how, sizeof(how), (void *)pending->args[2]))
            pending->args[2] = how.flags;
    } else if (pending->code == TC_CALL_CLONE3) {
        struct tc_clone_args_local clone = {};
        if (!bpf_probe_read_user(&clone, sizeof(clone), (void *)pending->args[0]))
            pending->args[0] = clone.flags;
    }
    if (configuration->path_arg >= 0 && configuration->path_arg < 6) {
        long copied = read_user_path(
            pending->path, (void *)pending->args[configuration->path_arg]
        );
        if (copied < 0) {
            pending->path_fault = 1;
        }
    }
    if (read_network_endpoint(pending) < 0) {
        pending->path_fault = 1;
    }
    if (pending->code == TC_CALL_SENDMSG || pending->code == TC_CALL_RECVMSG)
        socket_identity(
            (int)pending->args[0], &pending->socket_ino, &pending->peer_ino
        );
    if (pending->code == TC_CALL_SENDMSG
        && read_scm_rights(
            (void *)pending->args[1], pending->transferred_fds,
            &pending->transfer_count, false
        ) != 0)
        pending->argument_fault = 1;
    key = current_pid_tgid();
    bpf_map_delete_elem(&resolved_paths, &key);
    if (bpf_map_update_elem(&pending_calls, &key, pending, BPF_ANY)) {
        counter = get_stats();
        if (counter)
            __sync_fetch_and_add(&counter->map_update_failures, 1);
        return 0;
    }
    counter = get_stats();
    if (counter)
        __sync_fetch_and_add(&counter->entered, 1);
    return 0;
}

/* fentry observes the actual VFS object while the syscall is in progress.
 * A userspace path string alone cannot prove symlink or dirfd identity. */
SEC("fentry/security_file_open")
int BPF_PROG(tracechain_resolve_open, struct file *file)
{
    __u64 key;
    struct tc_pending_call *pending;
    struct tc_resolved_path resolved = {};

    if (!tracked())
        return 0;
    key = current_pid_tgid();
    pending = bpf_map_lookup_elem(&pending_calls, &key);
    if (!pending || (pending->code != TC_CALL_OPEN && pending->code != TC_CALL_OPENAT
                     && pending->code != TC_CALL_OPENAT2
                     && pending->code != TC_CALL_EXECVE && pending->code != TC_CALL_EXECVEAT))
        return 0;
    /* An ELF exec can open its dynamic loader after the executable.  The
     * first VFS object is the requested program, not ld-linux. */
    if ((pending->code == TC_CALL_EXECVE || pending->code == TC_CALL_EXECVEAT)
        && bpf_map_lookup_elem(&resolved_paths, &key))
        return 0;
    if (bpf_d_path(&file->f_path, resolved.path, sizeof(resolved.path)) > 0) {
        resolved.kind = 1;
        bpf_map_update_elem(&resolved_paths, &key, &resolved, BPF_ANY);
    }
    return 0;
}

/* Capture the dentry passed to unlink/rmdir before it is detached.  Ordinary
 * unlinkat(..., AT_REMOVEDIR) reaches security_path_rmdir instead of the
 * unlink hook.  A root-mount path or one crossing to it is accepted; other
 * mount/chroot crossings, long components and deep paths stay incomplete. */
static __always_inline int resolve_removed_dentry(const struct path *dir, struct dentry *target)
{
    __u64 key;
    __u32 zero = 0;
    __u32 cursor = TC_PATH_LEN - 1;
    struct tc_pending_call *pending;
    struct tc_resolved_path *resolved;
    struct task_struct *task;
    struct fs_struct *fs;
    struct vfsmount *root_mount;
    struct vfsmount *directory_mount;
    struct dentry *root_dentry;
    struct dentry *mount_root;
    struct dentry *current = target;
    bool reached_root = false;

    if (!tracked())
        return 0;
    key = current_pid_tgid();
    pending = bpf_map_lookup_elem(&pending_calls, &key);
    if (!pending || (pending->code != TC_CALL_UNLINK && pending->code != TC_CALL_UNLINKAT))
        return 0;
    task = (struct task_struct *)bpf_get_current_task_btf();
    fs = BPF_CORE_READ(task, fs);
    if (!fs || !dir || !target)
        return 0;
    root_mount = BPF_CORE_READ(fs, root.mnt);
    root_dentry = BPF_CORE_READ(fs, root.dentry);
    directory_mount = BPF_CORE_READ(dir, mnt);
    if (!root_mount || !directory_mount
        || root_dentry != BPF_CORE_READ(root_mount, mnt_root))
        return 0;
    mount_root = BPF_CORE_READ(directory_mount, mnt_root);
    if (!mount_root)
        return 0;
    resolved = bpf_map_lookup_elem(&unlink_path_scratch, &zero);
    if (!resolved)
        return 0;
    __builtin_memset(resolved, 0, sizeof(*resolved));
    for (int depth = 0; depth < 24; depth++) {
        struct dentry *parent;
        const unsigned char *name;
        __u32 length;
        char component[64] = {};
        long copied;

        if (!current)
            return 0;
        if (current == mount_root) {
            if (directory_mount == root_mount) {
                reached_root = current == root_dentry;
                break;
            }
            /* One mount crossing is supported; further nesting remains an
             * explicit evidence gap rather than a guessed absolute path. */
            {
                struct mount *mount = (struct mount *)((char *)directory_mount
                    - bpf_core_field_offset(struct mount, mnt));
                struct mount *parent_mount = BPF_CORE_READ(mount, mnt_parent);
                struct dentry *mountpoint = BPF_CORE_READ(mount, mnt_mountpoint);
                struct vfsmount *parent_vfsmount = parent_mount
                    ? (struct vfsmount *)((char *)parent_mount
                        + bpf_core_field_offset(struct mount, mnt)) : 0;
                if (!mountpoint || parent_vfsmount != root_mount)
                    return 0;
                current = mountpoint;
                directory_mount = root_mount;
                mount_root = root_dentry;
                continue;
            }
        }
        parent = BPF_CORE_READ(current, d_parent);
        if (parent == current)
            return 0;
        length = BPF_CORE_READ(current, d_name.len);
        name = BPF_CORE_READ(current, d_name.name);
        if (!name || length == 0 || length > 63 || cursor <= length)
            return 0;
        copied = bpf_probe_read_kernel_str(component, sizeof(component), name);
        if (copied != (__s64)length + 1)
            return 0;
        cursor -= length;
        for (int character = 0; character < 63; character++) {
            __u32 raw_position = cursor + character;
            __u32 position = raw_position & (TC_PATH_LEN - 1);
            if (character >= length)
                break;
            if (raw_position >= TC_PATH_LEN - 1)
                return 0;
            resolved->path[position] = component[character];
        }
        if (cursor == 0)
            return 0;
        cursor--;
        resolved->path[cursor & (TC_PATH_LEN - 1)] = '/';
        current = parent;
    }
    if (!reached_root || cursor == TC_PATH_LEN - 1)
        return 0;
    resolved->offset = cursor & (TC_PATH_LEN - 1);
    resolved->kind = 3;
    if (bpf_map_update_elem(&resolved_paths, &key, resolved, BPF_ANY)) {
        struct tc_collector_stats *counter = get_stats();
        if (counter)
            __sync_fetch_and_add(&counter->map_update_failures, 1);
    }
    return 0;
}

SEC("fentry/security_path_unlink")
int BPF_PROG(tracechain_resolve_unlink, const struct path *dir, struct dentry *target)
{
    return resolve_removed_dentry(dir, target);
}

SEC("fentry/security_path_rmdir")
int BPF_PROG(tracechain_resolve_rmdir, const struct path *dir, struct dentry *target)
{
    return resolve_removed_dentry(dir, target);
}

SEC("tracepoint/raw_syscalls/sys_exit")
int tracechain_sys_exit(struct trace_event_raw_sys_exit *context)
{
    __u64 key;
    __s64 syscall_id = context->id;
    __u32 call_index;
    struct tc_call_config *configuration;
    struct tc_pending_call *pending;
    struct tc_collector_stats *counter;

    if (syscall_id < 0 || syscall_id >= TC_CALL_CONFIG_SLOTS)
        return 0;
    call_index = (__u32)syscall_id;
    configuration = bpf_map_lookup_elem(&call_config, &call_index);
    if (!configuration || !configuration->code)
        return 0;
    /* Most syscalls are outside the versioned collection contract.  Look up
     * the syscall first so unrelated exits do not pay for task tracking or
     * PID namespace translation.  Configured exits keep the same fail-closed
     * pending-call checks below. */
    if (!tracked())
        return 0;
    key = current_pid_tgid();
    pending = bpf_map_lookup_elem(&pending_calls, &key);
    if (!pending) {
        /* 成功 exec 已由 sched_process_exec 发出并删除 pending；不是证据缺口。 */
        if (configuration->code == TC_CALL_EXECVE || configuration->code == TC_CALL_EXECVEAT)
            return 0;
        /* The newly created task observes a child-side clone/fork/vfork
         * return of zero without having executed that syscall's sys_enter.
         * The parent's positive-return event is the canonical process edge. */
        if (context->ret == 0
            && (configuration->code == TC_CALL_FORK
                || configuration->code == TC_CALL_VFORK
                || configuration->code == TC_CALL_CLONE
                || configuration->code == TC_CALL_CLONE3))
            return 0;
        counter = get_stats();
        if (counter)
            note_unmatched_call(TC_UNMATCHED_SYS_EXIT);
        return 0;
    }
    emit_call(pending, context->ret, key, key);
    bpf_map_delete_elem(&resolved_paths, &key);
    bpf_map_delete_elem(&pending_calls, &key);
    return 0;
}

SEC("tracepoint/sched/sched_process_exec")
int tracechain_process_exec(struct trace_event_raw_sched_process_exec *context)
{
    __u64 key;
    __u32 tgid;
    __u32 old_tid = BPF_CORE_READ(context, old_pid);
    __u64 outer_old_key = (bpf_get_current_pid_tgid() & 0xffffffff00000000ULL) | old_tid;
    __u64 pending_key;
    __u64 *old_alias;
    struct tc_pending_call *pending;

    if (!tracked())
        return 0;
    key = current_pid_tgid();
    tgid = key >> 32;
    old_alias = bpf_map_lookup_elem(&pid_tgid_aliases, &outer_old_key);
    pending_key = old_alias ? *old_alias : ((__u64)tgid << 32) | old_tid;
    pending = bpf_map_lookup_elem(&pending_calls, &pending_key);
    if (!pending && pending_key != key) {
        pending_key = key;
        pending = bpf_map_lookup_elem(&pending_calls, &pending_key);
    }
    if (!pending || (pending->code != TC_CALL_EXECVE && pending->code != TC_CALL_EXECVEAT)) {
        note_unmatched_call(TC_UNMATCHED_EXEC);
        return 0;
    }
    emit_call(pending, 0, pending_key, key);
    bpf_map_delete_elem(&resolved_paths, &pending_key);
    bpf_map_delete_elem(&pending_calls, &pending_key);
    bpf_map_delete_elem(&pid_tgid_aliases, &outer_old_key);
    return 0;
}

static __always_inline int current_clone_kind(void)
{
    __u64 key = current_pid_tgid();
    struct tc_pending_call *pending = bpf_map_lookup_elem(&pending_calls, &key);

    if (!pending)
        return -1;
    if (pending->code == TC_CALL_FORK || pending->code == TC_CALL_VFORK)
        return 0;
    if (pending->code != TC_CALL_CLONE && pending->code != TC_CALL_CLONE3)
        return -1;
    return (pending->args[0] & TC_CLONE_THREAD) != 0;
}

SEC("tracepoint/sched/sched_process_fork")
int tracechain_process_fork(struct trace_event_raw_sched_process_fork *context)
{
    __u32 parent_tgid = bpf_get_current_pid_tgid() >> 32;
    __u32 child = BPF_CORE_READ(context, child_pid);
    struct tc_thread_count *thread_count;
    struct tc_thread_count initial_count = {.count = 1};
    int clone_kind;
    __u8 one = 1;

    if (!tracked())
        return 0;
    clone_kind = current_clone_kind();
    if (clone_kind < 0) {
        note_tracking_failure();
        return 0;
    }
    if (clone_kind > 0) {
        thread_count = bpf_map_lookup_elem(&tracked_thread_counts, &parent_tgid);
        if (thread_count) {
            __sync_fetch_and_add(&thread_count->count, 1);
            return 0;
        }
        initial_count.count = 2;
        if (!bpf_map_update_elem(&tracked_thread_counts, &parent_tgid, &initial_count, BPF_ANY))
            return 0;
    } else {
        if (bpf_map_update_elem(&tracked_tgids, &child, &one, BPF_ANY))
            goto tracking_failed;
        if (bpf_map_update_elem(&tracked_thread_counts, &child, &initial_count, BPF_ANY)) {
            bpf_map_delete_elem(&tracked_tgids, &child);
            goto tracking_failed;
        }
        return 0;
    }
tracking_failed:
    note_tracking_failure();
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int tracechain_process_exit(struct trace_event_raw_sched_process_template *context)
{
    __u64 key = current_pid_tgid();
    __u64 outer_key = bpf_get_current_pid_tgid();
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    __u32 *alias;
    __u32 inner_tgid = 0;
    struct tc_thread_count *thread_count;
    bool last_thread = false;
    bool cleanup_failed = false;
    __u32 previous_count;
    struct tc_collector_stats *counter;
    struct tc_pending_call *pending;

    (void)context;
    bpf_map_delete_elem(&pid_tgid_aliases, &outer_key);
    pending = bpf_map_lookup_elem(&pending_calls, &key);
    if (pending) {
        bpf_map_delete_elem(&pending_calls, &key);
        bpf_map_delete_elem(&resolved_paths, &key);
        note_unmatched_call(TC_UNMATCHED_PROCESS_EXIT);
    }
    if (!bpf_map_lookup_elem(&tracked_tgids, &tgid))
        return 0;
    thread_count = bpf_map_lookup_elem(&tracked_thread_counts, &tgid);
    if (!thread_count) {
        /* The TGID/count pair is an invariant.  Losing either side makes the
         * trace incomplete, and retaining the TGID would misattribute PID
         * reuse, so fail closed and remove the stale membership entry.
         */
        bpf_map_delete_elem(&tracked_tgids, &tgid);
        note_tracking_failure();
        return 0;
    }
    previous_count = __sync_fetch_and_sub(&thread_count->count, 1);
    if (previous_count == 1)
        last_thread = true;
    else if (previous_count == 0) {
        /* Preserve the invariant if corrupt input ever reaches the map and
         * make the evidence explicitly incomplete instead of underflowing. */
        __sync_fetch_and_add(&thread_count->count, 1);
        bpf_map_delete_elem(&tracked_tgids, &tgid);
        note_tracking_failure();
        return 0;
    }
    if (!last_thread)
        return 0;
    alias = bpf_map_lookup_elem(&tracked_tgid_aliases, &tgid);
    if (alias)
        inner_tgid = *alias;
    if (bpf_map_delete_elem(&tracked_thread_counts, &tgid))
        cleanup_failed = true;
    if (bpf_map_delete_elem(&tracked_tgids, &tgid))
        cleanup_failed = true;
    if (inner_tgid && inner_tgid != tgid) {
        bpf_map_delete_elem(&tracked_thread_counts, &inner_tgid);
        if (bpf_map_delete_elem(&tracked_tgids, &inner_tgid))
            cleanup_failed = true;
        if (bpf_map_delete_elem(&tracked_tgid_aliases, &tgid))
            cleanup_failed = true;
    }
    if (cleanup_failed) {
        note_tracking_failure();
        return 0;
    }
    counter = get_stats();
    if (counter)
        __sync_fetch_and_add(&counter->exit_cleanups, 1);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
