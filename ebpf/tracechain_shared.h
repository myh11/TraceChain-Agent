#ifndef TRACECHAIN_SHARED_H
#define TRACECHAIN_SHARED_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#define TC_PATH_LEN 256
#define TC_CALL_CONFIG_SLOTS 512
#define TC_MAX_TRANSFER_FDS 8
#define TC_GUARD_MAX_RESOURCES 64
#define TC_TLS_MAX_CAPTURE 512

enum tc_call_code {
    TC_CALL_OPEN = 1,
    TC_CALL_OPENAT,
    TC_CALL_OPENAT2,
    TC_CALL_DUP,
    TC_CALL_DUP2,
    TC_CALL_DUP3,
    TC_CALL_FCNTL,
    TC_CALL_IOCTL,
    TC_CALL_CLOSE,
    TC_CALL_CLOSE_RANGE,
    TC_CALL_SENDMSG,
    TC_CALL_RECVMSG,
    TC_CALL_FORK,
    TC_CALL_VFORK,
    TC_CALL_CLONE,
    TC_CALL_CLONE3,
    TC_CALL_UNSHARE,
    TC_CALL_EXECVE,
    TC_CALL_EXECVEAT,
    TC_CALL_UNLINK,
    TC_CALL_UNLINKAT,
    TC_CALL_SOCKET,
    TC_CALL_CONNECT,
};

struct tc_call_config {
    __u32 code;
    __s32 path_arg;
};

struct tc_pending_call {
    __u64 ktime_ns;
    __u64 args[6];
    __u64 socket_ino;
    __u64 peer_ino;
    __u32 code;
    __u32 path_fault;
    __u32 argument_fault;
    __u32 transfer_count;
    __u16 network_family;
    __u16 network_port;
    __u8 network_address[16];
    __s32 transferred_fds[TC_MAX_TRANSFER_FDS];
    char path[TC_PATH_LEN];
};

struct tc_resolved_path {
    char path[TC_PATH_LEN];
    __u32 kind; /* 1=file, 2=parent directory, 3=unlink target dentry */
    __u32 offset; /* beginning of the NUL-terminated path within path[] */
};

struct tc_syscall_event {
    /* ktime_ns is the state-commit/exit boundary used for replay ordering;
     * enter_ktime_ns is retained for latency and causal diagnostics.
     */
    __u64 ktime_ns;
    __u64 enter_ktime_ns;
    __u64 pid_tgid;
    __s64 ret;
    __u64 args[6];
    __u64 socket_ino;
    __u64 peer_ino;
    __u32 code;
    __u32 cpu;
    __u32 path_fault;
    __u32 argument_fault;
    __u32 transfer_count;
    __u16 network_family;
    __u16 network_port;
    __u8 network_address[16];
    __s32 transferred_fds[TC_MAX_TRANSFER_FDS];
    char path[TC_PATH_LEN];
    char resolved_path[TC_PATH_LEN];
    __u32 resolution_kind;
    __u32 resolved_path_offset;
};

struct tc_collector_stats {
    __u64 configured_seen;
    __u64 untracked_configured;
    __u64 entered;
    __u64 emitted;
    __u64 lost;
    __u64 unmatched_exit;
    __u64 path_faults;
    __u64 argument_faults;
    __u64 map_update_failures;
    __u64 tracking_failures;
    __u64 exit_cleanups;
    __u64 unmatched_sys_exit;
    __u64 unmatched_exec;
    __u64 abandoned_on_exit;
};

/* HASH map value used to keep a process-wide thread reference count.  The
 * count is updated with BPF atomic operations because tracing programs cannot
 * use maps whose values contain bpf_spin_lock on all supported kernels. */
struct tc_thread_count {
    __u32 count;
};

/* Namespace identity passed by the loader so BPF and userspace use the same
 * PID/TGID values inside Docker, Kubernetes and nested WSL environments. */
struct tc_pid_namespace {
    __u64 dev;
    __u64 ino;
    __u32 translate;
    __u32 reserved;
};

enum tc_tls_direction {
    TC_TLS_SEND = 1,
    TC_TLS_RECEIVE = 2,
};

enum tc_tls_api {
    TC_TLS_SSL_WRITE = 1,
    TC_TLS_SSL_READ = 2,
    TC_TLS_SSL_WRITE_EX = 3,
    TC_TLS_SSL_READ_EX = 4,
};

struct tc_tls_config {
    __u32 max_capture;
    __u32 reserved;
};

struct tc_tls_pending_key {
    __u64 pid_tgid;
    __u32 api;
    __u32 reserved;
};

struct tc_tls_pending {
    __u64 ssl;
    __u64 buffer;
    __u64 requested;
    __u64 actual_length_pointer;
};

struct tc_tls_event {
    __u64 ktime_ns;
    __u64 pid_tgid;
    __u64 ssl;
    __u64 requested;
    __u64 returned;
    __u32 direction;
    __u32 api;
    __u32 captured;
    __u32 truncated;
    __u8 payload[TC_TLS_MAX_CAPTURE];
};

struct tc_tls_stats {
    __u64 entered;
    __u64 emitted;
    __u64 dropped;
    __u64 read_faults;
    __u64 pending_misses;
    __u64 truncated;
    __u64 untracked;
};

struct tc_inode_key {
    __u64 dev;
    __u64 ino;
};

struct tc_guard_pair_key {
    struct tc_inode_key target;
    struct tc_inode_key resource;
};

enum tc_guard_mode {
    TC_GUARD_AUDIT = 0,
    TC_GUARD_ENFORCE = 1,
};

enum tc_guard_decision {
    TC_GUARD_WOULD_BLOCK = 0,
    TC_GUARD_BLOCKED = -13,
    TC_GUARD_INCOMPLETE = -75,
};

struct tc_guard_config {
    __u32 mode;
    __u32 max_fds;
};

enum tc_guard_path {
    TC_GUARD_PATH_BOUNDED_SCAN = 0,
    TC_GUARD_PATH_INCREMENTAL_INDEX = 1,
};

enum tc_guard_call_code {
    TC_GUARD_CALL_SYNC_RETURNED_FD = 1,
    TC_GUARD_CALL_CLOSE,
    TC_GUARD_CALL_CLOSE_RANGE,
    TC_GUARD_CALL_FCNTL,
    TC_GUARD_CALL_IOCTL,
    TC_GUARD_CALL_RECVMSG,
    TC_GUARD_CALL_COVERAGE_GAP,
};

enum tc_guard_coverage_reason {
    TC_GUARD_COVERAGE_COMPLETE = 0,
    TC_GUARD_COVERAGE_NEEDS_SEED = 1,
    TC_GUARD_COVERAGE_SHARED_FILES = 2,
    TC_GUARD_COVERAGE_SCAN_LIMIT = 3,
    TC_GUARD_COVERAGE_READ_FAULT = 4,
    TC_GUARD_COVERAGE_UNMODELED_ENTRY = 5,
    TC_GUARD_COVERAGE_SCM_TRUNCATED = 6,
    TC_GUARD_COVERAGE_MAP_PRESSURE = 7,
    TC_GUARD_COVERAGE_WITNESS_LOST = 8,
    TC_GUARD_COVERAGE_TRACKING_GAP = 9,
};

struct tc_guard_call_config {
    __u32 code;
};

struct tc_guard_pending_call {
    __u64 args[6];
    __u32 code;
};

struct tc_guard_fd_key {
    __u32 tgid;
    __s32 fd;
};

struct tc_guard_fd_value {
    struct tc_inode_key resource;
    __u32 resource_slot;
    __u32 exposed;
};

struct tc_guard_count_key {
    __u32 tgid;
    __u32 resource_slot;
};

struct tc_guard_count_value {
    __u32 count;
    __s32 witness_fd;
    __s32 backup_fd;
    __u32 reserved;
    struct tc_inode_key resource;
};

struct tc_guard_coverage {
    __u32 complete;
    __u32 reason;
    __u64 transitions;
};

struct tc_guard_runtime_stats {
    __u64 fd_state_updates;
    __u64 fd_state_deletes;
    __u64 resource_count_creates;
    __u64 resource_count_deletes;
    __u64 map_update_failures;
    __u64 tracking_failures;
    __u64 witness_fallbacks;
    __u64 ancestry_recoveries;
    __u64 exit_cleanups;
};

struct tc_guard_event {
    __u64 ktime_ns;
    __u64 pid_tgid;
    struct tc_inode_key target;
    struct tc_inode_key resource;
    __s32 fd;
    __s32 decision;
    __u32 mode;
    __u32 scanned_fds;
    __u32 path;
    __u32 resource_slot;
    __u32 match_count;
    __u32 coverage_reason;
};

#endif
