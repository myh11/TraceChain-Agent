#define _GNU_SOURCE
#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "tracechain_shared.h"
#include "tracechain_guard.skel.h"

static volatile sig_atomic_t interrupted;
static FILE *audit_file;

static const char *guard_path_name(__u32 path)
{
    return path == TC_GUARD_PATH_INCREMENTAL_INDEX ? "incremental_index" : "bounded_scan";
}

static const char *coverage_reason_name(__u32 reason)
{
    switch (reason) {
    case TC_GUARD_COVERAGE_COMPLETE: return "complete";
    case TC_GUARD_COVERAGE_NEEDS_SEED: return "needs_seed";
    case TC_GUARD_COVERAGE_SHARED_FILES: return "shared_files";
    case TC_GUARD_COVERAGE_SCAN_LIMIT: return "scan_limit";
    case TC_GUARD_COVERAGE_READ_FAULT: return "read_fault";
    case TC_GUARD_COVERAGE_UNMODELED_ENTRY: return "unmodeled_entry";
    case TC_GUARD_COVERAGE_SCM_TRUNCATED: return "scm_truncated";
    case TC_GUARD_COVERAGE_MAP_PRESSURE: return "map_pressure";
    case TC_GUARD_COVERAGE_WITNESS_LOST: return "witness_lost";
    case TC_GUARD_COVERAGE_TRACKING_GAP: return "tracking_gap";
    default: return "unknown";
    }
}

static void handle_signal(int signal_number)
{
    (void)signal_number;
    interrupted = 1;
}

static int handle_guard_event(void *context, void *data, size_t size)
{
    const struct tc_guard_event *event = data;
    unsigned int pid, tid;
    const char *outcome;
    (void)context;
    if (size < sizeof(*event)) return 0;
    pid = event->pid_tgid >> 32;
    tid = event->pid_tgid;
    outcome = event->decision == TC_GUARD_INCOMPLETE ? "incomplete" :
              (event->decision < 0 ? "blocked" : "would_block");
    fprintf(audit_file,
            "{\"schema_version\":\"tracechain-kernel-guard-audit-1.0\","
            "\"event\":\"exec_boundary\",\"ktime_ns\":%llu,\"pid\":%u,\"tid\":%u,"
            "\"target_dev\":%llu,\"target_ino\":%llu,"
            "\"resource_dev\":%llu,\"resource_ino\":%llu,"
            "\"fd\":%d,\"mode\":\"%s\",\"outcome\":\"%s\","
            "\"errno\":%d,\"scanned_fds\":%u,\"decision_path\":\"%s\","
            "\"resource_slot\":%u,\"match_count\":%u,\"coverage_reason\":\"%s\"}\n",
            event->ktime_ns, pid, tid, event->target.dev, event->target.ino,
            event->resource.dev, event->resource.ino, event->fd,
            event->mode == TC_GUARD_ENFORCE ? "enforce" : "audit", outcome,
            event->decision == TC_GUARD_BLOCKED ||
                (event->decision == TC_GUARD_INCOMPLETE && event->mode == TC_GUARD_ENFORCE) ? 13 : 0,
            event->scanned_fds, guard_path_name(event->path), event->resource_slot,
            event->match_count, coverage_reason_name(event->coverage_reason));
    fflush(audit_file);
    return 0;
}

static int load_policy_map(struct tracechain_guard_bpf *skeleton, const char *path)
{
    FILE *stream = fopen(path, "r");
    char line[512];
    int targets = 0, resources = 0, pairs = 0;
    if (!stream) return -1;
    while (fgets(line, sizeof(line), stream)) {
        char kind = 0;
        struct tc_guard_pair_key pair = {};
        unsigned long long first, second, third, fourth;
        __u8 one = 1;
        if (line[0] == '#' || line[0] == '\n') continue;
        if (sscanf(line, " %c %llu %llu %llu %llu", &kind, &first, &second, &third, &fourth) != 5) {
            errno = EINVAL; fclose(stream); return -1;
        }
        if (kind == 'T') {
            pair.target.dev = first; pair.target.ino = second;
            if (bpf_map_update_elem(bpf_map__fd(skeleton->maps.target_inodes), &pair.target, &one, BPF_NOEXIST)) {
                fclose(stream); return -1;
            }
            targets++;
        } else if (kind == 'R') {
            struct tc_inode_key resource = {.dev = first, .ino = second};
            __u32 slot = third;
            if (slot >= TC_GUARD_MAX_RESOURCES || fourth != 0 ||
                bpf_map_update_elem(bpf_map__fd(skeleton->maps.protected_inodes), &resource, &slot, BPF_NOEXIST)) {
                if (!errno) errno = EINVAL;
                fclose(stream); return -1;
            }
            resources++;
        } else if (kind == 'P') {
            __u32 slot;
            __u64 mask = 0;
            pair.target.dev = first; pair.target.ino = second;
            pair.resource.dev = third; pair.resource.ino = fourth;
            if (bpf_map_lookup_elem(bpf_map__fd(skeleton->maps.protected_inodes), &pair.resource, &slot) ||
                slot >= TC_GUARD_MAX_RESOURCES) {
                errno = EINVAL; fclose(stream); return -1;
            }
            if (bpf_map_update_elem(bpf_map__fd(skeleton->maps.denied_pairs), &pair, &one, BPF_NOEXIST)) {
                fclose(stream); return -1;
            }
            (void)bpf_map_lookup_elem(bpf_map__fd(skeleton->maps.target_denied_masks), &pair.target, &mask);
            mask |= 1ULL << slot;
            if (bpf_map_update_elem(bpf_map__fd(skeleton->maps.target_denied_masks), &pair.target, &mask, BPF_ANY)) {
                fclose(stream); return -1;
            }
            pairs++;
        } else {
            errno = EINVAL; fclose(stream); return -1;
        }
    }
    fclose(stream);
    if (!targets || !resources || !pairs) { errno = EINVAL; return -1; }
    return 0;
}

static int configure_guard_call(int map_fd, long syscall_id, __u32 code)
{
    struct tc_guard_call_config configuration = {.code = code};
    __s64 key = syscall_id;
    return bpf_map_update_elem(map_fd, &key, &configuration, BPF_ANY);
}

static int configure_guard_calls(int map_fd)
{
#define ADD_GUARD_CALL(syscall_name, code) do { \
    if (configure_guard_call(map_fd, SYS_##syscall_name, code)) return -1; \
} while (0)
#ifdef SYS_open
    ADD_GUARD_CALL(open, TC_GUARD_CALL_SYNC_RETURNED_FD);
#endif
    ADD_GUARD_CALL(openat, TC_GUARD_CALL_SYNC_RETURNED_FD);
#ifdef SYS_openat2
    ADD_GUARD_CALL(openat2, TC_GUARD_CALL_SYNC_RETURNED_FD);
#endif
    ADD_GUARD_CALL(dup, TC_GUARD_CALL_SYNC_RETURNED_FD);
    ADD_GUARD_CALL(dup2, TC_GUARD_CALL_SYNC_RETURNED_FD);
#ifdef SYS_dup3
    ADD_GUARD_CALL(dup3, TC_GUARD_CALL_SYNC_RETURNED_FD);
#endif
#ifdef SYS_pidfd_getfd
    ADD_GUARD_CALL(pidfd_getfd, TC_GUARD_CALL_SYNC_RETURNED_FD);
#endif
#ifdef SYS_open_by_handle_at
    ADD_GUARD_CALL(open_by_handle_at, TC_GUARD_CALL_SYNC_RETURNED_FD);
#endif
    ADD_GUARD_CALL(close, TC_GUARD_CALL_CLOSE);
#ifdef SYS_close_range
    ADD_GUARD_CALL(close_range, TC_GUARD_CALL_CLOSE_RANGE);
#endif
    ADD_GUARD_CALL(fcntl, TC_GUARD_CALL_FCNTL);
    ADD_GUARD_CALL(ioctl, TC_GUARD_CALL_IOCTL);
    ADD_GUARD_CALL(recvmsg, TC_GUARD_CALL_RECVMSG);
#ifdef SYS_recvmmsg
    ADD_GUARD_CALL(recvmmsg, TC_GUARD_CALL_COVERAGE_GAP);
#endif
    ADD_GUARD_CALL(unshare, TC_GUARD_CALL_COVERAGE_GAP);
#ifdef SYS_io_uring_setup
    ADD_GUARD_CALL(io_uring_setup, TC_GUARD_CALL_COVERAGE_GAP);
#endif
#ifdef SYS_io_uring_enter
    ADD_GUARD_CALL(io_uring_enter, TC_GUARD_CALL_COVERAGE_GAP);
#endif
#undef ADD_GUARD_CALL
    return 0;
}

static void usage(const char *program)
{
    fprintf(stderr, "用法：%s --probe | --policy-map FILE --audit FILE --mode audit|enforce [--max-fds 256] -- PROGRAM [ARG...]\n", program);
}

int main(int argc, char **argv)
{
    const char *policy_path = 0, *audit_path = 0, *mode_text = "audit";
    struct tracechain_guard_bpf *skeleton = 0;
    struct ring_buffer *ring = 0;
    struct rlimit memory = {RLIM_INFINITY, RLIM_INFINITY};
    struct tc_guard_config configuration = {.mode = TC_GUARD_AUDIT, .max_fds = 256};
    int option, status = 0, result = 125;
    bool probe_only = false;
    pid_t child = -1;
    static const struct option options[] = {
        {"policy-map", required_argument, 0, 'p'}, {"audit", required_argument, 0, 'a'},
        {"mode", required_argument, 0, 'm'}, {"max-fds", required_argument, 0, 'f'},
        {"probe", no_argument, 0, 'P'}, {0, 0, 0, 0},
    };
    while ((option = getopt_long(argc, argv, "p:a:m:f:P", options, 0)) != -1) {
        if (option == 'p') policy_path = optarg;
        else if (option == 'a') audit_path = optarg;
        else if (option == 'm') mode_text = optarg;
        else if (option == 'f') configuration.max_fds = strtoul(optarg, 0, 10);
        else if (option == 'P') probe_only = true;
        else { usage(argv[0]); return 2; }
    }
    if (!probe_only && (!policy_path || !audit_path || optind >= argc || configuration.max_fds == 0 || configuration.max_fds > 256)) {
        usage(argv[0]); return 2;
    }
    if (!probe_only) {
        if (!strcmp(mode_text, "enforce")) configuration.mode = TC_GUARD_ENFORCE;
        else if (strcmp(mode_text, "audit")) { usage(argv[0]); return 2; }
        audit_file = fopen(audit_path, "w");
        if (!audit_file) { perror("打开内核门禁审计"); return 2; }
    }
    (void)setrlimit(RLIMIT_MEMLOCK, &memory);
    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
    skeleton = tracechain_guard_bpf__open_and_load();
    if (!skeleton) { fprintf(stderr, "无法打开或加载BPF LSM程序\n"); goto cleanup; }
    if (!probe_only && load_policy_map(skeleton, policy_path)) { perror("加载内核门禁策略map"); goto cleanup; }
    if (!probe_only) {
        __u32 zero = 0;
        if (bpf_map_update_elem(bpf_map__fd(skeleton->maps.guard_config), &zero, &configuration, BPF_ANY)) {
            perror("配置内核门禁"); goto cleanup;
        }
        if (configure_guard_calls(bpf_map__fd(skeleton->maps.guard_call_config))) {
            perror("配置内核FD索引系统调用"); goto cleanup;
        }
    }
    if (tracechain_guard_bpf__attach(skeleton)) { fprintf(stderr, "无法附加BPF LSM门禁\n"); goto cleanup; }
    ring = ring_buffer__new(bpf_map__fd(skeleton->maps.guard_events), handle_guard_event, 0, 0);
    if (!ring) { fprintf(stderr, "无法创建门禁ring buffer消费者\n"); goto cleanup; }
    if (probe_only) {
        puts("{\"schema_version\":\"tracechain-bpf-lsm-probe-1.0\",\"load\":true,\"attach\":true}");
        result = 0;
        goto cleanup;
    }
    signal(SIGINT, handle_signal); signal(SIGTERM, handle_signal);
    child = fork();
    if (child < 0) { perror("fork"); goto cleanup; }
    if (child == 0) {
        raise(SIGSTOP);
        execvp(argv[optind], &argv[optind]);
        perror("execvp");
        _exit(127);
    }
    if (waitpid(child, &status, WUNTRACED) != child || !WIFSTOPPED(status)) {
        fprintf(stderr, "被测进程未进入可控停止状态\n"); goto cleanup;
    }
    {
        __u32 key = child; __u8 one = 1;
        struct tc_guard_coverage coverage = {
            .complete = 0, .reason = TC_GUARD_COVERAGE_NEEDS_SEED, .transitions = 1,
        };
        if (bpf_map_update_elem(bpf_map__fd(skeleton->maps.guard_tracked_tgids), &key, &one, BPF_ANY)) {
            perror("注册门禁被测进程"); goto cleanup;
        }
        if (bpf_map_update_elem(bpf_map__fd(skeleton->maps.guard_coverage), &key, &coverage, BPF_ANY)) {
            perror("初始化内核FD索引覆盖状态"); goto cleanup;
        }
    }
    kill(child, SIGCONT);
    while (!interrupted) {
        pid_t observed = waitpid(child, &status, WNOHANG);
        int polled = ring_buffer__poll(ring, 50);
        if (polled < 0 && polled != -EINTR) { fprintf(stderr, "门禁ring buffer轮询失败：%d\n", polled); break; }
        if (observed == child) { child = -1; break; }
        if (observed < 0 && errno != EINTR) { perror("waitpid"); break; }
    }
    if (interrupted && child > 0) kill(child, SIGTERM);
    if (child > 0) { waitpid(child, &status, 0); child = -1; }
    for (int drain = 0; drain < 4; drain++) ring_buffer__poll(ring, 25);
    {
        __u32 zero = 0; __u64 lost = 0;
        struct tc_guard_runtime_stats runtime = {};
        (void)bpf_map_lookup_elem(bpf_map__fd(skeleton->maps.guard_lost), &zero, &lost);
        (void)bpf_map_lookup_elem(bpf_map__fd(skeleton->maps.guard_runtime_stats), &zero, &runtime);
        fprintf(audit_file,
                "{\"schema_version\":\"tracechain-kernel-guard-audit-1.0\","
                "\"event\":\"collector_status\",\"mode\":\"%s\","
                "\"outcome\":\"%s\",\"lost_events\":%llu,"
                "\"fd_state_updates\":%llu,\"fd_state_deletes\":%llu,"
                "\"resource_count_creates\":%llu,\"resource_count_deletes\":%llu,"
                "\"map_update_failures\":%llu,\"tracking_failures\":%llu,"
                "\"witness_fallbacks\":%llu,\"ancestry_recoveries\":%llu,"
                "\"exit_cleanups\":%llu}\n",
                mode_text,
                lost || runtime.map_update_failures || runtime.tracking_failures ? "incomplete" : "complete",
                lost, runtime.fd_state_updates, runtime.fd_state_deletes,
                runtime.resource_count_creates, runtime.resource_count_deletes,
                runtime.map_update_failures, runtime.tracking_failures,
                runtime.witness_fallbacks, runtime.ancestry_recoveries,
                runtime.exit_cleanups);
    }
    if (interrupted) result = 130;
    else if (WIFEXITED(status)) result = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) result = 128 + WTERMSIG(status);

cleanup:
    if (child > 0) { kill(child, SIGKILL); waitpid(child, 0, 0); }
    ring_buffer__free(ring);
    tracechain_guard_bpf__destroy(skeleton);
    if (audit_file) fclose(audit_file);
    return result;
}
