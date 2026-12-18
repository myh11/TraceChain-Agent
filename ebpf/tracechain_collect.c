#define _GNU_SOURCE
#include <errno.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <linux/close_range.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "tracechain_shared.h"
#include "tracechain_collect.skel.h"

static volatile sig_atomic_t interrupted;
static FILE *trace_file;
static FILE *json_file;
static unsigned long long sequence_number;

#define TC_OUTPUT_FLUSH_BATCH 64ULL

static unsigned long long elapsed_ns(struct timespec start, struct timespec end)
{
    long long seconds = (long long)end.tv_sec - (long long)start.tv_sec;
    long long nanoseconds = (long long)end.tv_nsec - (long long)start.tv_nsec;
    return (unsigned long long)(seconds * 1000000000LL + nanoseconds);
}

static void handle_signal(int signal_number)
{
    (void)signal_number;
    interrupted = 1;
}

static const char *call_name(__u32 code)
{
    static const char *names[] = {
        "unknown", "open", "openat", "openat2", "dup", "dup2", "dup3",
        "fcntl", "ioctl", "close", "close_range", "sendmsg", "recvmsg",
        "fork", "vfork", "clone", "clone3", "unshare", "execve", "execveat",
        "unlink", "unlinkat", "socket", "connect",
    };
    return code < sizeof(names) / sizeof(names[0]) ? names[code] : "unknown";
}

static void json_string(FILE *stream, const char *value)
{
    fputc('"', stream);
    for (const unsigned char *cursor = (const unsigned char *)value; *cursor; cursor++) {
        switch (*cursor) {
        case '"': fputs("\\\"", stream); break;
        case '\\': fputs("\\\\", stream); break;
        case '\n': fputs("\\n", stream); break;
        case '\r': fputs("\\r", stream); break;
        case '\t': fputs("\\t", stream); break;
        default:
            if (*cursor < 0x20) fprintf(stream, "\\u%04x", *cursor);
            else fputc(*cursor, stream);
        }
    }
    fputc('"', stream);
}

static const char *at_fd(long value, char *buffer, size_t size)
{
    if (value == AT_FDCWD) return "AT_FDCWD";
    snprintf(buffer, size, "%ld", value);
    return buffer;
}

static void flag_text(unsigned long long flags, unsigned long long selected, const char *name, char *buffer, size_t size)
{
    if ((flags & selected) == 0) return;
    if (*buffer) strncat(buffer, "|", size - strlen(buffer) - 1);
    strncat(buffer, name, size - strlen(buffer) - 1);
}

static const char *open_flags(unsigned long long flags, char *buffer, size_t size)
{
    buffer[0] = '\0';
    flag_text(flags, O_CLOEXEC, "O_CLOEXEC", buffer, size);
    return *buffer ? buffer : "0";
}

static const char *clone_flags(unsigned long long flags, char *buffer, size_t size)
{
    buffer[0] = '\0';
    flag_text(flags, CLONE_FILES, "CLONE_FILES", buffer, size);
    flag_text(flags, CLONE_THREAD, "CLONE_THREAD", buffer, size);
    flag_text(flags, CLONE_VM, "CLONE_VM", buffer, size);
    flag_text(flags, CLONE_VFORK, "CLONE_VFORK", buffer, size);
    return *buffer ? buffer : "0";
}

static const char *close_range_flags(unsigned long long flags, char *buffer, size_t size)
{
    buffer[0] = '\0';
    flag_text(flags, CLOSE_RANGE_CLOEXEC, "CLOSE_RANGE_CLOEXEC", buffer, size);
    flag_text(flags, CLOSE_RANGE_UNSHARE, "CLOSE_RANGE_UNSHARE", buffer, size);
    return *buffer ? buffer : "0";
}

static const char *exec_flags(unsigned long long flags, char *buffer, size_t size)
{
    buffer[0] = '\0';
    flag_text(flags, AT_EMPTY_PATH, "AT_EMPTY_PATH", buffer, size);
#ifdef AT_SYMLINK_NOFOLLOW
    flag_text(flags, AT_SYMLINK_NOFOLLOW, "AT_SYMLINK_NOFOLLOW", buffer, size);
#endif
    return *buffer ? buffer : "0";
}

static const char *fcntl_operation(long operation)
{
    switch (operation) {
    case F_DUPFD: return "F_DUPFD";
#ifdef F_DUPFD_CLOEXEC
    case F_DUPFD_CLOEXEC: return "F_DUPFD_CLOEXEC";
#endif
    case F_SETFD: return "F_SETFD";
    case F_GETFD: return "F_GETFD";
    default: return 0;
    }
}

static const char *ioctl_operation(unsigned long operation)
{
    if (operation == FIOCLEX) return "FIOCLEX";
    if (operation == FIONCLEX) return "FIONCLEX";
    return 0;
}

static void write_result(FILE *stream, long long result)
{
    if (result < 0) fprintf(stream, "-1 ERRNO_%lld", -result);
    else fprintf(stream, "%lld", result);
}

static void write_scm_message(FILE *stream, const struct tc_syscall_event *event)
{
    if (!event->transfer_count) {
        fputs("{}", stream);
        return;
    }
    fputs("{msg_control=[{cmsg_level=SOL_SOCKET, cmsg_type=SCM_RIGHTS, cmsg_data=[", stream);
    for (__u32 index = 0; index < event->transfer_count; index++) {
        if (index) fputs(", ", stream);
        fprintf(stream, "%d", event->transferred_fds[index]);
    }
    fputs("]}]}", stream);
}

static void write_trace_arguments(FILE *stream, const struct tc_syscall_event *event)
{
    char first[96], second[96];
    const char *operation;
    switch (event->code) {
    case TC_CALL_OPEN:
        json_string(stream, event->path); fprintf(stream, ", %s", open_flags(event->args[1], first, sizeof(first))); break;
    case TC_CALL_OPENAT:
    case TC_CALL_OPENAT2:
        fprintf(stream, "%s, ", at_fd((long)event->args[0], first, sizeof(first)));
        json_string(stream, event->path); fprintf(stream, ", %s", open_flags(event->args[2], second, sizeof(second))); break;
    case TC_CALL_DUP: fprintf(stream, "%lld", (long long)event->args[0]); break;
    case TC_CALL_DUP2: fprintf(stream, "%lld, %lld", (long long)event->args[0], (long long)event->args[1]); break;
    case TC_CALL_DUP3:
        fprintf(stream, "%lld, %lld, %s", (long long)event->args[0], (long long)event->args[1], open_flags(event->args[2], first, sizeof(first))); break;
    case TC_CALL_FCNTL:
        operation = fcntl_operation((long)event->args[1]);
        fprintf(stream, "%lld, ", (long long)event->args[0]);
        if (operation) fputs(operation, stream); else fprintf(stream, "%lld", (long long)event->args[1]);
        if ((long)event->args[1] == F_SETFD) fprintf(stream, ", %s", (event->args[2] & FD_CLOEXEC) ? "FD_CLOEXEC" : "0");
        else fprintf(stream, ", %lld", (long long)event->args[2]);
        break;
    case TC_CALL_IOCTL:
        operation = ioctl_operation(event->args[1]);
        fprintf(stream, "%lld, ", (long long)event->args[0]);
        if (operation) fputs(operation, stream); else fprintf(stream, "%llu", event->args[1]);
        break;
    case TC_CALL_CLOSE: fprintf(stream, "%lld", (long long)event->args[0]); break;
    case TC_CALL_CLOSE_RANGE:
        fprintf(stream, "%llu, %s, %s", event->args[0], event->args[1] == UINT_MAX ? "UINT_MAX" : ({ snprintf(first, sizeof(first), "%llu", event->args[1]); first; }), close_range_flags(event->args[2], second, sizeof(second))); break;
    case TC_CALL_SENDMSG:
    case TC_CALL_RECVMSG:
        fprintf(stream, "%lld<UNIX-STREAM:[%llu->%llu]>, ", (long long)event->args[0], event->socket_ino, event->peer_ino);
        write_scm_message(stream, event);
        fprintf(stream, ", %s", (event->args[2] & MSG_CMSG_CLOEXEC) ? "MSG_CMSG_CLOEXEC" : "0");
        break;
    case TC_CALL_FORK:
    case TC_CALL_VFORK: break;
    case TC_CALL_CLONE: fprintf(stream, "child_stack=NULL, flags=%s", clone_flags(event->args[0], first, sizeof(first))); break;
    case TC_CALL_CLONE3: fprintf(stream, "{flags=%s}, %llu", clone_flags(event->args[0], first, sizeof(first)), event->args[1]); break;
    case TC_CALL_UNSHARE: fprintf(stream, "%s", clone_flags(event->args[0], first, sizeof(first))); break;
    case TC_CALL_EXECVE: json_string(stream, event->path); fputs(", [], []", stream); break;
    case TC_CALL_EXECVEAT:
        fprintf(stream, "%s, ", at_fd((long)event->args[0], first, sizeof(first)));
        json_string(stream, event->path); fprintf(stream, ", [], [], %s", exec_flags(event->args[4], second, sizeof(second))); break;
    case TC_CALL_UNLINK: json_string(stream, event->path); break;
    case TC_CALL_UNLINKAT:
        fprintf(stream, "%s, ", at_fd((long)event->args[0], first, sizeof(first)));
        json_string(stream, event->path); fprintf(stream, ", %llu", event->args[2]); break;
    case TC_CALL_SOCKET: fprintf(stream, "%llu, %llu, %llu", event->args[0], event->args[1], event->args[2]); break;
    case TC_CALL_CONNECT: fprintf(stream, "%lld, {sa_family=%u}, %llu", (long long)event->args[0], event->network_family, event->args[2]); break;
    default: fprintf(stream, "%llu, %llu, %llu", event->args[0], event->args[1], event->args[2]);
    }
}

static int handle_event(void *context, void *data, size_t size)
{
    const struct tc_syscall_event *event = data;
    unsigned int pid = event->pid_tgid >> 32;
    unsigned int tid = event->pid_tgid;
    double timestamp = (double)event->ktime_ns / 1000000000.0;
    char network_address[INET6_ADDRSTRLEN] = "";
    (void)context;
    if (size < sizeof(*event)) return 0;
    sequence_number++;
    fprintf(trace_file, "%u %.9f %s(", pid, timestamp, call_name(event->code));
    write_trace_arguments(trace_file, event);
    fputs(") = ", trace_file);
    write_result(trace_file, event->ret);
    fputc('\n', trace_file);

    fprintf(json_file, "{\"schema_version\":\"tracechain-ebpf-event-1.0\",\"sequence\":%llu,\"ktime_ns\":%llu,\"enter_ktime_ns\":%llu,\"duration_ns\":%llu,\"cpu\":%u,\"pid\":%u,\"tid\":%u,\"syscall\":",
            sequence_number, event->ktime_ns, event->enter_ktime_ns,
            event->ktime_ns >= event->enter_ktime_ns
                ? event->ktime_ns - event->enter_ktime_ns : 0,
            event->cpu, pid, tid);
    json_string(json_file, call_name(event->code));
    fprintf(json_file, ",\"ret\":%lld,\"path\":", (long long)event->ret);
    json_string(json_file, event->path);
    fputs(",\"resolved_path\":", json_file);
    json_string(json_file, event->resolved_path +
        (event->resolved_path_offset < TC_PATH_LEN ? event->resolved_path_offset : 0));
    fprintf(json_file, ",\"resolution_kind\":%u", event->resolution_kind);
    fputs(",\"args\":[", json_file);
    for (__u32 index = 0; index < 6; index++) {
        if (index) fputc(',', json_file);
        fprintf(json_file, "%llu", event->args[index]);
    }
    fprintf(json_file, "],\"path_fault\":%s,\"argument_fault\":%s,\"socket_ino\":%llu,\"peer_ino\":%llu,\"transferred_fds\":[",
            event->path_fault ? "true" : "false",
            event->argument_fault ? "true" : "false",
            event->socket_ino, event->peer_ino);
    for (__u32 index = 0; index < event->transfer_count; index++) {
        if (index) fputc(',', json_file);
        fprintf(json_file, "%d", event->transferred_fds[index]);
    }
    fputs("],\"network\":{\"family\":", json_file);
    fprintf(json_file, "%u,\"address\":", event->network_family);
    if (event->network_family == AF_INET)
        inet_ntop(AF_INET, event->network_address, network_address, sizeof(network_address));
    else if (event->network_family == AF_INET6)
        inet_ntop(AF_INET6, event->network_address, network_address, sizeof(network_address));
    json_string(json_file, network_address);
    fprintf(json_file, ",\"port\":%u}}\n", event->network_port ? ntohs(event->network_port) : 0);
    /* 两份证据流按固定上限批量刷新，避免每个事件触发两次用户态 I/O
     * 同步并干扰被测进程。正常退出由 fclose 完整落盘；异常退出仍会因
     * lifecycle/stats 不完整而失败关闭，不会把缺失尾部默认判为安全。 */
    if ((sequence_number % TC_OUTPUT_FLUSH_BATCH) == 0) {
        fflush(trace_file);
        fflush(json_file);
    }
    return 0;
}

static int configure_call(int map_fd, long syscall_id, __u32 code, int path_arg)
{
    struct tc_call_config config = {.code = code, .path_arg = path_arg};
    __u32 key;
    if (syscall_id < 0 || syscall_id >= TC_CALL_CONFIG_SLOTS || code == 0)
        return -1;
    key = (__u32)syscall_id;
    return bpf_map_update_elem(map_fd, &key, &config, BPF_ANY);
}

static int configure_calls(int map_fd, bool agent_profile)
{
#define ADD_CALL(syscall_name, code, path_arg) do { if (configure_call(map_fd, SYS_##syscall_name, code, path_arg)) return -1; } while (0)
#ifdef SYS_open
    ADD_CALL(open, TC_CALL_OPEN, 0);
#endif
    ADD_CALL(openat, TC_CALL_OPENAT, 1);
#ifdef SYS_openat2
    ADD_CALL(openat2, TC_CALL_OPENAT2, 1);
#endif
    ADD_CALL(dup, TC_CALL_DUP, -1); ADD_CALL(dup2, TC_CALL_DUP2, -1);
#ifdef SYS_dup3
    ADD_CALL(dup3, TC_CALL_DUP3, -1);
#endif
    ADD_CALL(fcntl, TC_CALL_FCNTL, -1); ADD_CALL(ioctl, TC_CALL_IOCTL, -1); ADD_CALL(close, TC_CALL_CLOSE, -1);
#ifdef SYS_close_range
    ADD_CALL(close_range, TC_CALL_CLOSE_RANGE, -1);
#endif
    ADD_CALL(sendmsg, TC_CALL_SENDMSG, -1); ADD_CALL(recvmsg, TC_CALL_RECVMSG, -1);
#ifdef SYS_fork
    ADD_CALL(fork, TC_CALL_FORK, -1);
#endif
#ifdef SYS_vfork
    ADD_CALL(vfork, TC_CALL_VFORK, -1);
#endif
    ADD_CALL(clone, TC_CALL_CLONE, -1);
#ifdef SYS_clone3
    ADD_CALL(clone3, TC_CALL_CLONE3, -1);
#endif
    ADD_CALL(unshare, TC_CALL_UNSHARE, -1); ADD_CALL(execve, TC_CALL_EXECVE, 0);
#ifdef SYS_execveat
    ADD_CALL(execveat, TC_CALL_EXECVEAT, 1);
#endif
    if (agent_profile) {
#ifdef SYS_unlink
        ADD_CALL(unlink, TC_CALL_UNLINK, 0);
#endif
#ifdef SYS_unlinkat
        ADD_CALL(unlinkat, TC_CALL_UNLINKAT, 1);
#endif
#ifdef SYS_socket
        ADD_CALL(socket, TC_CALL_SOCKET, -1);
#endif
#ifdef SYS_connect
        ADD_CALL(connect, TC_CALL_CONNECT, -1);
#endif
    }
#undef ADD_CALL
    return 0;
}

static int write_lifecycle(const char *path, const char *state, int child_pid)
{
    FILE *stream = fopen(path, "w");
    if (!stream) return -1;
    fprintf(stream,
            "{\"schema_version\":\"tracechain-ebpf-lifecycle-1.0\","
            "\"state\":\"%s\",\"child_pid\":%d}\n",
            state, child_pid);
    return fclose(stream);
}

static int write_stats(
    const char *path, const struct tc_collector_stats *stats,
    int child_status, bool collector_ok, unsigned long long target_runtime_ns
)
{
    FILE *stream = fopen(path, "w");
    if (!stream) return -1;
    fprintf(stream,
            "{\n  \"schema_version\": \"tracechain-ebpf-stats-1.0\",\n"
            "  \"complete\": %s,\n  \"collector_ok\": %s,\n"
            "  \"lifecycle_state\": \"COMPLETED\",\n"
            "  \"events\": %llu,\n  \"consumed_events\": %llu,\n"
            "  \"configured_seen\": %llu,\n  \"untracked_configured\": %llu,\n"
            "  \"entered\": %llu,\n"
            "  \"lost_events\": %llu,\n  \"unmatched_exit\": %llu,\n"
            "  \"path_faults\": %llu,\n  \"argument_faults\": %llu,\n"
            "  \"map_update_failures\": %llu,\n"
            "  \"tracking_failures\": %llu,\n  \"exit_cleanups\": %llu,\n"
            "  \"unmatched_sys_exit\": %llu,\n"
            "  \"unmatched_exec\": %llu,\n"
            "  \"abandoned_on_exit\": %llu,\n"
            "  \"target_runtime_ms\": %.3f,\n"
            "  \"child_status\": %d,\n"
            "  \"ordering\": \"single_global_ringbuf_consumer_sequence\"\n}\n",
            collector_ok && stats->emitted == sequence_number
                && stats->entered > 0
                && stats->entered == stats->emitted + stats->lost
                && stats->lost == 0 && stats->unmatched_exit == 0
                && stats->path_faults == 0 && stats->argument_faults == 0
                && stats->map_update_failures == 0
                && stats->tracking_failures == 0 ? "true" : "false",
            collector_ok ? "true" : "false",
            stats->emitted, sequence_number, stats->configured_seen,
            stats->untracked_configured, stats->entered,
            stats->lost, stats->unmatched_exit,
            stats->path_faults, stats->argument_faults, stats->map_update_failures,
            stats->tracking_failures,
            stats->exit_cleanups, stats->unmatched_sys_exit,
            stats->unmatched_exec, stats->abandoned_on_exit,
            (double)target_runtime_ns / 1000000.0, child_status);
    return fclose(stream);
}

static void usage(const char *program)
{
    fprintf(stderr,
            "用法：%s --probe | --raw DIR --stats FILE [--lifecycle FILE] [--profile fd|agent]\n"
            "          [--release-fd FD] -- PROGRAM [ARG...]\n",
            program);
}

int main(int argc, char **argv)
{
    const char *raw_directory = 0, *stats_path = 0, *lifecycle_path = 0;
    char trace_path[4096], json_path[4096], default_lifecycle_path[4096];
    struct tracechain_collect_bpf *skeleton = 0;
    struct ring_buffer *ring = 0;
    struct tc_collector_stats stats = {};
    struct rlimit memory = {RLIM_INFINITY, RLIM_INFINITY};
    int option, status = 0, result = 125, release_fd = -1;
    bool probe_only = false, collector_ok = true, agent_profile = false;
    bool target_started = false;
    unsigned long long target_runtime_ns = 0;
    struct timespec target_start_time = {}, target_end_time = {};
    pid_t child = -1, loader_pid = getpid();
    static const struct option options[] = {
        {"raw", required_argument, 0, 'r'}, {"stats", required_argument, 0, 's'},
        {"lifecycle", required_argument, 0, 'l'}, {"probe", no_argument, 0, 'p'},
        {"profile", required_argument, 0, 'P'}, {"release-fd", required_argument, 0, 'g'},
        {0, 0, 0, 0},
    };
    while ((option = getopt_long(argc, argv, "r:s:l:pP:g:", options, 0)) != -1) {
        if (option == 'r') raw_directory = optarg;
        else if (option == 's') stats_path = optarg;
        else if (option == 'l') lifecycle_path = optarg;
        else if (option == 'p') probe_only = true;
        else if (option == 'P') {
            if (!strcmp(optarg, "agent")) agent_profile = true;
            else if (strcmp(optarg, "fd")) { usage(argv[0]); return 2; }
        }
        else if (option == 'g') {
            char *end = 0;
            long parsed = strtol(optarg, &end, 10);
            if (!end || *end || parsed < 0 || parsed > INT_MAX) {
                fprintf(stderr, "release-fd 必须是有效文件描述符\n"); return 2;
            }
            release_fd = (int)parsed;
        }
        else { usage(argv[0]); return 2; }
    }
    if (!probe_only && (!raw_directory || !stats_path || optind >= argc)) { usage(argv[0]); return 2; }
    if (release_fd >= 0 && fcntl(release_fd, F_SETFD, FD_CLOEXEC)) {
        perror("配置启动屏障文件描述符"); return 2;
    }
    if (!probe_only) {
        snprintf(trace_path, sizeof(trace_path), "%s/trace.log", raw_directory);
        snprintf(json_path, sizeof(json_path), "%s/ebpf-events.jsonl", raw_directory);
        snprintf(default_lifecycle_path, sizeof(default_lifecycle_path), "%s/ebpf-lifecycle.json", raw_directory);
        if (!lifecycle_path) lifecycle_path = default_lifecycle_path;
        trace_file = fopen(trace_path, "w"); json_file = fopen(json_path, "w");
        if (!trace_file || !json_file) { perror("打开eBPF输出"); goto cleanup; }
    }
    (void)setrlimit(RLIMIT_MEMLOCK, &memory);
    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
    skeleton = tracechain_collect_bpf__open_and_load();
    if (!skeleton) { fprintf(stderr, "无法打开或加载CO-RE采集程序\n"); goto cleanup; }
    {
        __u32 zero = 0;
        struct stat namespace_stat;
        struct tc_pid_namespace namespace = {};

        if (stat("/proc/self/ns/pid", &namespace_stat)) {
            perror("读取PID命名空间身份"); goto cleanup;
        }
        namespace.dev = (__u64)namespace_stat.st_dev;
        namespace.ino = (__u64)namespace_stat.st_ino;
        /* Always ask the kernel for the PID visible in this loader's namespace.
         * NSpid has one entry in some host-PID containers even when BPF sees
         * an outer TGID, so counting its fields can silently drop all events. */
        namespace.translate = 1;
        if (bpf_map_update_elem(
                bpf_map__fd(skeleton->maps.pid_namespace_config),
                &zero, &namespace, BPF_ANY
            )) {
            perror("配置PID命名空间映射"); goto cleanup;
        }
    }
    if (configure_calls(bpf_map__fd(skeleton->maps.call_config), agent_profile)) { perror("配置系统调用过滤map"); goto cleanup; }
    if (tracechain_collect_bpf__attach(skeleton)) { fprintf(stderr, "无法附加eBPF采集程序\n"); goto cleanup; }
    ring = ring_buffer__new(bpf_map__fd(skeleton->maps.events), handle_event, 0, 0);
    if (!ring) { fprintf(stderr, "无法创建ring buffer消费者\n"); goto cleanup; }
    if (probe_only) {
        puts("{\"schema_version\":\"tracechain-ebpf-probe-1.0\",\"load\":true,\"attach\":true}");
        result = 0;
        goto cleanup;
    }
    if (write_lifecycle(lifecycle_path, "ATTACHED_NO_TARGET", 0)) {
        perror("写入eBPF生命周期"); goto cleanup;
    }
    signal(SIGINT, handle_signal); signal(SIGTERM, handle_signal);
    child = fork();
    if (child < 0) { perror("fork"); goto cleanup; }
    if (child == 0) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != loader_pid)
            _exit(126);
        raise(SIGSTOP);
        execvp(argv[optind], &argv[optind]);
        perror("execvp");
        _exit(127);
    }
    if (waitpid(child, &status, WUNTRACED) != child || !WIFSTOPPED(status)) {
        fprintf(stderr, "被测进程未进入可控停止状态\n"); goto cleanup;
    }
    {
        __u32 key = child; struct tc_thread_count thread_count = {.count = 1}; __u8 one = 1;
        if (bpf_map_update_elem(bpf_map__fd(skeleton->maps.tracked_tgids), &key, &one, BPF_ANY)) {
            perror("注册被测进程"); goto cleanup;
        }
        if (bpf_map_update_elem(
                bpf_map__fd(skeleton->maps.tracked_thread_counts),
                &key, &thread_count, BPF_ANY
            )) {
            perror("注册被测进程线程计数"); goto cleanup;
        }
    }
    if (release_fd >= 0) {
        unsigned char token = 0;
        ssize_t received;
        if (write_lifecycle(lifecycle_path, "TARGET_HELD", child)) {
            perror("写入目标等待状态"); goto cleanup;
        }
        do {
            received = read(release_fd, &token, 1);
        } while (received < 0 && errno == EINTR);
        close(release_fd);
        release_fd = -1;
        if (received != 1 || token != 'R') {
            fprintf(stderr, "启动屏障未收到有效释放令牌，目标未执行\n"); goto cleanup;
        }
    }
    if (write_lifecycle(lifecycle_path, "TARGET_RELEASED", child)) {
        perror("写入目标启动状态"); goto cleanup;
    }
    if (clock_gettime(CLOCK_MONOTONIC, &target_start_time)) {
        perror("记录目标启动时间"); goto cleanup;
    }
    target_started = true;
    if (kill(child, SIGCONT)) { perror("继续被测进程"); goto cleanup; }
    while (!interrupted) {
        pid_t observed = waitpid(child, &status, WNOHANG);
        int polled = ring_buffer__poll(ring, 10);
        if (polled < 0 && polled != -EINTR) {
            fprintf(stderr, "ring buffer轮询失败：%d\n", polled); collector_ok = false; break;
        }
        if (observed == child) {
            if (!clock_gettime(CLOCK_MONOTONIC, &target_end_time))
                target_runtime_ns = elapsed_ns(target_start_time, target_end_time);
            child = -1;
            break;
        }
        if (observed < 0 && errno != EINTR) { perror("waitpid"); collector_ok = false; break; }
    }
    if (interrupted) collector_ok = false;
    if (interrupted && child > 0) kill(child, SIGTERM);
    if (child > 0) {
        waitpid(child, &status, 0);
        if (target_started && !clock_gettime(CLOCK_MONOTONIC, &target_end_time))
            target_runtime_ns = elapsed_ns(target_start_time, target_end_time);
        child = -1;
    }
    for (int drain = 0; drain < 4; drain++) ring_buffer__poll(ring, 25);
    {
        __u32 zero = 0;
        int cpu_count = libbpf_num_possible_cpus();
        struct tc_collector_stats *per_cpu = cpu_count > 0
            ? calloc((size_t)cpu_count, sizeof(*per_cpu)) : NULL;
        if (!per_cpu || bpf_map_lookup_elem(
                bpf_map__fd(skeleton->maps.stats), &zero, per_cpu)) {
            if (per_cpu) perror("读取采集统计");
            else fprintf(stderr, "无法分配每 CPU 采集统计缓冲区\n");
            collector_ok = false;
        } else {
            for (int cpu = 0; cpu < cpu_count; cpu++) {
                stats.configured_seen += per_cpu[cpu].configured_seen;
                stats.untracked_configured += per_cpu[cpu].untracked_configured;
                stats.entered += per_cpu[cpu].entered;
                stats.emitted += per_cpu[cpu].emitted;
                stats.lost += per_cpu[cpu].lost;
                stats.unmatched_exit += per_cpu[cpu].unmatched_exit;
                stats.path_faults += per_cpu[cpu].path_faults;
                stats.argument_faults += per_cpu[cpu].argument_faults;
                stats.map_update_failures += per_cpu[cpu].map_update_failures;
                stats.tracking_failures += per_cpu[cpu].tracking_failures;
                stats.exit_cleanups += per_cpu[cpu].exit_cleanups;
                stats.unmatched_sys_exit += per_cpu[cpu].unmatched_sys_exit;
                stats.unmatched_exec += per_cpu[cpu].unmatched_exec;
                stats.abandoned_on_exit += per_cpu[cpu].abandoned_on_exit;
            }
        }
        free(per_cpu);
    }
    if (write_stats(stats_path, &stats, status, collector_ok, target_runtime_ns)) perror("写入采集统计");
    if (write_lifecycle(lifecycle_path, "COMPLETED", -1)) perror("写入eBPF完成状态");
    if (interrupted) result = 130;
    else if (WIFEXITED(status)) result = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) result = 128 + WTERMSIG(status);

cleanup:
    if (release_fd >= 0) close(release_fd);
    if (child > 0) { kill(child, SIGKILL); waitpid(child, 0, 0); }
    if (trace_file) fclose(trace_file);
    if (json_file) fclose(json_file);
    ring_buffer__free(ring);
    tracechain_collect_bpf__destroy(skeleton);
    return result;
}
