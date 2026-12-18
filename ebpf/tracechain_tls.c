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
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "tracechain_shared.h"
#include "tracechain_tls.skel.h"

#define TC_TLS_MAX_PIDS 128
#define TC_TLS_LINKS_PER_PID 8

static volatile sig_atomic_t interrupted;
static FILE *event_file;
static unsigned long long sequence_number;
static unsigned int preview_bytes;
static unsigned int max_events = 10000;
static bool budget_exhausted;

struct sha256_state {
    uint32_t words[8];
    uint64_t total;
    unsigned char block[64];
    size_t used;
};

static const uint32_t sha256_constants[64] = {
    0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
    0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
    0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
    0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
    0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
    0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
    0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
    0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U,
};

static uint32_t rotate_right(uint32_t value, unsigned int count)
{
    return (value >> count) | (value << (32U - count));
}

static void sha256_transform(struct sha256_state *state, const unsigned char *input)
{
    uint32_t schedule[64], a, b, c, d, e, f, g, h;
    for (unsigned int index = 0; index < 16; index++)
        schedule[index] = ((uint32_t)input[index * 4] << 24) |
                          ((uint32_t)input[index * 4 + 1] << 16) |
                          ((uint32_t)input[index * 4 + 2] << 8) |
                          (uint32_t)input[index * 4 + 3];
    for (unsigned int index = 16; index < 64; index++) {
        uint32_t left = rotate_right(schedule[index - 15], 7) ^ rotate_right(schedule[index - 15], 18) ^ (schedule[index - 15] >> 3);
        uint32_t right = rotate_right(schedule[index - 2], 17) ^ rotate_right(schedule[index - 2], 19) ^ (schedule[index - 2] >> 10);
        schedule[index] = schedule[index - 16] + left + schedule[index - 7] + right;
    }
    a=state->words[0]; b=state->words[1]; c=state->words[2]; d=state->words[3];
    e=state->words[4]; f=state->words[5]; g=state->words[6]; h=state->words[7];
    for (unsigned int index = 0; index < 64; index++) {
        uint32_t s1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
        uint32_t choose = (e & f) ^ ((~e) & g);
        uint32_t first = h + s1 + choose + sha256_constants[index] + schedule[index];
        uint32_t s0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t second = s0 + majority;
        h=g; g=f; f=e; e=d+first; d=c; c=b; b=a; a=first+second;
    }
    state->words[0]+=a; state->words[1]+=b; state->words[2]+=c; state->words[3]+=d;
    state->words[4]+=e; state->words[5]+=f; state->words[6]+=g; state->words[7]+=h;
}

static void sha256_init(struct sha256_state *state)
{
    *state = (struct sha256_state){
        .words = {0x6a09e667U,0xbb67ae85U,0x3c6ef372U,0xa54ff53aU,0x510e527fU,0x9b05688cU,0x1f83d9abU,0x5be0cd19U}
    };
}

static void sha256_update(struct sha256_state *state, const unsigned char *input, size_t length)
{
    state->total += length;
    while (length) {
        size_t available = sizeof(state->block) - state->used;
        size_t portion = length < available ? length : available;
        memcpy(state->block + state->used, input, portion);
        state->used += portion; input += portion; length -= portion;
        if (state->used == sizeof(state->block)) {
            sha256_transform(state, state->block);
            state->used = 0;
        }
    }
}

static void sha256_final(struct sha256_state *state, unsigned char output[32])
{
    uint64_t bits = state->total * 8U;
    state->block[state->used++] = 0x80;
    if (state->used > 56) {
        memset(state->block + state->used, 0, 64 - state->used);
        sha256_transform(state, state->block);
        state->used = 0;
    }
    memset(state->block + state->used, 0, 56 - state->used);
    for (unsigned int index = 0; index < 8; index++)
        state->block[63 - index] = (unsigned char)(bits >> (index * 8));
    sha256_transform(state, state->block);
    for (unsigned int index = 0; index < 8; index++) {
        output[index * 4] = state->words[index] >> 24;
        output[index * 4 + 1] = state->words[index] >> 16;
        output[index * 4 + 2] = state->words[index] >> 8;
        output[index * 4 + 3] = state->words[index];
    }
}

static void handle_signal(int signal_number)
{
    (void)signal_number;
    interrupted = 1;
}

static const char *api_name(__u32 api)
{
    switch (api) {
    case TC_TLS_SSL_WRITE: return "SSL_write";
    case TC_TLS_SSL_READ: return "SSL_read";
    case TC_TLS_SSL_WRITE_EX: return "SSL_write_ex";
    case TC_TLS_SSL_READ_EX: return "SSL_read_ex";
    default: return "unknown";
    }
}

static void json_preview(FILE *stream, const unsigned char *value, size_t length)
{
    fputc('"', stream);
    for (size_t index = 0; index < length; index++) {
        unsigned char character = value[index];
        if (character == '"') fputs("\\\"", stream);
        else if (character == '\\') fputs("\\\\", stream);
        else if (character == '\n') fputs("\\n", stream);
        else if (character == '\r') fputs("\\r", stream);
        else if (character == '\t') fputs("\\t", stream);
        else if (character >= 0x20 && character <= 0x7e) fputc(character, stream);
        else fputc('.', stream);
    }
    fputc('"', stream);
}

static void json_string(FILE *stream, const char *value)
{
    const unsigned char *cursor = (const unsigned char *)value;
    fputc('"', stream);
    while (*cursor) {
        unsigned char character = *cursor++;
        if (character == '"') fputs("\\\"", stream);
        else if (character == '\\') fputs("\\\\", stream);
        else if (character == '\b') fputs("\\b", stream);
        else if (character == '\f') fputs("\\f", stream);
        else if (character == '\n') fputs("\\n", stream);
        else if (character == '\r') fputs("\\r", stream);
        else if (character == '\t') fputs("\\t", stream);
        else if (character < 0x20 || character >= 0x80)
            fprintf(stream, "\\u%04x", character);
        else fputc(character, stream);
    }
    fputc('"', stream);
}

/* Classify only fixed protocol markers in the bounded, transient TLS buffer.
 * This lets the default zero-preview mode identify a Prompt/Response without
 * persisting any plaintext.  The label is a hint, never a full message. */
static const char *payload_marker(const unsigned char *data, size_t length, bool outgoing)
{
    static const char *request[] = {
        "\"messages\"", "\"prompt\"", "\"input\"",
        "/v1/chat/completions", "/v1/responses", "/v1/messages",
    };
    static const char *response[] = {
        "\"choices\"", "\"output_text\"", "\"response\"", "\"assistant\"",
    };
    const char *const *markers = outgoing ? request : response;
    size_t count = outgoing ? sizeof(request) / sizeof(request[0]) :
                              sizeof(response) / sizeof(response[0]);
    for (size_t marker_index = 0; marker_index < count; marker_index++) {
        size_t marker_length = strlen(markers[marker_index]);
        if (marker_length > length)
            continue;
        for (size_t position = 0; position + marker_length <= length; position++) {
            size_t offset = 0;
            for (; offset < marker_length; offset++) {
                unsigned char byte = data[position + offset];
                if (byte >= 'A' && byte <= 'Z') byte += 'a' - 'A';
                if (byte != (unsigned char)markers[marker_index][offset]) break;
            }
            if (offset == marker_length) return markers[marker_index];
        }
    }
    return NULL;
}

static int handle_event(void *context, void *data, size_t size)
{
    const struct tc_tls_event *event = data;
    struct sha256_state state;
    unsigned char digest[32];
    unsigned int pid, tid, shown;
    const char *marker;
    (void)context;
    if (size < sizeof(*event) || event->captured > TC_TLS_MAX_CAPTURE)
        return 0;
    if (sequence_number >= max_events) {
        budget_exhausted = true;
        return 0;
    }
    pid = event->pid_tgid >> 32;
    tid = event->pid_tgid;
    sha256_init(&state);
    sha256_update(&state, event->payload, event->captured);
    sha256_final(&state, digest);
    shown = preview_bytes < event->captured ? preview_bytes : event->captured;
    marker = payload_marker(event->payload, event->captured,
                            event->direction == TC_TLS_SEND);
    sequence_number++;
    fprintf(event_file,
            "{\"schema_version\":\"tracechain-tls-event-1.0\",\"sequence\":%llu,"
            "\"ktime_ns\":%llu,\"pid\":%u,\"tid\":%u,\"direction\":\"%s\","
            "\"api\":\"%s\",\"ssl_pointer\":\"0x%llx\",\"requested_bytes\":%llu,"
            "\"returned_bytes\":%llu,\"captured_bytes\":%u,\"truncated\":%s,"
            "\"payload_sha256\":\"",
            sequence_number, event->ktime_ns, pid, tid,
            event->direction == TC_TLS_SEND ? "send" : "receive", api_name(event->api),
            event->ssl, event->requested, event->returned, event->captured,
            event->truncated ? "true" : "false");
    for (size_t index = 0; index < sizeof(digest); index++)
        fprintf(event_file, "%02x", digest[index]);
    fputs("\",\"digest_scope\":\"captured_prefix\",\"preview\":", event_file);
    json_preview(event_file, event->payload, shown);
    fprintf(event_file, ",\"preview_bytes\":%u", shown);
    if (marker) {
        fputs(",\"semantic_hint\":", event_file);
        json_string(event_file, event->direction == TC_TLS_SEND ? "prompt" : "response");
        fputs(",\"semantic_marker\":", event_file);
        json_string(event_file, marker);
    }
    fputs("}\n", event_file);
    fflush(event_file);
    return 0;
}

static int process_alive(pid_t pid)
{
    return kill(pid, 0) == 0 || errno == EPERM;
}

static struct bpf_link *attach_program(
    struct bpf_program *program, pid_t pid, const char *library,
    const char *symbol, bool return_probe
)
{
    struct bpf_uprobe_opts options = {};
    options.sz = sizeof(options);
    options.func_name = symbol;
    options.retprobe = return_probe;
    return bpf_program__attach_uprobe_opts(program, pid, library, 0, &options);
}

static int attach_pair(
    struct bpf_link **links, size_t *link_count, pid_t pid, const char *library,
    const char *symbol, struct bpf_program *entry, struct bpf_program *exit
)
{
    struct bpf_link *first = attach_program(entry, pid, library, symbol, false);
    struct bpf_link *second;
    if (libbpf_get_error(first))
        return -1;
    second = attach_program(exit, pid, library, symbol, true);
    if (libbpf_get_error(second)) {
        bpf_link__destroy(first);
        return -1;
    }
    links[(*link_count)++] = first;
    links[(*link_count)++] = second;
    return 0;
}

static int write_stats(
    const char *path, const char *library, unsigned int pid_count,
    unsigned int pair_count, unsigned int api_mask,
    const struct tc_tls_stats *stats, bool complete
)
{
    FILE *stream = fopen(path, "w");
    if (!stream)
        return -1;
    fprintf(stream,
            "{\n  \"schema_version\": \"tracechain-tls-stats-1.0\",\n"
            "  \"complete\": %s,\n  \"library\": ",
            complete ? "true" : "false");
    json_string(stream, library);
    fprintf(stream,
            ",\n  \"tracked_processes\": %u,\n  \"attached_probe_pairs\": %u,\n"
            "  \"attached_api_mask\": %u,\n"
            "  \"entered\": %llu,\n  \"emitted\": %llu,\n  \"dropped\": %llu,\n"
            "  \"read_faults\": %llu,\n  \"pending_misses\": %llu,\n"
            "  \"truncated_events\": %llu,\n  \"untracked_hits\": %llu,\n"
            "  \"budget_exhausted\": %s,\n"
            "  \"privacy\": {\"raw_payload_persisted\": false, \"preview_bytes\": %u, \"max_events\": %u, "
            "\"digest\": \"sha256_of_captured_prefix\"}\n}\n",
            pid_count, pair_count, api_mask,
            stats->entered, stats->emitted, stats->dropped, stats->read_faults,
            stats->pending_misses, stats->truncated, stats->untracked,
            budget_exhausted ? "true" : "false", preview_bytes, max_events);
    return fclose(stream);
}

static int write_ready(const char *path, unsigned int pair_count)
{
    FILE *stream;
    if (!path)
        return 0;
    stream = fopen(path, "w");
    if (!stream)
        return -1;
    fprintf(stream,
            "{\"schema_version\":\"tracechain-tls-lifecycle-1.0\","
            "\"state\":\"ATTACHED\",\"probe_pairs\":%u}\n", pair_count);
    return fclose(stream);
}

static void usage(const char *program)
{
    fprintf(stderr,
            "用法：%s --library LIBSSL --pid PID [--pid PID...] [--out FILE --stats FILE]\n"
            "          [--max-bytes 1..512] [--preview-bytes 0..128] [--max-events 1..1000000]\n"
            "          [--duration SEC] [--ready FILE] [--probe]\n"
            "默认不持久化明文预览；只有显式设置 --preview-bytes 才保留受限可打印预览。\n",
            program);
}

int main(int argc, char **argv)
{
    static const struct option options[] = {
        {"library", required_argument, 0, 'l'}, {"pid", required_argument, 0, 'p'},
        {"out", required_argument, 0, 'o'}, {"stats", required_argument, 0, 's'},
        {"max-bytes", required_argument, 0, 'm'}, {"preview-bytes", required_argument, 0, 'v'},
        {"max-events", required_argument, 0, 'e'},
        {"duration", required_argument, 0, 'd'}, {"ready", required_argument, 0, 'r'},
        {"probe", no_argument, 0, 'P'},
        {"help", no_argument, 0, 'h'}, {0, 0, 0, 0},
    };
    struct rlimit memory = {RLIM_INFINITY, RLIM_INFINITY};
    struct tracechain_tls_bpf *skeleton = 0;
    struct ring_buffer *ring = 0;
    struct bpf_link *links[TC_TLS_MAX_PIDS * TC_TLS_LINKS_PER_PID] = {};
    pid_t pids[TC_TLS_MAX_PIDS] = {};
    unsigned int pid_count = 0, pair_count = 0, api_mask = 0, max_bytes = 512, duration = 0;
    const char *library = 0, *output_path = 0, *stats_path = 0, *ready_path = 0;
    size_t link_count = 0;
    bool probe_only = false, poll_ok = true;
    struct tc_tls_stats stats = {};
    time_t started;
    int selected, result = 1;

    while ((selected = getopt_long(argc, argv, "l:p:o:s:m:v:e:d:r:Ph", options, 0)) != -1) {
        switch (selected) {
        case 'l': library = optarg; break;
        case 'p':
            if (pid_count >= TC_TLS_MAX_PIDS) { fprintf(stderr, "PID 数量超过 %d\n", TC_TLS_MAX_PIDS); return 2; }
            pids[pid_count++] = (pid_t)strtol(optarg, 0, 10); break;
        case 'o': output_path = optarg; break;
        case 's': stats_path = optarg; break;
        case 'm': max_bytes = (unsigned int)strtoul(optarg, 0, 10); break;
        case 'v': preview_bytes = (unsigned int)strtoul(optarg, 0, 10); break;
        case 'e': max_events = (unsigned int)strtoul(optarg, 0, 10); break;
        case 'd': duration = (unsigned int)strtoul(optarg, 0, 10); break;
        case 'r': ready_path = optarg; break;
        case 'P': probe_only = true; break;
        case 'h': usage(argv[0]); return 0;
        default: usage(argv[0]); return 2;
        }
    }
    if (!library || !pid_count || max_bytes < 1 || max_bytes > TC_TLS_MAX_CAPTURE || preview_bytes > 128 ||
        max_events < 1 || max_events > 1000000 ||
        (!probe_only && (!output_path || !stats_path))) {
        usage(argv[0]); return 2;
    }
    for (unsigned int index = 0; index < pid_count; index++) {
        if (pids[index] <= 0) { fprintf(stderr, "PID 必须为正整数\n"); return 2; }
    }
    if (!probe_only) {
        event_file = fopen(output_path, "w");
        if (!event_file) { perror("打开 TLS 事件文件"); return 1; }
    } else {
        event_file = stdout;
    }
    (void)setrlimit(RLIMIT_MEMLOCK, &memory);
    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
    skeleton = tracechain_tls_bpf__open_and_load();
    if (!skeleton) { fprintf(stderr, "无法打开或加载 TLS uprobe CO-RE 程序\n"); goto cleanup; }
    {
        __u32 zero = 0;
        struct stat namespace_stat;
        struct tc_pid_namespace namespace;

        if (stat("/proc/self/ns/pid", &namespace_stat)) {
            perror("读取PID命名空间身份"); goto cleanup;
        }
        namespace.dev = (__u64)namespace_stat.st_dev;
        namespace.ino = (__u64)namespace_stat.st_ino;
        if (bpf_map_update_elem(
                bpf_map__fd(skeleton->maps.pid_namespace_config),
                &zero, &namespace, BPF_ANY
            )) {
            perror("配置PID命名空间映射"); goto cleanup;
        }
    }
    {
        __u32 key = 0;
        struct tc_tls_config value = {.max_capture = max_bytes};
        if (bpf_map_update_elem(bpf_map__fd(skeleton->maps.tls_config), &key, &value, BPF_ANY)) {
            perror("配置 TLS 捕获上限"); goto cleanup;
        }
    }
    for (unsigned int index = 0; index < pid_count; index++) {
        __u32 key = pids[index]; __u8 one = 1;
        if (bpf_map_update_elem(bpf_map__fd(skeleton->maps.tracked_tgids), &key, &one, BPF_ANY)) {
            perror("注册 TLS 目标进程"); goto cleanup;
        }
#define ATTACH(symbol, entry, exit, bit) do { \
        if (!attach_pair(links, &link_count, pids[index], library, symbol, \
                         skeleton->progs.entry, skeleton->progs.exit)) { pair_count++; api_mask |= bit; } \
    } while (0)
        ATTACH("SSL_write", tc_ssl_write_enter, tc_ssl_write_exit, 1U);
        ATTACH("SSL_read", tc_ssl_read_enter, tc_ssl_read_exit, 2U);
        ATTACH("SSL_write_ex", tc_ssl_write_ex_enter, tc_ssl_write_ex_exit, 4U);
        ATTACH("SSL_read_ex", tc_ssl_read_ex_enter, tc_ssl_read_ex_exit, 8U);
#undef ATTACH
    }
    if (!(api_mask & (1U | 4U)) || !(api_mask & (2U | 8U))) {
        fprintf(stderr, "目标库缺少可用的双向 SSL_read/SSL_write 探针对\n"); goto cleanup;
    }
    ring = ring_buffer__new(bpf_map__fd(skeleton->maps.events), handle_event, 0, 0);
    if (!ring) { fprintf(stderr, "无法创建 TLS ring buffer 消费者\n"); goto cleanup; }
    if (probe_only) {
        printf("{\"schema_version\":\"tracechain-tls-probe-1.0\",\"load\":true,\"attach\":true,\"probe_pairs\":%u,\"api_mask\":%u}\n", pair_count, api_mask);
        result = 0; goto cleanup;
    }
    if (write_ready(ready_path, pair_count)) {
        perror("写入 TLS 附加就绪状态"); goto cleanup;
    }
    signal(SIGINT, handle_signal); signal(SIGTERM, handle_signal);
    started = time(0);
    while (!interrupted && !budget_exhausted) {
        bool alive = false;
        for (unsigned int index = 0; index < pid_count; index++)
            alive = alive || process_alive(pids[index]);
        if (!alive || (duration && (unsigned int)(time(0) - started) >= duration))
            break;
        selected = ring_buffer__poll(ring, 100);
        if (selected < 0 && selected != -EINTR) { poll_ok = false; break; }
    }
    for (unsigned int drain = 0; drain < 4; drain++)
        ring_buffer__poll(ring, 25);
    {
        __u32 zero = 0;
        if (bpf_map_lookup_elem(bpf_map__fd(skeleton->maps.stats), &zero, &stats)) {
            perror("读取 TLS 采集统计"); poll_ok = false;
        }
    }
    if (write_stats(stats_path, library, pid_count, pair_count, api_mask, &stats,
                    poll_ok && !interrupted && !budget_exhausted && !stats.dropped && !stats.read_faults && !stats.pending_misses)) {
        perror("写入 TLS 采集统计"); poll_ok = false;
    }
    result = poll_ok && !interrupted && !budget_exhausted && !stats.dropped && !stats.read_faults && !stats.pending_misses ? 0 : 1;
cleanup:
    if (event_file && event_file != stdout) fclose(event_file);
    ring_buffer__free(ring);
    for (size_t index = 0; index < link_count; index++) bpf_link__destroy(links[index]);
    tracechain_tls_bpf__destroy(skeleton);
    return interrupted ? 130 : result;
}
