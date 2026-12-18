#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

extern char **environ;

typedef int (*execve_fn)(const char *, char *const[], char *const[]);
typedef int (*execveat_fn)(int, const char *, char *const[], char *const[], int);
typedef int (*fexecve_fn)(int, char *const[], char *const[]);

static execve_fn next_execve;
static execveat_fn next_execveat;
static fexecve_fn next_fexecve;
/* 每个执行映像只打开一次审计文件；O_CLOEXEC 保证不会泄漏给目标程序。 */
static int guard_audit_fd = -2;
/* 同一 exec 边界的多条动作合并为一次写入，降低短程序审计 I/O 放大。 */
static char guard_audit_buffer[65536];
static size_t guard_audit_used;

static void resolve_symbols(void) {
    if (next_execve == NULL) next_execve = (execve_fn)dlsym(RTLD_NEXT, "execve");
    if (next_execveat == NULL) next_execveat = (execveat_fn)dlsym(RTLD_NEXT, "execveat");
    if (next_fexecve == NULL) next_fexecve = (fexecve_fn)dlsym(RTLD_NEXT, "fexecve");
}

static int is_enabled(void) {
    const char *mode = getenv("TRACECHAIN_GUARD_MODE");
    return mode != NULL && (strcmp(mode, "audit") == 0 || strcmp(mode, "enforce") == 0);
}

static int json_escape(char *out, size_t capacity, const char *input) {
    size_t used = 0;
    if (capacity == 0) return -1;
    for (const unsigned char *cursor = (const unsigned char *)input; *cursor != '\0'; cursor++) {
        const char *replacement = NULL;
        char escaped[7];
        if (*cursor == '"') replacement = "\\\"";
        else if (*cursor == '\\') replacement = "\\\\";
        else if (*cursor == '\n') replacement = "\\n";
        else if (*cursor == '\r') replacement = "\\r";
        else if (*cursor == '\t') replacement = "\\t";
        else if (*cursor < 0x20) {
            (void)snprintf(escaped, sizeof(escaped), "\\u%04x", (unsigned int)*cursor);
            replacement = escaped;
        }
        if (replacement != NULL) {
            size_t length = strlen(replacement);
            if (used + length >= capacity) return -1;
            memcpy(out + used, replacement, length);
            used += length;
        } else {
            if (used + 1 >= capacity) return -1;
            out[used++] = (char)*cursor;
        }
    }
    out[used] = '\0';
    return 0;
}

static void flush_audit(void) {
    const char *path = getenv("TRACECHAIN_GUARD_AUDIT");
    if (guard_audit_used == 0 || path == NULL || *path == '\0') return;
    if (guard_audit_fd == -2) {
        guard_audit_fd = (int)syscall(
            SYS_openat, AT_FDCWD, path,
            O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600
        );
    }
    if (guard_audit_fd < 0) {
        guard_audit_used = 0;
        return;
    }
    size_t offset = 0;
    while (offset < guard_audit_used) {
        ssize_t written = write(guard_audit_fd, guard_audit_buffer + offset, guard_audit_used - offset);
        if (written > 0) offset += (size_t)written;
        else if (written < 0 && errno == EINTR) continue;
        else break;
    }
    guard_audit_used = 0;
}

static void audit_event(
    const char *event, const char *target, int fd, const char *resource,
    const char *rule_id, const char *action, const char *outcome, int error_number
) {
    const char *path = getenv("TRACECHAIN_GUARD_AUDIT");
    if (path == NULL || *path == '\0') return;
    char escaped_target[PATH_MAX * 2], escaped_resource[PATH_MAX * 2], escaped_rule[PATH_MAX * 2];
    if (json_escape(escaped_target, sizeof(escaped_target), target != NULL ? target : "") < 0 ||
        json_escape(escaped_resource, sizeof(escaped_resource), resource != NULL ? resource : "") < 0 ||
        json_escape(escaped_rule, sizeof(escaped_rule), rule_id != NULL ? rule_id : "") < 0) return;
    const char *policy_sha256 = getenv("TRACECHAIN_GUARD_POLICY_SHA256");
    if (policy_sha256 == NULL) policy_sha256 = "";
    char line[PATH_MAX * 7];
    int length = snprintf(
        line, sizeof(line),
        "{\"schema_version\":\"guardrail-1.0\",\"event\":\"%s\",\"pid\":%ld,\"tid\":%ld,"
        "\"policy_sha256\":\"%s\",\"rule_id\":\"%s\","
        "\"target\":\"%s\",\"fd\":%d,\"resource\":\"%s\","
        "\"action\":\"%s\",\"outcome\":\"%s\",\"errno\":%d,\"strict\":%s,"
        "\"coordination\":\"kernel_fd_table_unshare_v1\"}\n",
        event, (long)getpid(), (long)syscall(SYS_gettid), policy_sha256,
        escaped_rule, escaped_target, fd, escaped_resource,
        action != NULL ? action : "", outcome, error_number,
        getenv("TRACECHAIN_GUARD_STRICT") != NULL && strcmp(getenv("TRACECHAIN_GUARD_STRICT"), "1") == 0 ? "true" : "false"
    );
    if (length <= 0 || (size_t)length >= sizeof(line)) return;
    if (guard_audit_used + (size_t)length > sizeof(guard_audit_buffer)) flush_audit();
    if ((size_t)length <= sizeof(guard_audit_buffer) - guard_audit_used) {
        memcpy(guard_audit_buffer + guard_audit_used, line, (size_t)length);
        guard_audit_used += (size_t)length;
    }
}

static int canonical_from_fd(int fd, char *output, size_t size) {
    char link_path[64];
    int length = snprintf(link_path, sizeof(link_path), "/proc/self/fd/%d", fd);
    if (length <= 0 || (size_t)length >= sizeof(link_path)) return -1;
    ssize_t count = readlink(link_path, output, size - 1);
    if (count < 0 || (size_t)count >= size - 1) return -1;
    output[count] = '\0';
    const char suffix[] = " (deleted)";
    size_t output_length = (size_t)count;
    if (output_length >= sizeof(suffix) - 1 &&
        strcmp(output + output_length - (sizeof(suffix) - 1), suffix) == 0) {
        output[output_length - (sizeof(suffix) - 1)] = '\0';
    }
    return 0;
}

static int canonical_target(const char *path, int dirfd, int flags, char *output, size_t size) {
    if (path == NULL) return -1;
    if (*path == '\0' && (flags & AT_EMPTY_PATH) != 0) return canonical_from_fd(dirfd, output, size);
    if (*path == '/') return realpath(path, output) != NULL ? 0 : -1;
    char combined[PATH_MAX];
    if (dirfd == AT_FDCWD) {
        if (getcwd(combined, sizeof(combined)) == NULL) return -1;
    } else if (canonical_from_fd(dirfd, combined, sizeof(combined)) < 0) {
        return -1;
    }
    size_t base_length = strlen(combined), path_length = strlen(path);
    if (base_length + 1 + path_length + 1 > sizeof(combined)) return -1;
    combined[base_length] = '/';
    memcpy(combined + base_length + 1, path, path_length + 1);
    return realpath(combined, output) != NULL ? 0 : -1;
}

static int apply_resource(const char *target, const char *resource, const char *rule_id, int enforce, const char *action) {
    struct stat resource_stat;
    if (stat(resource, &resource_stat) < 0) {
        int saved = errno;
        audit_event("error", target, -1, resource, rule_id, action, "resource_unresolved", saved);
        errno = saved;
        return -1;
    }
    DIR *directory = opendir("/proc/self/fd");
    if (directory == NULL) {
        int saved = errno;
        audit_event("error", target, -1, resource, rule_id, action, "scan_failed", saved);
        errno = saved;
        return -1;
    }
    int scan_fd = dirfd(directory), failed = 0;
    struct dirent *entry;
    while (true) {
        errno = 0;
        entry = readdir(directory);
        if (entry == NULL) break;
        char *end = NULL;
        errno = 0;
        long number = strtol(entry->d_name, &end, 10);
        if (errno != 0 || end == entry->d_name || *end != '\0' || number < 0 || number > INT_MAX) continue;
        int fd = (int)number;
        if (fd == scan_fd) continue;
        struct stat descriptor_stat;
        if (fstat(fd, &descriptor_stat) < 0) continue;
        if (descriptor_stat.st_dev != resource_stat.st_dev || descriptor_stat.st_ino != resource_stat.st_ino) continue;
        if (!enforce) {
            audit_event("fd_action", target, fd, resource, rule_id, action, "would_protect", 0);
            continue;
        }
        if (strcmp(action, "close") == 0) {
            if (syscall(SYS_close, fd) == 0) audit_event("fd_action", target, fd, resource, rule_id, action, "protected", 0);
            else {
                int saved = errno;
                audit_event("fd_action", target, fd, resource, rule_id, action, "action_failed", saved);
                failed = -1;
            }
        } else {
            int descriptor_flags = (int)syscall(SYS_fcntl, fd, F_GETFD);
            if (descriptor_flags < 0) {
                int saved = errno;
                audit_event("fd_action", target, fd, resource, rule_id, action, "action_failed", saved);
                failed = -1;
            } else if ((descriptor_flags & FD_CLOEXEC) != 0) {
                audit_event("fd_action", target, fd, resource, rule_id, action, "already_protected", 0);
            } else if (syscall(SYS_fcntl, fd, F_SETFD, descriptor_flags | FD_CLOEXEC) == 0) {
                audit_event("fd_action", target, fd, resource, rule_id, action, "protected", 0);
            } else {
                int saved = errno;
                audit_event("fd_action", target, fd, resource, rule_id, action, "action_failed", saved);
                failed = -1;
            }
        }
    }
    if (errno != 0) failed = -1;
    if (closedir(directory) < 0) failed = -1;
    return failed;
}

static int rules_match_target(const char *rules, const char *target) {
    const char *cursor = rules;
    size_t canonical_length = strlen(target);
    while (*cursor != '\0') {
        const char *line_end = strchr(cursor, '\n');
        size_t line_length = line_end != NULL ? (size_t)(line_end - cursor) : strlen(cursor);
        const char *first_tab = memchr(cursor, '\t', line_length);
        const char *second_tab = first_tab != NULL
            ? memchr(first_tab + 1, '\t', line_length - (size_t)(first_tab + 1 - cursor)) : NULL;
        if (first_tab != NULL && second_tab != NULL) {
            size_t target_length = (size_t)(second_tab - first_tab - 1);
            if (target_length == canonical_length && memcmp(first_tab + 1, target, target_length) == 0) return 1;
        }
        if (line_end == NULL) break;
        cursor = line_end + 1;
    }
    return 0;
}

static int guard_boundary(const char *path, int dirfd, int flags) {
    if (!is_enabled()) return 0;
    char target[PATH_MAX];
    if (canonical_target(path, dirfd, flags, target, sizeof(target)) < 0) return 0;
    const char *rules = getenv("TRACECHAIN_GUARD_RULES");
    if (rules == NULL || *rules == '\0') return 0;
    const char *mode = getenv("TRACECHAIN_GUARD_MODE");
    const char *action = getenv("TRACECHAIN_GUARD_ACTION");
    if (action == NULL || (strcmp(action, "cloexec") != 0 && strcmp(action, "close") != 0)) action = "cloexec";
    int enforce = strcmp(mode, "enforce") == 0;
    int strict = getenv("TRACECHAIN_GUARD_STRICT") != NULL && strcmp(getenv("TRACECHAIN_GUARD_STRICT"), "1") == 0;
    if (!rules_match_target(rules, target)) {
        audit_event("boundary", target, -1, "", "", action, "target_out_of_scope", 0);
        flush_audit();
        return 0;
    }
    int matched = 0, failed = 0;
    if (enforce) {
        if (syscall(SYS_unshare, CLONE_FILES) < 0) {
            int saved = errno;
            audit_event("coordination", target, -1, "", "", action, "fd_table_unshare_failed", saved);
            failed = 1;
            errno = saved;
        } else {
            audit_event("coordination", target, -1, "", "", action, "fd_table_unshared", 0);
        }
    } else {
        audit_event("coordination", target, -1, "", "", action, "audit_snapshot_observed", 0);
    }
    if (enforce && strict && failed) {
        audit_event("boundary", target, -1, "", "", action, "boundary_blocked", errno != 0 ? errno : EPERM);
        flush_audit();
        errno = EPERM;
        return -1;
    }
    const char *cursor = rules;
    while (*cursor != '\0') {
        const char *line_end = strchr(cursor, '\n');
        size_t line_length = line_end != NULL ? (size_t)(line_end - cursor) : strlen(cursor);
        const char *first_tab = memchr(cursor, '\t', line_length);
        const char *second_tab = first_tab != NULL
            ? memchr(first_tab + 1, '\t', line_length - (size_t)(first_tab + 1 - cursor)) : NULL;
        if (first_tab != NULL && second_tab != NULL) {
            size_t rule_length = (size_t)(first_tab - cursor);
            size_t target_length = (size_t)(second_tab - first_tab - 1);
            size_t resource_length = line_length - (size_t)(second_tab + 1 - cursor);
            if (target_length == strlen(target) && memcmp(first_tab + 1, target, target_length) == 0 &&
                rule_length > 0 && rule_length < PATH_MAX && resource_length > 0 && resource_length < PATH_MAX) {
                char rule_id[PATH_MAX], resource[PATH_MAX];
                memcpy(rule_id, cursor, rule_length);
                rule_id[rule_length] = '\0';
                memcpy(resource, second_tab + 1, resource_length);
                resource[resource_length] = '\0';
                matched = 1;
                if (apply_resource(target, resource, rule_id, enforce, action) < 0) failed = 1;
            }
        }
        if (line_end == NULL) break;
        cursor = line_end + 1;
    }
    audit_event("boundary", target, -1, "", "", action, failed ? "boundary_error" : "target_matched", failed ? errno : 0);
    if (enforce && strict && matched && failed) {
        audit_event("boundary", target, -1, "", "", action, "boundary_blocked", errno != 0 ? errno : EPERM);
        flush_audit();
        errno = EPERM;
        return -1;
    }
    flush_audit();
    return 0;
}

int execve(const char *path, char *const argv[], char *const envp[]) {
    if (guard_boundary(path, AT_FDCWD, 0) < 0) return -1;
    resolve_symbols();
    int result = next_execve != NULL ? next_execve(path, argv, envp) : (int)syscall(SYS_execve, path, argv, envp);
    int saved = errno;
    errno = saved;
    return result;
}

int execv(const char *path, char *const argv[]) {
    if (guard_boundary(path, AT_FDCWD, 0) < 0) return -1;
    resolve_symbols();
    int result = next_execve != NULL ? next_execve(path, argv, environ) : (int)syscall(SYS_execve, path, argv, environ);
    int saved = errno;
    errno = saved;
    return result;
}

int execveat(int dirfd, const char *path, char *const argv[], char *const envp[], int flags) {
    if (guard_boundary(path, dirfd, flags) < 0) return -1;
    resolve_symbols();
    int result = next_execveat != NULL
        ? next_execveat(dirfd, path, argv, envp, flags)
        : (int)syscall(SYS_execveat, dirfd, path, argv, envp, flags);
    int saved = errno;
    errno = saved;
    return result;
}

int fexecve(int fd, char *const argv[], char *const envp[]) {
    if (guard_boundary("", fd, AT_EMPTY_PATH) < 0) return -1;
    resolve_symbols();
    int result = next_fexecve != NULL
        ? next_fexecve(fd, argv, envp)
        : (int)syscall(SYS_execveat, fd, "", argv, envp, AT_EMPTY_PATH);
    int saved = errno;
    errno = saved;
    return result;
}

