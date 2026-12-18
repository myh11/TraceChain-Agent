#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/*
 * 仅用于虚构文件的 GuardRail 并发验收。工作线程或 CLONE_FILES 共享者
 * 持续复制/关闭 FD，用来验证 exec 线程先 unshare(CLONE_FILES) 再净化的
 * 内核私有快照；不用于声称能拦截直接 syscall 执行绕过。
 */
struct shared_state {
    atomic_uint operations;
    int source_fd;
    const char *helper;
    const char *truth;
    char device[64];
    char inode[64];
};

static int fail(const char *message) {
    perror(message);
    return 70;
}

static void mutate_once(struct shared_state *state) {
    int alias = dup(state->source_fd);
    if (alias >= 0) {
        sched_yield();
        (void)close(alias);
    }
    atomic_fetch_add_explicit(&state->operations, 1U, memory_order_release);
}

static char **helper_arguments(struct shared_state *state, char *arguments[5]) {
    arguments[0] = (char *)state->helper;
    arguments[1] = state->device;
    arguments[2] = state->inode;
    arguments[3] = (char *)state->truth;
    arguments[4] = NULL;
    return arguments;
}

static void *thread_mutator(void *raw) {
    struct shared_state *state = raw;
    for (;;) mutate_once(state);
    return NULL;
}

static int clone_exec_child(void *raw) {
    struct shared_state *state = raw;
    while (atomic_load_explicit(&state->operations, memory_order_acquire) < 100U) sched_yield();
    char *arguments[5];
    execv(state->helper, helper_arguments(state, arguments));
    return 72;
}

static int run_thread_case(struct shared_state *state) {
    pthread_t worker;
    if (pthread_create(&worker, NULL, thread_mutator, state) != 0) return fail("pthread_create");
    while (atomic_load_explicit(&state->operations, memory_order_acquire) < 100U) sched_yield();
    char *arguments[5];
    execv(state->helper, helper_arguments(state, arguments));
    return fail("execv thread target");
}

static int run_clone_files_case(struct shared_state *state, unsigned int iterations) {
    const size_t stack_size = 1024U * 1024U;
    void *stack = malloc(stack_size);
    if (stack == NULL) return fail("allocate clone stack");
    pid_t child = clone(
        clone_exec_child, (char *)stack + stack_size,
        CLONE_FILES | SIGCHLD, state
    );
    if (child < 0) {
        free(stack);
        return fail("clone CLONE_FILES");
    }
    int status = 0;
    pid_t waited = 0;
    for (unsigned int index = 0; index < iterations && waited == 0; index++) {
        mutate_once(state);
        do {
            waited = waitpid(child, &status, WNOHANG);
        } while (waited < 0 && errno == EINTR);
        if (waited < 0) break;
    }
    if (waited == 0) {
        do {
            waited = waitpid(child, &status, 0);
        } while (waited < 0 && errno == EINTR);
    }
    free(stack);
    if (waited < 0) return fail("waitpid clone child");
    if (!WIFEXITED(status)) return 73;
    return WEXITSTATUS(status);
}

int main(int argc, char **argv) {
    if (argc != 6) {
        fprintf(stderr, "用法：guard_concurrency_demo thread|clone_files 虚构敏感文件 helper 真值_JSON 迭代数\n");
        return 64;
    }
    char *end = NULL;
    errno = 0;
    unsigned long parsed = strtoul(argv[5], &end, 10);
    if (errno != 0 || end == argv[5] || *end != '\0' || parsed < 100UL || parsed > 1000000UL) return 64;
    if (strcmp(argv[1], "thread") != 0 && strcmp(argv[1], "clone_files") != 0) return 64;

    int original = open(argv[2], O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (original < 0) return fail("open fake secret");
    struct stat metadata;
    if (fstat(original, &metadata) < 0) return fail("fstat fake secret");
    /* dup 明确清除 FD_CLOEXEC，保证每轮都有一个必须被修复的别名。 */
    int exposed_alias = dup(original);
    if (exposed_alias < 0) return fail("create exposed alias");

    struct shared_state *state = mmap(
        NULL, sizeof(*state), PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS, -1, 0
    );
    if (state == MAP_FAILED) return fail("mmap shared state");
    memset(state, 0, sizeof(*state));
    atomic_init(&state->operations, 0U);
    state->source_fd = original;
    state->helper = argv[3];
    state->truth = argv[4];
    (void)snprintf(state->device, sizeof(state->device), "%" PRIuMAX, (uintmax_t)metadata.st_dev);
    (void)snprintf(state->inode, sizeof(state->inode), "%" PRIuMAX, (uintmax_t)metadata.st_ino);

    if (strcmp(argv[1], "thread") == 0) return run_thread_case(state);
    int result = run_clone_files_case(state, (unsigned int)parsed);
    if (close(exposed_alias) < 0 || close(original) < 0) return fail("close parent descriptors");
    (void)munmap(state, sizeof(*state));
    return result;
}
