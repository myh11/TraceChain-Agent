#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef ADVANCED_HELPER
int main(void) {
    const char message[] = "ADVANCED_HELPER_OK\n";
    return write(STDOUT_FILENO, message, sizeof(message) - 1) == (ssize_t)(sizeof(message) - 1) ? 0 : 4;
}
#else
static int fail(const char *message) { perror(message); return 70; }

struct thread_args {
    int first;
    int second;
    int loops;
    int duration_seconds;
    int pause_us;
    struct timespec deadline;
};

static int before_deadline(const struct timespec *deadline) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return now.tv_sec < deadline->tv_sec || (now.tv_sec == deadline->tv_sec && now.tv_nsec < deadline->tv_nsec);
}

static void *copy_close_worker(void *raw) {
    struct thread_args *args = raw;
    for (int i = 0; args->duration_seconds > 0 ? before_deadline(&args->deadline) : i < args->loops; ++i) {
        int first = dup(args->first);
        int second = dup(args->second);
        if (first >= 0) close(first);
        if (second >= 0) close(second);
        if (args->pause_us > 0) usleep((useconds_t)args->pause_us);
    }
    return NULL;
}

static int send_fd(int socket_fd, int transferred_fd) {
    char byte = 'X';
    struct iovec iov = {&byte, 1};
    char control[CMSG_SPACE(sizeof(int))];
    memset(control, 0, sizeof(control));
    struct msghdr message = {0};
    message.msg_iov = &iov;
    message.msg_iovlen = 1;
    message.msg_control = control;
    message.msg_controllen = sizeof(control);
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(header), &transferred_fd, sizeof(transferred_fd));
    return sendmsg(socket_fd, &message, 0) == 1 ? 0 : -1;
}

static int receive_fd(int socket_fd) {
    char byte;
    struct iovec iov = {&byte, 1};
    char control[CMSG_SPACE(sizeof(int))];
    memset(control, 0, sizeof(control));
    struct msghdr message = {0};
    message.msg_iov = &iov;
    message.msg_iovlen = 1;
    message.msg_control = control;
    message.msg_controllen = sizeof(control);
    if (recvmsg(socket_fd, &message, 0) != 1) return -1;
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    if (!header || header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS) return -1;
    int received;
    memcpy(&received, CMSG_DATA(header), sizeof(received));
    return received;
}

static int connect_socket(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un address = {0};
    address.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(address.sun_path)) { close(fd); errno = ENAMETOOLONG; return -1; }
    strcpy(address.sun_path, path);
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) < 0) { close(fd); return -1; }
    return fd;
}

static int run_service_chain(const char *first_path, const char *second_path, const char *helper,
                             int threads, int loops, int duration_seconds, int pause_us) {
    if (threads <= 0 || loops < 0 || duration_seconds < 0 || pause_us < 0) return 64;
    int first = open(first_path, O_RDONLY | O_NOFOLLOW);
    int second = open(second_path, O_RDONLY | O_NOFOLLOW);
    if (first < 0 || second < 0) return fail("open workload resources");
    pid_t launcher = fork();
    if (launcher < 0) return fail("fork launcher");
    if (launcher == 0) {
        pthread_t *workers = calloc((size_t)threads, sizeof(*workers));
        struct thread_args args = {first, second, loops, duration_seconds, pause_us, {0, 0}};
        if (!workers) _exit(70);
        if (duration_seconds > 0) {
            if (clock_gettime(CLOCK_MONOTONIC, &args.deadline) != 0) _exit(76);
            args.deadline.tv_sec += duration_seconds;
        }
        for (int i = 0; i < threads; ++i) if (pthread_create(&workers[i], NULL, copy_close_worker, &args) != 0) _exit(71);
        for (int i = 0; i < threads; ++i) pthread_join(workers[i], NULL);
        free(workers);
        pid_t worker = fork();
        if (worker < 0) _exit(72);
        if (worker == 0) { execl(helper, helper, (char *)NULL); _exit(73); }
        int status;
        waitpid(worker, &status, 0);
        _exit(WIFEXITED(status) ? WEXITSTATUS(status) : 74);
    }
    int status;
    waitpid(launcher, &status, 0);
    close(first);
    close(second);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 75;
}

static int run_sender(const char *socket_path, const char *secret_path) {
    unlink(socket_path);
    int listener = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listener < 0) return fail("socket sender");
    struct sockaddr_un address = {0};
    address.sun_family = AF_UNIX;
    if (strlen(socket_path) >= sizeof(address.sun_path)) return fail("socket path");
    strcpy(address.sun_path, socket_path);
    if (bind(listener, (struct sockaddr *)&address, sizeof(address)) < 0 || listen(listener, 1) < 0) return fail("bind sender");
    int peer = accept(listener, NULL, NULL);
    int secret = open(secret_path, O_RDONLY | O_NOFOLLOW);
    if (peer < 0 || secret < 0 || send_fd(peer, secret) < 0) return fail("external SCM_RIGHTS sender");
    close(secret); close(peer); close(listener); unlink(socket_path);
    return 0;
}

static int run_receiver(const char *socket_path, const char *helper) {
    int socket_fd = connect_socket(socket_path);
    if (socket_fd < 0) return fail("connect receiver");
    int received = receive_fd(socket_fd);
    close(socket_fd);
    if (received < 0) return fail("receive external SCM_RIGHTS");
    char *const args[] = {(char *)helper, NULL};
    execv(helper, args);
    return fail("exec receiver helper");
}

static int run_causal_chain(const char *secret_path, const char *helper, int loops) {
    if (loops <= 0) return 64;
    int secret = open(secret_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (secret < 0) return fail("open causal-chain resource");
    const int alias = 100;
    for (int i = 0; i < loops; ++i) {
        if (fcntl(secret, F_SETFD, (i & 1) ? 0 : FD_CLOEXEC) < 0) return fail("causal-chain F_SETFD");
        if (ioctl(secret, (i & 1) ? FIONCLEX : FIOCLEX) < 0) return fail("causal-chain ioctl");
        if (dup2(secret, alias) < 0) return fail("causal-chain dup2");
        if (close(alias) < 0) return fail("causal-chain close");
    }
    if (fcntl(secret, F_SETFD, FD_CLOEXEC) < 0) return fail("protect causal-chain origin");
    int exposed = dup(secret);
    if (exposed < 0) return fail("create final causal-chain alias");
    close(secret);
    char *const args[] = {(char *)helper, NULL};
    execv(helper, args);
    return fail("exec causal-chain helper");
}

static int topology_branch(const char *helper, int *fds, int resource_count,
                           int level, int depth, int fanout) {
    if (level == depth) {
        char *const args[] = {(char *)helper, NULL};
        execv(helper, args);
        return fail("exec topology helper");
    }
    pid_t *children = calloc((size_t)fanout, sizeof(*children));
    if (!children) return fail("allocate topology children");
    for (int branch = 0; branch < fanout; ++branch) {
        children[branch] = fork();
        if (children[branch] < 0) return fail("fork topology branch");
        if (children[branch] == 0) {
            free(children);
            /* 每一跳都换成普通 F_DUPFD 别名，形成可解释的多跳传播链。 */
            for (int index = 0; index < resource_count; ++index) {
                int alias = fcntl(fds[index], F_DUPFD, 100 + level * 32 + index);
                if (alias < 0) _exit(78);
                close(fds[index]);
                fds[index] = alias;
            }
            int code = topology_branch(helper, fds, resource_count, level + 1, depth, fanout);
            _exit(code);
        }
    }
    int code = 0;
    for (int branch = 0; branch < fanout; ++branch) {
        int status = 0;
        if (waitpid(children[branch], &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) code = 79;
    }
    free(children);
    return code;
}

static int run_topology_tree(const char *helper, int depth, int fanout,
                             int resource_count, char **resource_paths) {
    if (depth < 1 || depth > 6 || fanout < 1 || fanout > 4 || resource_count < 1 || resource_count > 16) return 64;
    int nodes = 1;
    int width = 1;
    for (int level = 0; level < depth; ++level) {
        width *= fanout;
        nodes += width;
    }
    if (nodes > 256) return 64;
    int *fds = calloc((size_t)resource_count, sizeof(*fds));
    if (!fds) return fail("allocate topology resources");
    for (int index = 0; index < resource_count; ++index) {
        fds[index] = open(resource_paths[index], O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fds[index] < 0) return fail("open topology resource");
    }
    int code = topology_branch(helper, fds, resource_count, 0, depth, fanout);
    for (int index = 0; index < resource_count; ++index) close(fds[index]);
    free(fds);
    return code;
}

int main(int argc, char **argv) {
    if (argc < 2) return 64;
    if (strcmp(argv[1], "service_chain") == 0 && argc == 7) {
        return run_service_chain(argv[2], argv[3], argv[4], atoi(argv[5]), atoi(argv[6]), 0, 0);
    }
    if (strcmp(argv[1], "service_chain_soak") == 0 && argc == 8) {
        return run_service_chain(argv[2], argv[3], argv[4], atoi(argv[5]), 0, atoi(argv[6]), atoi(argv[7]));
    }
    if (strcmp(argv[1], "sender") == 0 && argc == 4) return run_sender(argv[2], argv[3]);
    if (strcmp(argv[1], "receiver") == 0 && argc == 4) return run_receiver(argv[2], argv[3]);
    if (strcmp(argv[1], "causal_chain") == 0 && argc == 5) return run_causal_chain(argv[2], argv[3], atoi(argv[4]));
    if (strcmp(argv[1], "topology_tree") == 0 && argc >= 6) {
        return run_topology_tree(argv[2], atoi(argv[3]), atoi(argv[4]), argc - 5, &argv[5]);
    }
    fprintf(stderr, "用法：complex_workload service_chain 资源A 资源B helper 线程数 循环数 | service_chain_soak 资源A 资源B helper 线程数 秒数 间隔微秒 | sender socket 资源 | receiver socket helper | causal_chain 资源 helper 循环数 | topology_tree helper 深度 分支数 资源...\n");
    return 64;
}
#endif
