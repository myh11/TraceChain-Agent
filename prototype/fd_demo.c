#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/close_range.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

/* 仅用于虚构文件的受控实验；不是采集器或检测器。 */
static int fail(const char *message) { perror(message); return 70; }

#ifdef BUILD_HELPER
static int parse_uint(const char *s, uintmax_t *out) {
    char *end = NULL;
    errno = 0;
    *out = strtoumax(s, &end, 10);
    return errno == 0 && end != s && *end == '\0';
}
int main(int argc, char **argv) {
    if (argc < 4 || argc > 6) {
        fprintf(stderr, "用法：fd_helper 设备号 inode 真值_JSON [--close-sensitive | --reopen-path 路径]\n");
        return 64;
    }
    uintmax_t device, inode;
    if (!parse_uint(argv[1], &device) || !parse_uint(argv[2], &inode)) return 64;
    int close_sensitive = argc == 5 && strcmp(argv[4], "--close-sensitive") == 0;
    int reopen_path = argc == 6 && strcmp(argv[4], "--reopen-path") == 0;
    if ((argc == 5 && !close_sensitive) || (argc == 6 && !reopen_path)) return 64;
    int reopened_fd = -1;
    if (reopen_path) {
        reopened_fd = open(argv[5], O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (reopened_fd < 0) return fail("reopen sensitive path");
    }
    DIR *dir = opendir("/proc/self/fd");
    if (!dir) return fail("opendir");
    const int scan_fd = dirfd(dir);
    int count = 0, reads = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        char *end;
        errno = 0;
        long number = strtol(entry->d_name, &end, 10);
        if (errno || end == entry->d_name || *end || number < 0 || number > INT_MAX) continue;
        int fd = (int)number;
        if (fd == scan_fd) continue;
        struct stat st;
        if (fstat(fd, &st) == 0 && (uintmax_t)st.st_dev == device && (uintmax_t)st.st_ino == inode) {
            if (close_sensitive) {
                if (close(fd) < 0) return fail("close inherited sensitive fd");
                continue;
            }
            count++;
            char one_byte;
            ssize_t result;
            do { result = pread(fd, &one_byte, 1, 0); } while (result < 0 && errno == EINTR);
            if (result == 1) reads++;
        }
    }
    if (closedir(dir) < 0) return fail("closedir");
    if (reopened_fd >= 0 && close(reopened_fd) < 0) return fail("close reopened path");
    /* Test real output BEFORE opening the oracle output file, which could reuse fd 1. */
    const char output[] = "HELPER_OK\n";
    ssize_t written;
    do { written = write(STDOUT_FILENO, output, sizeof(output) - 1); } while (written < 0 && errno == EINTR);
    int stdout_ok = written == (ssize_t)(sizeof(output) - 1);
    int oracle = open(argv[3], O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (oracle < 0) return fail("open oracle");
    int n = dprintf(oracle,
        "{\"schema_version\":\"prototype-1\",\"observed_sensitive_fd_count\":%d,"
        "\"readable_sensitive_fd_count\":%d,\"stdout_write_ok\":%s,\"reopened_by_path\":%s}\n",
        count, reads, stdout_ok ? "true" : "false", reopen_path ? "true" : "false");
    int close_result = close(oracle);
    if (n < 0 || close_result < 0) return fail("write oracle");
    return stdout_ok ? 0 : 4;
}
#else
struct clone_exec_context {
    const char *helper;
    char *device;
    char *inode;
    const char *truth;
};

static int clone_exec_child(void *raw_context) {
    struct clone_exec_context *context = raw_context;
    char *args[] = {
        (char *)context->helper,
        context->device,
        context->inode,
        (char *)context->truth,
        NULL,
    };
    execv(context->helper, args);
    return 72;
}

static __attribute__((noinline)) int send_one_fd(int socket_fd, int transferred_fd) {
    char byte = 'F';
    struct iovec iov = {&byte, 1};
    char control[CMSG_SPACE(sizeof(int))];
    memset(control, 0, sizeof(control));
    struct msghdr message;
    memset(&message, 0, sizeof(message));
    message.msg_iov = &iov;
    message.msg_iovlen = 1;
    message.msg_control = control;
    message.msg_controllen = sizeof(control);
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    if (header == NULL) { errno = EINVAL; return -1; }
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(header), &transferred_fd, sizeof(transferred_fd));
    return sendmsg(socket_fd, &message, 0) == 1 ? 0 : -1;
}

static __attribute__((noinline)) int receive_one_fd(int socket_fd) {
    char byte;
    struct iovec iov = {&byte, 1};
    char control[CMSG_SPACE(sizeof(int))];
    memset(control, 0, sizeof(control));
    struct msghdr message;
    memset(&message, 0, sizeof(message));
    message.msg_iov = &iov;
    message.msg_iovlen = 1;
    message.msg_control = control;
    message.msg_controllen = sizeof(control);
    if (recvmsg(socket_fd, &message, 0) != 1) return -1;
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    if (header == NULL || header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS || header->cmsg_len < CMSG_LEN(sizeof(int))) {
        errno = EINVAL;
        return -1;
    }
    int received_fd;
    memcpy(&received_fd, CMSG_DATA(header), sizeof(received_fd));
    return received_fd;
}

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "用法：fd_demo 场景 虚构文件 辅助程序 真值_JSON\n");
        return 64;
    }
    const char *mode = argv[1];
    int exposed = strcmp(mode, "exposed") == 0;
    int protected_only = strcmp(mode, "protected") == 0;
    int partial = strcmp(mode, "partial") == 0;
    int fixed_fcntl = strcmp(mode, "fixed_fcntl") == 0;
    int fixed_dup3 = strcmp(mode, "fixed_dup3") == 0;
    int fixed_close = strcmp(mode, "fixed_close") == 0;
    int fixed_f_dupfd = strcmp(mode, "fixed_f_dupfd") == 0;
    int partial_f_dupfd = strcmp(mode, "partial_f_dupfd") == 0;
    int clear_cloexec = strcmp(mode, "clear_cloexec") == 0;
    int reopened = strcmp(mode, "reopened") == 0;
    int partial_f_dupfd_busy = strcmp(mode, "partial_f_dupfd_busy") == 0;
    int dup2_same = strcmp(mode, "dup2_same") == 0;
    int dup3_same_fail = strcmp(mode, "dup3_same_fail") == 0;
    int dup2_invalid_source = strcmp(mode, "dup2_invalid_source") == 0;
    int dup2_replace = strcmp(mode, "dup2_replace") == 0;
    int exec_failed = strcmp(mode, "exec_failed") == 0;
    int fd_reuse = strcmp(mode, "fd_reuse") == 0;
    int to_stdout = strcmp(mode, "to_stdout") == 0;
    int helper_close_after_exec = strcmp(mode, "helper_close_after_exec") == 0;
    int helper_reopen = strcmp(mode, "helper_reopen") == 0;
    int allowed = strcmp(mode, "allowed") == 0;
    int parent_close = strcmp(mode, "parent_close") == 0;
    int parent_only_cloexec = strcmp(mode, "parent_only_cloexec") == 0;
    int multi_hop = strcmp(mode, "multi_hop") == 0;
    int multi_hop_fixed = strcmp(mode, "multi_hop_fixed") == 0;
    int multi_target = strcmp(mode, "multi_target") == 0;
    int open_failed = strcmp(mode, "open_failed") == 0;
    int overclosed = strcmp(mode, "overclosed") == 0;
    int unfinished_resumed = strcmp(mode, "unfinished_resumed") == 0;
    int html_path = strcmp(mode, "html_path") == 0;
    int vfork_order = strcmp(mode, "vfork_order") == 0;
    int clone_files = strcmp(mode, "clone_files") == 0;
    int close_range_close = strcmp(mode, "close_range_close") == 0;
    int close_range_cloexec = strcmp(mode, "close_range_cloexec") == 0;
    int close_range_partial = strcmp(mode, "close_range_partial") == 0;
    int close_range_unshare = strcmp(mode, "close_range_unshare") == 0;
    int scm_rights = strcmp(mode, "scm_rights") == 0;
    int execveat_empty = strcmp(mode, "execveat") == 0;
    int execveat_absolute = strcmp(mode, "execveat_absolute") == 0;
    int execveat_relative = strcmp(mode, "execveat_relative") == 0;
    int execveat_cwd_relative = strcmp(mode, "execveat_cwd_relative") == 0;
    int execveat_mode = execveat_empty || execveat_absolute || execveat_relative || execveat_cwd_relative;
    if (!(exposed || protected_only || partial || fixed_fcntl || fixed_dup3 || fixed_close || fixed_f_dupfd || partial_f_dupfd || clear_cloexec || reopened || partial_f_dupfd_busy || dup2_same || dup3_same_fail || dup2_invalid_source || dup2_replace || exec_failed || fd_reuse || to_stdout || helper_close_after_exec || helper_reopen || allowed || parent_close || parent_only_cloexec || multi_hop || multi_hop_fixed || multi_target || open_failed || overclosed || unfinished_resumed || html_path || vfork_order || clone_files || close_range_close || close_range_cloexec || close_range_partial || close_range_unshare || scm_rights || execveat_mode)) {
        fprintf(stderr, "未知场景：%s\n", mode);
        return 64;
    }
    int flags = O_RDONLY | O_NOFOLLOW;
    if (!(exposed || parent_close || parent_only_cloexec || multi_hop || multi_target || dup2_invalid_source || to_stdout || helper_close_after_exec || allowed || unfinished_resumed || html_path || vfork_order || close_range_close || close_range_cloexec || close_range_partial || close_range_unshare || execveat_mode)) flags |= O_CLOEXEC;
    int original = open(argv[2], flags);
    if (original < 0) return fail("open fake file");
    struct stat st;
    if (fstat(original, &st) < 0) return fail("fstat fake file");
    if (!S_ISREG(st.st_mode)) { errno = EINVAL; return fail("not a regular file"); }
    int alias = -1;
    if (partial || fixed_fcntl || fixed_close || overclosed || close_range_partial) {
        alias = dup(original);
        if (alias < 0) return fail("dup");
    } else if (fixed_dup3) {
        errno = 0;
        if (fcntl(100, F_GETFD) != -1 || errno != EBADF) {
            fprintf(stderr, "受控样例要求文件描述符 100 未被占用\n");
            return 70;
        }
        alias = dup3(original, 100, O_CLOEXEC);
        if (alias < 0) return fail("dup3");
    } else if (fixed_f_dupfd || partial_f_dupfd) {
        int command = fixed_f_dupfd ? F_DUPFD_CLOEXEC : F_DUPFD;
        alias = fcntl(original, command, 100);
        if (alias < 0) return fail("F_DUPFD");
    } else if (reopened) {
        alias = open(argv[2], O_RDONLY | O_NOFOLLOW);
        if (alias < 0) return fail("independent reopen");
    } else if (partial_f_dupfd_busy) {
        errno = 0;
        if (fcntl(100, F_GETFD) != -1 || errno != EBADF) {
            fprintf(stderr, "受控样例要求文件描述符 100 未被占用\n");
            return 70;
        }
        int occupied = dup3(original, 100, O_CLOEXEC);
        if (occupied != 100) return fail("occupy fd 100");
        alias = fcntl(original, F_DUPFD, 100);
        if (alias < 0) return fail("F_DUPFD occupied minimum");
        if (close(occupied) < 0) return fail("close occupied fd");
    } else if (dup2_replace) {
        alias = dup(original);
        if (alias < 0 || dup2(original, alias) != alias) return fail("dup2 replacement");
    }
    if (fixed_fcntl || overclosed) {
        int fdflags = fcntl(alias, F_GETFD);
        if (fdflags < 0 || fcntl(alias, F_SETFD, fdflags | FD_CLOEXEC) < 0) return fail("F_SETFD");
    }
    if (clear_cloexec) {
        int fdflags = fcntl(original, F_GETFD);
        if (fdflags < 0 || fcntl(original, F_SETFD, fdflags & ~FD_CLOEXEC) < 0) return fail("clear F_SETFD");
    }
    if (dup2_same && dup2(original, original) != original) return fail("dup2 same fd");
    if (dup3_same_fail) {
        errno = 0;
        if (dup3(original, original, O_CLOEXEC) != -1 || errno != EINVAL) {
            errno = EINVAL;
            return fail("dup3 same fd must fail");
        }
    }
    if (dup2_invalid_source) {
        errno = 0;
        if (dup2(99, original) != -1 || errno != EBADF) {
            errno = EINVAL;
            return fail("dup2 invalid source must fail");
        }
    }
    if (fd_reuse) {
        if (close(original) < 0) return fail("close before fd reuse");
        original = open(argv[2], O_RDONLY | O_NOFOLLOW);
        if (original < 0) return fail("open after fd reuse");
    }
    if (to_stdout) {
        if (dup2(original, STDOUT_FILENO) != STDOUT_FILENO) return fail("dup2 to stdout");
        if (close(original) < 0) return fail("close original after dup2 stdout");
        original = -1;
    }
    if (fixed_close) {
        if (close(alias) < 0) return fail("close alias");
        alias = -1;
    }
    if (close_range_close || close_range_partial) {
        if (syscall(SYS_close_range, (unsigned int)original, (unsigned int)original, 0U) < 0) return fail("close_range close");
        original = -1;
    }
    if (close_range_cloexec) {
        if (syscall(SYS_close_range, (unsigned int)original, (unsigned int)original, CLOSE_RANGE_CLOEXEC) < 0) return fail("close_range cloexec");
    }
    if (close_range_unshare) {
        if (syscall(SYS_close_range, (unsigned int)original, (unsigned int)original, CLOSE_RANGE_UNSHARE) < 0) return fail("close_range unshare");
        original = -1;
    }
    char dev_string[64], inode_string[64];
    snprintf(dev_string, sizeof(dev_string), "%" PRIuMAX, (uintmax_t)st.st_dev);
    snprintf(inode_string, sizeof(inode_string), "%" PRIuMAX, (uintmax_t)st.st_ino);
    if (scm_rights) {
        int sockets[2];
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) < 0) return fail("socketpair");
        pid_t receiver = fork();
        if (receiver < 0) return fail("fork SCM_RIGHTS receiver");
        if (receiver == 0) {
            if (close(sockets[0]) < 0 || close(original) < 0) _exit(77);
            int received = receive_one_fd(sockets[1]);
            if (received < 0 || close(sockets[1]) < 0) _exit(77);
            char *receiver_args[] = {argv[3], dev_string, inode_string, argv[4], NULL};
            execv(argv[3], receiver_args);
            _exit(72);
        }
        if (close(sockets[1]) < 0) return fail("close SCM_RIGHTS receiver socket");
        if (send_one_fd(sockets[0], original) < 0) return fail("sendmsg SCM_RIGHTS");
        if (close(sockets[0]) < 0) return fail("close SCM_RIGHTS sender socket");
        int receiver_status;
        pid_t receiver_waited;
        do { receiver_waited = waitpid(receiver, &receiver_status, 0); } while (receiver_waited < 0 && errno == EINTR);
        if (receiver_waited < 0 || !WIFEXITED(receiver_status)) return 73;
        if (close(original) < 0) return fail("SCM_RIGHTS parent cleanup original");
        return WEXITSTATUS(receiver_status);
    }
    if (clone_files) {
        const size_t stack_size = 1024 * 1024;
        void *stack = malloc(stack_size);
        if (stack == NULL) return fail("allocate clone stack");
        struct clone_exec_context context = {argv[3], dev_string, inode_string, argv[4]};
        pid_t clone_child = clone(clone_exec_child, (char *)stack + stack_size, CLONE_FILES | SIGCHLD, &context);
        if (clone_child < 0) {
            free(stack);
            return fail("clone CLONE_FILES");
        }
        int clone_status;
        pid_t clone_waited;
        do { clone_waited = waitpid(clone_child, &clone_status, 0); } while (clone_waited < 0 && errno == EINTR);
        free(stack);
        if (clone_waited < 0 || !WIFEXITED(clone_status)) return 73;
        if (close(original) < 0) return fail("clone parent cleanup original");
        return WEXITSTATUS(clone_status);
    }
    if (vfork_order) {
        char *vfork_args[] = {argv[3], dev_string, inode_string, argv[4], NULL};
        pid_t vfork_child = vfork();
        if (vfork_child < 0) return fail("vfork");
        if (vfork_child == 0) {
            execv(argv[3], vfork_args);
            _exit(72);
        }
        int vfork_status;
        pid_t vfork_waited;
        do { vfork_waited = waitpid(vfork_child, &vfork_status, 0); } while (vfork_waited < 0 && errno == EINTR);
        if (vfork_waited < 0 || !WIFEXITED(vfork_status)) return 73;
        if (close(original) < 0) return fail("vfork parent cleanup original");
        return WEXITSTATUS(vfork_status);
    }
    if (multi_target) {
        char secondary_helper[PATH_MAX], first_truth[PATH_MAX];
        int helper_length = snprintf(secondary_helper, sizeof(secondary_helper), "%s_secondary", argv[3]);
        int truth_length = snprintf(first_truth, sizeof(first_truth), "%s.first", argv[4]);
        if (helper_length < 0 || helper_length >= (int)sizeof(secondary_helper) || truth_length < 0 || truth_length >= (int)sizeof(first_truth)) {
            errno = ENAMETOOLONG;
            return fail("multi-target path");
        }
        pid_t first = fork();
        if (first < 0) return fail("fork first target");
        if (first == 0) {
            char *first_args[] = {argv[3], dev_string, inode_string, first_truth, NULL};
            execv(argv[3], first_args);
            _exit(72);
        }
        int first_status;
        pid_t first_waited;
        do { first_waited = waitpid(first, &first_status, 0); } while (first_waited < 0 && errno == EINTR);
        if (first_waited < 0 || !WIFEXITED(first_status) || WEXITSTATUS(first_status) != 0) return 73;
        pid_t second = fork();
        if (second < 0) return fail("fork second target");
        if (second == 0) {
            char *second_args[] = {secondary_helper, dev_string, inode_string, argv[4], NULL};
            execv(secondary_helper, second_args);
            _exit(72);
        }
        int second_status;
        pid_t second_waited;
        do { second_waited = waitpid(second, &second_status, 0); } while (second_waited < 0 && errno == EINTR);
        if (second_waited < 0 || !WIFEXITED(second_status)) return 73;
        if (original >= 0 && close(original) < 0) return fail("parent cleanup original");
        if (alias >= 0 && close(alias) < 0) return fail("parent cleanup alias");
        return WEXITSTATUS(second_status);
    }
    int synchronization_pipe[2] = {-1, -1};
    if (unfinished_resumed && pipe2(synchronization_pipe, O_CLOEXEC) < 0) return fail("pipe2");
    pid_t child = fork();
    if (child < 0) return fail("fork");
    if (child == 0) {
        if (unfinished_resumed) {
            if (close(synchronization_pipe[1]) < 0) _exit(77);
            char payload[6];
            ssize_t received;
            do { received = read(synchronization_pipe[0], payload, sizeof(payload)); } while (received < 0 && errno == EINTR);
            if (received != (ssize_t)sizeof(payload) || close(synchronization_pipe[0]) < 0) _exit(77);
        }
        if (multi_hop || multi_hop_fixed) {
            pid_t grandchild = fork();
            if (grandchild < 0) _exit(75);
            if (grandchild > 0) {
                int nested_status;
                pid_t nested_waited;
                do { nested_waited = waitpid(grandchild, &nested_status, 0); } while (nested_waited < 0 && errno == EINTR);
                if (nested_waited < 0 || !WIFEXITED(nested_status)) _exit(76);
                _exit(WEXITSTATUS(nested_status));
            }
        }
        if (overclosed && close(STDOUT_FILENO) < 0) _exit(71);
        if (exec_failed) {
            char *missing[] = {"/definitely-missing-tracechain-helper", NULL};
            execv(missing[0], missing);
            _exit(errno == ENOENT ? 72 : 74);
        }
        if (execveat_mode) {
            char *execveat_args[] = {argv[3], dev_string, inode_string, argv[4], NULL};
            if (execveat_empty) {
                int helper_fd = open(argv[3], O_PATH | O_CLOEXEC);
                if (helper_fd < 0) _exit(72);
                syscall(SYS_execveat, helper_fd, "", execveat_args, environ, AT_EMPTY_PATH);
            } else if (execveat_absolute) {
                syscall(SYS_execveat, AT_FDCWD, argv[3], execveat_args, environ, 0);
            } else {
                const char *name = strrchr(argv[3], '/');
                if (!name || name == argv[3] || name[1] == '\0') _exit(72);
                char *directory = strndup(argv[3], (size_t)(name - argv[3]));
                if (!directory) _exit(72);
                int directory_fd = execveat_relative ? open(directory, O_PATH | O_DIRECTORY | O_CLOEXEC) : AT_FDCWD;
                if (execveat_cwd_relative && chdir(directory) < 0) _exit(72);
                free(directory);
                if (execveat_relative && directory_fd < 0) _exit(72);
                syscall(SYS_execveat, directory_fd, name + 1, execveat_args, environ, 0);
            }
            _exit(72);
        }
        char *normal_args[] = {argv[3], dev_string, inode_string, argv[4], NULL};
        char *close_args[] = {argv[3], dev_string, inode_string, argv[4], "--close-sensitive", NULL};
        char *reopen_args[] = {argv[3], dev_string, inode_string, argv[4], "--reopen-path", argv[2], NULL};
        execv(argv[3], helper_close_after_exec ? close_args : helper_reopen ? reopen_args : normal_args);
        perror("execv");
        _exit(72);
    }
    if (unfinished_resumed) {
        static const char payload[] = "A,\"B[]";
        if (close(synchronization_pipe[0]) < 0) return fail("close synchronization read end");
        if (usleep(200000) < 0) return fail("delay synchronization write");
        ssize_t sent;
        do { sent = write(synchronization_pipe[1], payload, sizeof(payload) - 1); } while (sent < 0 && errno == EINTR);
        if (sent != (ssize_t)(sizeof(payload) - 1)) return fail("write synchronization payload");
        if (close(synchronization_pipe[1]) < 0) return fail("close synchronization write end");
    }
    /* fork 后关闭父副本，不会关闭子进程已经继承的副本。 */
    if (parent_close) {
        if (close(original) < 0) return fail("parent close original");
        original = -1;
    }
    /* 父进程只修改自己的描述符表；子进程已继承的副本仍未设置 CLOEXEC。 */
    if (parent_only_cloexec) {
        int fdflags = fcntl(original, F_GETFD);
        if (fdflags < 0 || fcntl(original, F_SETFD, fdflags | FD_CLOEXEC) < 0) return fail("parent-only F_SETFD");
    }
    int status;
    pid_t waited;
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    if (waited < 0) return fail("waitpid");
    if (original >= 0 && close(original) < 0) return fail("parent cleanup original");
    if (alias >= 0 && close(alias) < 0) return fail("parent cleanup alias");
    if (!WIFEXITED(status)) return 73;
    return WEXITSTATUS(status);
}
#endif
