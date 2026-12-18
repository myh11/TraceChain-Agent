#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int send_descriptor(int socket_fd, int descriptor)
{
    char marker = 'F';
    struct iovec iov = {.iov_base = &marker, .iov_len = sizeof(marker)};
    union {
        struct cmsghdr alignment;
        char bytes[CMSG_SPACE(sizeof(int))];
    } control = {};
    struct msghdr message = {
        .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes),
    };
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);

    if (!header)
        return -1;
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(header), &descriptor, sizeof(descriptor));
    return sendmsg(socket_fd, &message, 0) == 1 ? 0 : -1;
}

static int receive_external_descriptor(const char *resource)
{
    int sockets[2];
    pid_t sender;

    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets))
        return -1;
    sender = fork();
    if (sender < 0) {
        close(sockets[0]);
        close(sockets[1]);
        return -1;
    }
    if (sender == 0) {
        int descriptor;
        close(sockets[0]);
        descriptor = open(resource, O_RDONLY | O_CLOEXEC);
        if (descriptor < 0 || send_descriptor(sockets[1], descriptor))
            _exit(10);
        close(descriptor);
        close(sockets[1]);
        _exit(0);
    }
    close(sockets[1]);
    {
        char marker = 0;
        struct iovec iov = {.iov_base = &marker, .iov_len = sizeof(marker)};
        union {
            struct cmsghdr alignment;
            char bytes[CMSG_SPACE(sizeof(int))];
        } control = {};
        struct msghdr message = {
            .msg_iov = &iov, .msg_iovlen = 1,
            .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes),
        };
        struct cmsghdr *header;
        int descriptor = -1;
        int status = 0;

        if (recvmsg(sockets[0], &message, 0) != 1) {
            close(sockets[0]);
            (void)waitpid(sender, &status, 0);
            return -1;
        }
        header = CMSG_FIRSTHDR(&message);
        if (header && header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS &&
            header->cmsg_len >= CMSG_LEN(sizeof(int)))
            memcpy(&descriptor, CMSG_DATA(header), sizeof(descriptor));
        close(sockets[0]);
        if (waitpid(sender, &status, 0) != sender || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            if (descriptor >= 0)
                close(descriptor);
            return -1;
        }
        return descriptor;
    }
}

static void *touch_shared_table(void *argument)
{
    int descriptor = *(int *)argument;
    int alias = dup(descriptor);
    if (alias >= 0)
        close(alias);
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc != 3 && argc != 4) {
        fprintf(stderr, "用法：%s TARGET RESOURCE [cloexec|highfd|scm|shared|witness]\n", argv[0]);
        return 2;
    }
    const char *mode = argc == 4 ? argv[3] : "open";
    if (strcmp(mode, "open") != 0 && strcmp(mode, "cloexec") != 0 &&
        strcmp(mode, "highfd") != 0 && strcmp(mode, "scm") != 0 &&
        strcmp(mode, "shared") != 0 && strcmp(mode, "witness") != 0) {
        fprintf(stderr, "不支持的验证模式：%s\n", mode);
        return 2;
    }
    int descriptor = strcmp(mode, "scm") == 0
        ? receive_external_descriptor(argv[2]) : open(argv[2], O_RDONLY);
    if (descriptor < 0) {
        perror("open resource");
        return 3;
    }
    if (strcmp(mode, "highfd") == 0) {
        int high_descriptor = fcntl(descriptor, F_DUPFD, 400);
        if (high_descriptor < 400) {
            perror("duplicate high descriptor");
            close(descriptor);
            return 4;
        }
        close(descriptor);
        descriptor = high_descriptor;
    }
    if (strcmp(mode, "witness") == 0) {
        int first_alias = dup(descriptor);
        int surviving_alias = dup(descriptor);
        if (first_alias < 0 || surviving_alias < 0) {
            perror("create witness aliases");
            if (first_alias >= 0)
                close(first_alias);
            if (surviving_alias >= 0)
                close(surviving_alias);
            close(descriptor);
            return 4;
        }
        close(first_alias);
        close(descriptor);
        descriptor = surviving_alias;
    }
    int flags = fcntl(descriptor, F_GETFD);
    if (flags < 0) {
        perror("get descriptor flags");
        close(descriptor);
        return 4;
    }
    int requested_flags = strcmp(mode, "cloexec") == 0
        ? flags | FD_CLOEXEC : flags & ~FD_CLOEXEC;
    if (fcntl(descriptor, F_SETFD, requested_flags) < 0) {
        perror("set cloexec mode");
        close(descriptor);
        return 4;
    }
    if (strcmp(mode, "shared") == 0) {
        pthread_t thread;
        if (pthread_create(&thread, NULL, touch_shared_table, &descriptor) || pthread_join(thread, NULL)) {
            perror("shared files thread");
            close(descriptor);
            return 4;
        }
    }
    char *target_argv[] = {argv[1], NULL};
    syscall(SYS_execve, argv[1], target_argv, environ);
    int saved = errno;
    fprintf(stderr, "EXEC_BLOCKED errno=%d\n", saved);
    close(descriptor);
    return saved == EACCES ? 42 : 5;
}
