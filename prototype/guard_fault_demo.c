#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* 仅用于验证严格模式：资源在打开后被删除，使边界身份确认必然失败。 */
int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "用法：guard_fault_demo 虚构资源 目标程序\n");
        return 64;
    }
    int fd = open(argv[1], O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 70;
    if (unlink(argv[1]) < 0) return 71;
    char *target_args[] = {argv[2], NULL};
    execv(argv[2], target_args);
    int saved = errno;
    (void)close(fd);
    if (saved == EPERM) {
        const char marker[] = "GUARD_BLOCKED\n";
        ssize_t written = write(STDOUT_FILENO, marker, sizeof(marker) - 1);
        return written == (ssize_t)(sizeof(marker) - 1) ? 77 : 79;
    }
    fprintf(stderr, "execv 未按严格模式阻断：%s\n", strerror(saved));
    return 78;
}
