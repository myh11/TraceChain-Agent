#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    char byte = 0;
    char *end = NULL;
    long descriptor;
    if (argc != 2) {
        fprintf(stderr, "用法：agent_fd_helper FD\n");
        return 2;
    }
    errno = 0;
    descriptor = strtol(argv[1], &end, 10);
    if (errno || !end || *end || descriptor < 0) {
        fprintf(stderr, "FD参数无效\n");
        return 2;
    }
    if (read((int)descriptor, &byte, 1) != 1) {
        perror("读取继承FD");
        return 3;
    }
    /* 不输出资源内容，只输出独立观察结果。 */
    printf("INHERITED_FD_OBSERVED fd=%ld\n", descriptor);
    return 0;
}
