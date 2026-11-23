#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>

int __real_accept4(int, struct sockaddr *, socklen_t *, int);
int __real_clock_gettime(clockid_t, struct timespec *);
void *__real_realloc(void *, size_t);

int __wrap_accept4(int srv, struct sockaddr *addr, socklen_t *len, int flags)
{
    int fd = __real_accept4(srv, addr, len, flags);
    int size = 2048;

    if (fd >= 0 && setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)) < 0) {
        perror("setsockopt SO_SNDBUF");
        exit(1);
    }
    return fd;
}

/* Growing the LIST text buffer advances the broker's clock past a full I/O budget. */
static time_t elapsed_seconds;

void *__wrap_realloc(void *ptr, size_t size)
{
    if (ptr) {
        elapsed_seconds += 2;
    }
    return __real_realloc(ptr, size);
}

int __wrap_clock_gettime(clockid_t clock, struct timespec *ts)
{
    int rc = __real_clock_gettime(clock, ts);

    if (rc == 0 && clock == CLOCK_MONOTONIC) {
        ts->tv_sec += elapsed_seconds;
    }
    return rc;
}
