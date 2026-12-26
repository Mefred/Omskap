// Byte-stream copier exercising process inputs, globals and POSIX I/O.
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>

static unsigned char bytes[4096];
static unsigned char *volatile buffer = bytes;
static int failed;

static int copy_stream(int fd) {
    for (;;) {
        ssize_t n = read(fd, buffer, sizeof bytes);
        if (!n) return 0;
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        for (ssize_t off = 0; off < n;) {
            ssize_t done = write(1, buffer + off, n - off);
            if (done <= 0) return -1;
            off += done;
        }
    }
}

int main(int argc, char **argv) {
    const char *prefix = getenv("STREAM_PREFIX");
    if (prefix && write(1, prefix, strlen(prefix)) < 0) return 2;
    if (argc == 1) return copy_stream(0) != 0;
    for (int i = 1; i < argc; ++i) {
        int fd = strcmp(argv[i], "-") ? open(argv[i], O_RDONLY) : 0;
        if (fd < 0 || copy_stream(fd)) {
            perror(argv[i]);
            failed = 1;
        }
        if (fd > 0) close(fd);
    }
    return failed;
}
