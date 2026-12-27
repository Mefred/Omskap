// Exercise kernel register arguments, raw errors, and positioned file I/O.
// Build this body with both normal glibc startup and a bare entry stack.
#include <fcntl.h>
#include <sys/syscall.h>

static inline long io(long op, long a, long b, long c, long d) {
    register long fourth asm("r10") = d;
    asm volatile("syscall" : "+a"(op) : "D"(a), "S"(b), "d"(c), "r"(fourth)
                 : "memory", "rcx", "r11", "cc");
    return op;
}

int main(int argc, char **argv, char **env) {
    char bytes[64];
    long fd = io(SYS_open, (long)"out", O_RDWR | O_TRUNC | O_CREAT, 0600, 0);
    if (fd < 0) return 1;
    const char *s = argc > 1 ? argv[1] : "default";
    long len = 0;
    while (s[len]) len++;
    if (io(SYS_pwrite64, fd, (long)s, len, 3) != len) return 2;
    if (io(SYS_lseek, fd, 0, SEEK_CUR, 0) != 0) return 3;
    long n = io(SYS_pread64, fd, (long)bytes, sizeof bytes, 2);
    if (n <= 0 || io(SYS_write, 1, (long)bytes, n, 0) != n) return 4;
    if (io(SYS_close, fd, 0, 0, 0)) return 5;
    if (io(SYS_close, fd, 0, 0, 0) != -9) return 6;
    for (; *env; env++) {
        if ((*env)[0] != 'X') continue;
        long size = 0;
        while ((*env)[size]) size++;
        io(SYS_write, 2, (long)*env, size, 0);
    }
    return 0;
}

#ifdef BARE
asm(".global _start\n"
    "_start: mov (%rsp), %rdi\n"
    "lea 8(%rsp), %rsi\n"
    "lea 16(%rsp,%rdi,8), %rdx\n"
    "call main\n"
    "mov %eax, %edi\n"
    "mov $60, %eax\n"
    "syscall\n");
#endif
