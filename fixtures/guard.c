// Missing calls and instructions must never acquire fabricated results.
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc > 1 && argv[1][0] == 'X') return getpid() == 0;
    if (argc > 1 && argv[1][0] == 'Y') {
        unsigned lo, hi;
        asm volatile ("rdtsc" : "=a"(lo), "=d"(hi));
        return (lo | hi) == 0;
    }
    return write(1, "ok\n", 3) != 3;
}
