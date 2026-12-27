#include <stdint.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv) {
    char small[5], report[128];
    struct pollfd input = { .fd = STDIN_FILENO, .events = POLLIN };
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR || setvbuf(stdout, NULL, _IONBF, 0))
        return 1;
    int ready = poll(&input, 1, 0);
    const char *s = argc > 1 ? argv[1] : "testing";
    int n = snprintf(small, sizeof small, "%s-%u", s, argc);
    int m = snprintf(NULL, 0, "%jd", (intmax_t)-12345);
    int count = sprintf(report, "%s %d %d %d %x %08x\n",
                        small, n, m, ready, input.revents, argc);
    return write(1, report, count) != count;
}
