// Standalone adapter for a validated uint32_t -> uint32_t leaf.
#include <inttypes.h>
#include <stdio.h>

extern uint32_t recovered(uint32_t);

int main(int argc, char **argv) {
    if (argc != 2 || !argv[1][0]) {
        fputs("Expected one unsigned decimal 32-bit integer\n", stderr);
        return 2;
    }

    uint32_t value = 0;
    for (const char *p = argv[1]; *p; ++p) {
        unsigned digit = (unsigned)(*p - '0');
        if (digit > 9 || value > (UINT32_MAX - digit) / 10) {
            fputs("Input outside 0..4294967295\n", stderr);
            return 2;
        }
        value = value * 10 + digit;
    }
    return printf("%" PRIu32 "\n", recovered(value)) < 0;
}
