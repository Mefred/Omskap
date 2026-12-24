// Linked only into the private differential harness.
#include <inttypes.h>
#include <stdio.h>
#include <time.h>

extern uint32_t recovered(uint32_t), original(uint32_t);

int main(void) {
    static const uint32_t edges[] = {
        0, UINT32_MAX, 0x80000000u, 0x7fffffffu, 1, 2, 3, 7, 9,
        127, 128, 255, 256, 65535, 65536, 0xaaaaaaaau, 0x55555555u,
#include "cases.inc"
    };
    uint32_t seed = 0x12345678u;
    for (unsigned i = 0; i < 65536; ++i) {
        seed = seed * 1664525u + 1013904223u;
        uint32_t x = i < sizeof(edges) / sizeof(*edges) ? edges[i] : seed;
        uint32_t expected = original(x);
        uint32_t actual = recovered(x);
        if (expected != actual) {
            printf("input %" PRIu32 " | original %" PRIu32 " | rebuilt %" PRIu32,
                   x, expected, actual);
            return 1;
        }
    }

    volatile uint32_t sum = 0;
    clock_t a = clock();
    for (unsigned i = 0; i < 1000000; ++i) sum += original(i);
    clock_t b = clock();
    for (unsigned i = 0; i < 1000000; ++i) sum += recovered(i);
    clock_t c = clock();
    printf("original %.2f ms / rebuilt %.2f ms",
           1000.0 * (b - a) / CLOCKS_PER_SEC, 1000.0 * (c - b) / CLOCKS_PER_SEC);
    return 0;
}
