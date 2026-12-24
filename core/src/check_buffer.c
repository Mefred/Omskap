// Compare separate copies of each input, including unchanged words.
#include <inttypes.h>
#include <stdio.h>
#include <time.h>
#include <string.h>

extern uint32_t recovered(uint32_t *), original(uint32_t *);

int main(void) {
    uint32_t seed = 0x12345678u;
    for (unsigned i = 0; i < 65536; ++i) {
        uint32_t input[4], a[4], b[4];
        for (unsigned j = 0; j < 4; ++j) {
            seed = seed * 1664525u + 1013904223u;
            input[j] = i == 0 ? 0 : i == 1 ? UINT32_MAX :
                       i == 2 ? 1u << (31 - j) : i == 3 ? j : seed;
        }
        memcpy(a, input, sizeof a);
        memcpy(b, input, sizeof b);
        uint32_t expected = original(a);
        uint32_t actual = recovered(b);
        if (expected != actual || memcmp(a, b, sizeof a)) {
            printf("input [%u %u %u %u] | ", input[0], input[1], input[2], input[3]);
            if (expected != actual)
                printf("return original %u rebuilt %u", expected, actual);
            for (unsigned j = 0; j < 4; ++j)
                if (a[j] != b[j])
                    printf(" word %u original %u rebuilt %u", j, a[j], b[j]);
            return 1;
        }
    }

    uint32_t a[4] = {1,2,3,4}, b[4] = {1,2,3,4};
    volatile uint32_t sum = 0;
    clock_t start = clock();
    for (unsigned i = 0; i < 1000000; ++i) sum += original(a);
    clock_t mid = clock();
    for (unsigned i = 0; i < 1000000; ++i) sum += recovered(b);
    clock_t end = clock();
    printf("4 words + return | original %.2f ms / rebuilt %.2f ms",
           1000.0 * (mid - start) / CLOCKS_PER_SEC, 1000.0 * (end - mid) / CLOCKS_PER_SEC);
    return 0;
}
