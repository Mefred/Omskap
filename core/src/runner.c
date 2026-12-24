// Standalone decimal adapter for validated Linux x86-64 functions.
#include <inttypes.h>
#include <stdio.h>

#ifdef BUFFER_ABI
extern uint32_t recovered(uint32_t *);
enum { count = 4 };
#else
extern uint32_t recovered(uint32_t);
enum { count = 1 };
#endif

int main(int argc, char **argv) {
    if (argc != count + 1) {
        fprintf(stderr, "Expected %d unsigned decimal 32-bit argument(s)\n", count);
        return 2;
    }
    uint32_t values[count] = {0};
    for (unsigned i = 0; i < count; ++i) {
        if (!argv[i+1][0]) return 2;
        for (const char *p = argv[i+1]; *p; ++p) {
            unsigned digit = (unsigned)(*p - '0');
            if (digit > 9 || values[i] > (UINT32_MAX - digit) / 10) {
                fputs("Input outside 0..4294967295\n", stderr);
                return 2;
            }
            values[i] = values[i] * 10 + digit;
        }
    }
#ifdef BUFFER_ABI
    uint32_t result = recovered(values);
    return printf("%u %u %u %u %u\n",result,values[0],values[1],values[2],values[3]) < 0;
#else
    return printf("%" PRIu32 "\n", recovered(values[0])) < 0;
#endif
}
