// A position-independent array of callbacks. No symbols or unwind records
// are needed to locate the four operations.
#include <unistd.h>
static unsigned square(unsigned x) { return x*x; }
static unsigned shift(unsigned x) { return x<<3; }
static unsigned invert(unsigned x) { return ~x; }
static unsigned mix(unsigned x) { return x*33+17; }
static unsigned (*const operations[])(unsigned) = {square, shift, invert, mix};
int main(void) {
    unsigned char input[256];
    ssize_t len = read(0, input, sizeof input);
    if (len < 0) return 1;
    for (ssize_t i=0; i<len; ++i) {
        unsigned x = input[i];
        input[i] = operations[x & 3](x);
    }
    return write(1, input, len) != len;
}
