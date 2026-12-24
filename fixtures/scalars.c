// Each build selects a different function as its entry. Never execute this
// fixture directly. The differential harness invokes the selected function.
unsigned clamp(unsigned x) {
    return x > 1000 ? 1000 : x;
}

unsigned blend(unsigned x) {
    return ((x << 6) ^ (x >> 7)) + x * 31u;
}

unsigned magnitude(unsigned x) {
    return (x >> 31) ? -x : x;
}

unsigned select_score(unsigned x) {
    return x == 123456789 ? 31 : 4*x + 1;
}
