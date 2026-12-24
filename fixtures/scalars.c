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

unsigned price(unsigned x) {
    return x < 500 ? x * 3 + 7 : x * 5 - 24;
}

unsigned signed_price(unsigned x) {
    return (int)x < -32 ? x * 3 + 7 : x * 5 - 24;
}

unsigned update(unsigned words[4]) {
    unsigned sum = words[0] + words[1];
    words[2] ^= sum;
    words[3] = sum * 3u + 7u;
    return sum;
}
