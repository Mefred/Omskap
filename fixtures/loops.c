__attribute__((noinline)) unsigned mix(unsigned x,unsigned y){return (x^y)*33u+7u;}
unsigned accumulate(unsigned x,unsigned seed,unsigned n) {
    unsigned total=seed;
    for(unsigned i=0;i<(n&63);++i) total=mix(total,x+i);
    return total;
}
unsigned transform(unsigned *data, unsigned count, unsigned bias){
    unsigned sum=0;
    for(unsigned i=0;i<(count&63);++i){
        unsigned x=data[i]+bias;
        if(x&1) x=x*3+1; else x>>=1;
        data[i]=x;
        sum+=x;
    }
    return sum;
}

unsigned long wide(unsigned long a, unsigned long b, unsigned long c,
                   unsigned long d, unsigned long e, unsigned long f) {
    __uint128_t x = ((__uint128_t)a << 64) | b;
    __uint128_t y = ((__uint128_t)c << 64) | d;
    long product;
    unsigned overflow = __builtin_mul_overflow((long)e, (long)f, &product);
    return ((x + y) >> 64) ^ ((x - y) >> 64) ^ (unsigned long)product ^ overflow;
}

// In-place, recursive partition sort with data-dependent control flow.
static __attribute__((noinline)) void partition_sort(unsigned *base, unsigned count) {
    if (count < 2) return;
    unsigned pivot = base[count - 1];
    unsigned next = 0;
    for (unsigned i = 0; i < count - 1; ++i) {
        if (base[i] < pivot) {
            unsigned item = base[i];
            base[i] = base[next];
            base[next++] = item;
        }
    }
    base[count - 1] = base[next];
    base[next] = pivot;
    partition_sort(base, next);
    partition_sort(base + next + 1, count - next - 1);
}

unsigned sort_words(unsigned *data, unsigned count) {
    partition_sort(data, count);
    return count ? data[count / 2] : 0;
}

unsigned long quotient(unsigned long a, unsigned long b, unsigned long c) {
    unsigned long high = ((__uint128_t)a * c) >> 64;
    unsigned long d = b | 1;
    return (a / d) + (a % d) + high;
}
long signed_parts(long a, unsigned long b) {
    long d = (long)(b & 65535) + 2;
    return (a / d) ^ (a % d);
}

unsigned scale(int x, int y) {
    double z = (double)x * 0.5 + y;
    return z > 1.0 ? (unsigned)(int)(z / 2.0) : 0;
}
